import Foundation

struct IPAPersonalizeResult {
    let bundleIdentifier: String?
    let displayName: String?
    let modifiedSINFs: Int
    let skippedSINFs: Int
    let totalSINFs: Int
}

enum IPAPersonalizerError: LocalizedError {
    case invalidInput(String)
    case invalidZIP(String)
    case zip64Unsupported
    case unsafePath(String)
    case duplicateEntry(String)
    case unsupported(String)
    case sinfMalformed(String)
    case sinfNotC1F2
    case unencryptedIPA
    case cryptoFailed(String)
    case ioFailed(String)
    case sourceCredentialMismatch

    var errorDescription: String? {
        switch self {
        case .invalidInput(let message):
            return String(format: L("输入 IPA 无效：%@"), String(message))
        case .invalidZIP(let message):
            return String(format: L("ZIP 格式错误：%@"), String(message))
        case .zip64Unsupported:
            return L("不支持 ZIP64 格式的 IPA")
        case .unsafePath(let name):
            return String(format: L("IPA 包含不安全的路径：%@"), String(name))
        case .duplicateEntry(let name):
            return String(format: L("IPA 包含重复条目：%@"), String(name))
        case .unsupported(let message):
            return String(format: L("不支持：%@"), String(message))
        case .sinfMalformed(let message):
            return String(format: L("SINF 结构无效：%@"), String(message))
        case .sinfNotC1F2:
            return L("该 IPA 的 SINF 不是 c1f2 凭证加密")
        case .unencryptedIPA:
            return L("仅支持 App Store 下架的加密 IPA；未加密或已解密的 IPA 不提供安装")
        case .cryptoFailed(let message):
            return String(format: L("AES/MD5 加解密失败：%@"), String(message))
        case .ioFailed(let message):
            return String(format: L("读写文件失败：%@"), String(message))
        case .sourceCredentialMismatch:
            return L("该 IPA 的 SINF 无法用 c1f2 或提供的源凭证解密")
        }
    }
}

enum IPAPersonalizer {
    static let credentialHex = "c1f2fa8a9545286ebdc7dc59efc4ca3e"

    private static let maxSINFBytes = 16 * 1024 * 1024
    private static let maxInfoPlistBytes = 8 * 1024 * 1024

    /// 将 App Store 加密 IPA（SINF 由 c1f2 或 `sourceCredentialHex` 指定的源凭证加密）
    /// 重新个性化到目标 selector。未加密 / 已解密（无 SINF）的 IPA 会被拒绝。
    /// 同步执行，调用方应在后台队列调用。
    static func personalize(ipaURL: URL,
                            outputURL: URL,
                            sourceCredentialHex: String? = nil,
                            log: @escaping (String) -> Void) throws -> IPAPersonalizeResult {
        log(String(format: L("打开 IPA：%@"), String(ipaURL.lastPathComponent)))
        let trimmedSource = sourceCredentialHex?.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidateSource = (trimmedSource?.isEmpty ?? true) ? nil : trimmedSource
        let sourceCredential: String?
        if let candidateSource {
            if (try? SINFProcessor.credentialBytes(candidateSource)) != nil {
                sourceCredential = candidateSource
                log(String(format: L("已提供源凭证（%d 位十六进制），仅在 c1f2 无法解开 priv 时使用"), Int(candidateSource.count)))
            } else {
                sourceCredential = nil
                log(L("源凭证格式无效（需 32 位十六进制），已忽略"))
            }
        } else {
            sourceCredential = nil
        }
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: ipaURL)
        } catch let error as IPAPersonalizerError {
            throw error
        } catch {
            throw IPAPersonalizerError.ioFailed(String(format: L("无法打开 %@：%@"), String(ipaURL.path), String(error.localizedDescription)))
        }
        defer { archive.close() }

        let sinfIndices = archive.entries.indices.filter {
            archive.entries[$0].nameString.lowercased().hasSuffix(".sinf")
        }
        log(String(format: L("发现 %d 个 SINF"), Int(sinfIndices.count)))

        var replacements: [Int: Data] = [:]
        var modifiedCount = 0
        var skippedCount = 0

        for index in sinfIndices {
            let entry = archive.entries[index]
            let oldData = try archive.readEntryPayload(index: index, maxBytes: maxSINFBytes)
            let outcome = try SINFProcessor.process(sinfData: oldData,
                                                       credentialHex: credentialHex,
                                                       sourceCredentialHex: sourceCredential) { message in
                log("[\(entry.nameString)] \(message)")
            }
            if outcome.modified {
                replacements[index] = outcome.data
                modifiedCount += 1
                log(String(format: L("已重新个性化：%@（%d → %d 字节）"), String(entry.nameString), Int(oldData.count), Int(outcome.data.count)))
            } else {
                skippedCount += 1
                log(String(format: L("已是目标 selector，跳过：%@"), String(entry.nameString)))
            }
        }

        let metadata = readInfoPlistMetadata(from: archive, log: log)

        guard !sinfIndices.isEmpty else {
            log(L("IPA 中没有 SINF：拒绝安装未加密 / 已解密的 IPA"))
            throw IPAPersonalizerError.unencryptedIPA
        }
        try ZipArchive.writeRewritten(archive: archive, replacements: replacements, outputURL: outputURL, log: log)
        log(String(format: L("已输出：%@"), String(outputURL.path)))

        return IPAPersonalizeResult(
            bundleIdentifier: metadata.bundleIdentifier,
            displayName: metadata.displayName,
            modifiedSINFs: modifiedCount,
            skippedSINFs: skippedCount,
            totalSINFs: sinfIndices.count
        )
    }

    enum IPAClassification: String {
        case c1f2
        case nonC1F2
        case mixed
        case noSINF
    }

    struct IPAClassificationResult {
        let kind: IPAClassification
        let sinfCount: Int
        let c1f2Count: Int
        let otherCount: Int
    }

    /// Classify an IPA from the outer SINF selectors only (no decryption).
    /// c1f2 target: user=e3cfae50, key=00000002 (3uTools repackaged).
    static func classifyIPA(ipaURL: URL, log: (String) -> Void) throws -> IPAClassificationResult {
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: ipaURL)
        } catch {
            throw IPAPersonalizerError.ioFailed(String(format: L("无法打开 %@：%@"), String(ipaURL.lastPathComponent), String(error.localizedDescription)))
        }
        defer { archive.close() }
        let sinfIndices = archive.entries.indices.filter {
            archive.entries[$0].nameString.lowercased().hasSuffix(".sinf")
        }
        guard !sinfIndices.isEmpty else {
            log(L("IPA 类型识别：没有 SINF"))
            return IPAClassificationResult(kind: .noSINF, sinfCount: 0, c1f2Count: 0, otherCount: 0)
        }
        var c1f2Count = 0
        var otherCount = 0
        let targetUser = Data(SINFProcessor.targetUser)
        let targetKey = Data(SINFProcessor.targetKey)
        for index in sinfIndices {
            let entry = archive.entries[index]
            let data = try archive.readEntryPayload(index: index, maxBytes: maxSINFBytes)
            do {
                let identity = try SINFProcessor.outerIdentity(sinfData: data)
                if identity.user == targetUser && identity.key == targetKey {
                    c1f2Count += 1
                } else {
                    otherCount += 1
                }
            } catch {
                log(String(format: L("[%@] 读取 SINF 外层 selector 失败：%@"), String(entry.nameString), String(error.localizedDescription)))
                otherCount += 1
            }
        }
        let kind: IPAClassification
        if c1f2Count == sinfIndices.count {
            kind = .c1f2
        } else if otherCount == sinfIndices.count {
            kind = .nonC1F2
        } else {
            kind = .mixed
        }
        log(String(format: L("IPA 类型识别：SINF=%d，c1f2=%d，其他=%d"), Int(sinfIndices.count), Int(c1f2Count), Int(otherCount)))
        return IPAClassificationResult(kind: kind, sinfCount: sinfIndices.count,
                                       c1f2Count: c1f2Count, otherCount: otherCount)
    }

    struct NativeIPAInfo {
        let bundleIdentifier: String?
        let displayName: String?
        let sinfCount: Int
    }

    /// Inspect an original encrypted App Store IPA for aid-native installation.
    /// Does not decrypt or rewrite SINF; only verifies that encrypted SINF
    /// records exist and reads the main app metadata.
    static func inspectNativeIPA(ipaURL: URL, log: (String) -> Void) throws -> NativeIPAInfo {
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: ipaURL)
        } catch {
            throw IPAPersonalizerError.ioFailed(String(format: L("无法打开 %@：%@"), String(ipaURL.lastPathComponent), String(error.localizedDescription)))
        }
        defer { archive.close() }
        let sinfIndices = archive.entries.indices.filter {
            archive.entries[$0].nameString.lowercased().hasSuffix(".sinf")
        }
        log(String(format: L("aid 原生模式：发现 %d 个 SINF，保持原包不重包"), Int(sinfIndices.count)))
        guard !sinfIndices.isEmpty else {
            throw IPAPersonalizerError.unencryptedIPA
        }
        let metadata = readInfoPlistMetadata(from: archive, log: log)
        return NativeIPAInfo(bundleIdentifier: metadata.bundleIdentifier,
                             displayName: metadata.displayName,
                             sinfCount: sinfIndices.count)
    }

    private static func readInfoPlistMetadata(from archive: ZipArchive, log: (String) -> Void) -> (bundleIdentifier: String?, displayName: String?) {
        guard let index = archive.entries.firstIndex(where: { isMainAppInfoPlist($0.nameString) }) else {
            return (nil, nil)
        }
        do {
            let data = try archive.readEntryPayload(index: index, maxBytes: maxInfoPlistBytes)
            let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            guard let dict = plist as? [String: Any] else { return (nil, nil) }
            let bundleID = dict["CFBundleIdentifier"] as? String
            let displayName = (dict["CFBundleDisplayName"] as? String) ?? (dict["CFBundleName"] as? String)
            return (bundleID, displayName)
        } catch {
            log(String(format: L("读取 Info.plist 失败（忽略）：%@"), String(error.localizedDescription)))
            return (nil, nil)
        }
    }

    private static func isMainAppInfoPlist(_ name: String) -> Bool {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
    }
}
