import Foundation

struct SINFProcessOutcome {
    let data: Data
    let modified: Bool
}

struct SINFDecrypted {
    let clear: [UInt8]
    let user: [UInt8]
    let key: [UInt8]
    let name: String
    let iviv: [UInt8]
    let trailerLength: Int
}

struct SINFAtom {
    var type: String
    var payload: [UInt8]
}

enum SINFAtomCodec {
    /// clear 内（"itun" magic 之后）的 atom 位置；样本最后一个 name atom 会被 8 字节零尾截断。
    struct InnerAtom {
        let type: String
        let payloadOffset: Int
        let payloadLength: Int
        let declaredPayloadLength: Int
        let truncated: Bool
    }

    static func beU32(_ bytes: [UInt8], _ offset: Int) -> Int {
        (Int(bytes[offset]) << 24) | (Int(bytes[offset + 1]) << 16) | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
    }

    static func typeString(_ bytes: [UInt8], _ offset: Int) -> String {
        String(decoding: bytes[offset..<(offset + 4)], as: UTF8.self)
    }

    static func parse(_ bytes: [UInt8]) throws -> [SINFAtom] {
        var atoms: [SINFAtom] = []
        var offset = 0
        while offset < bytes.count {
            guard offset + 8 <= bytes.count else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("atom 头部被截断（偏移 %d）"), Int(offset)))
            }
            let size = beU32(bytes, offset)
            let type = typeString(bytes, offset + 4)
            guard size >= 8, offset + size <= bytes.count else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("atom %@ 大小无效（偏移 %d，大小 %d）"), String(type), Int(offset), Int(size)))
            }
            atoms.append(SINFAtom(type: type, payload: Array(bytes[(offset + 8)..<(offset + size)])))
            offset += size
        }
        return atoms
    }

    static func serialize(_ atoms: [SINFAtom]) throws -> [UInt8] {
        var out: [UInt8] = []
        for atom in atoms {
            let typeBytes = Array(atom.type.utf8)
            guard typeBytes.count == 4 else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("atom 类型不是 4 字节：%@"), String(atom.type)))
            }
            let size = atom.payload.count + 8
            guard size <= Int(UInt32.max) else {
                throw IPAPersonalizerError.sinfMalformed(L("atom 过大"))
            }
            let s = UInt32(size)
            out.append(UInt8((s >> 24) & 0xFF))
            out.append(UInt8((s >> 16) & 0xFF))
            out.append(UInt8((s >> 8) & 0xFF))
            out.append(UInt8(s & 0xFF))
            out.append(contentsOf: typeBytes)
            out.append(contentsOf: atom.payload)
        }
        return out
    }

    static func parseInner(_ clear: [UInt8]) throws -> [InnerAtom] {
        guard clear.count >= 4, Array(clear[0..<4]) == Array("itun".utf8) else {
            throw IPAPersonalizerError.sinfNotC1F2
        }
        var atoms: [InnerAtom] = []
        var offset = 4
        while offset < clear.count {
            guard offset + 8 <= clear.count else {
                if clear[offset...].allSatisfy({ $0 == 0 }) { break }
                throw IPAPersonalizerError.sinfMalformed(String(format: L("内部 atom 头部被截断（偏移 %d）"), Int(offset)))
            }
            let size = beU32(clear, offset)
            let type = typeString(clear, offset + 4)
            guard size >= 8 else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("内部 atom %@ 大小无效（偏移 %d，大小 %d）"), String(type), Int(offset), Int(size)))
            }
            let payloadOffset = offset + 8
            let declaredPayload = size - 8
            if payloadOffset + declaredPayload <= clear.count {
                atoms.append(InnerAtom(type: type, payloadOffset: payloadOffset, payloadLength: declaredPayload, declaredPayloadLength: declaredPayload, truncated: false))
                offset = payloadOffset + declaredPayload
            } else if payloadOffset <= clear.count && type == "name" {
                // 样本 priv 尾部 8 个零被剥出密文，导致 name atom 声明长度比密文内可用的多 8 字节。
                atoms.append(InnerAtom(type: type, payloadOffset: payloadOffset, payloadLength: clear.count - payloadOffset, declaredPayloadLength: declaredPayload, truncated: true))
                offset = clear.count
            } else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("内部 atom %@ 越界（偏移 %d）"), String(type), Int(offset)))
            }
        }
        return atoms
    }
}

enum SINFProcessor {
    static let targetUser: [UInt8] = [0xE3, 0xCF, 0xAE, 0x50]
    static let targetKey: [UInt8] = [0x00, 0x00, 0x00, 0x02]
    static let targetBuyer = "Anonymous"

    private struct Parsed {
        let rootChildren: [SINFAtom]
        let schiIndex: Int
        let schiAtoms: [SINFAtom]
        let userIndex: Int
        let keyIndex: Int
        let ivivIndex: Int
        let nameIndex: Int
        let privIndex: Int
    }

    /// 解析并解密 SINF；校验 c1f2 明文布局。失败时抛出中文可读错误。
    /// Read only the outer selector / buyer name without decrypting `priv`.
    /// Used to classify c1f2 (3uTools) packages vs aid-native packages.
    static func outerIdentity(sinfData: Data) throws -> (user: Data, key: Data, name: String) {
        let parsed = try parseStructure([UInt8](sinfData))
        return (Data(parsed.schiAtoms[parsed.userIndex].payload),
                Data(parsed.schiAtoms[parsed.keyIndex].payload),
                String(decoding: cString(parsed.schiAtoms[parsed.nameIndex].payload), as: UTF8.self))
    }

    static func decrypt(sinfData: Data, credentialHex: String) throws -> SINFDecrypted {
        let parsed = try parseStructure([UInt8](sinfData))
        return try decrypt(parsed: parsed, credentialHex: credentialHex)
    }

    static func process(sinfData: Data,
                        credentialHex: String,
                        sourceCredentialHex: String? = nil,
                        log: (String) -> Void) throws -> SINFProcessOutcome {
        let originalBytes = [UInt8](sinfData)
        let parsed = try parseStructure(originalBytes)
        let targetCredentialHex = credentialHex
        let trimmedSource = sourceCredentialHex?.trimmingCharacters(in: .whitespacesAndNewlines)
        var usableSource = (trimmedSource?.isEmpty ?? true) ? nil : trimmedSource
        if let candidate = usableSource,
           candidate.lowercased() != targetCredentialHex.lowercased(),
           (try? credentialBytes(candidate)) == nil {
            log(L("提供的源凭证格式无效（需 32 位十六进制），已忽略"))
            usableSource = nil
        }

        // 先尝试目标凭证（c1f2）。只有“凭证不对”才回退到源凭证；
        // 结构损坏等错误直接抛出，避免被误报成源凭证错误。
        var decrypted: SINFDecrypted?
        var usedTargetCredential = false
        var targetError: Error?
        do {
            decrypted = try decrypt(parsed: parsed, credentialHex: targetCredentialHex)
            usedTargetCredential = true
        } catch let error as IPAPersonalizerError {
            if case .sinfNotC1F2 = error {
                targetError = error
            } else {
                throw error
            }
        } catch {
            throw error
        }
        if decrypted == nil,
           let usableSource,
           usableSource.lowercased() != targetCredentialHex.lowercased() {
            do {
                decrypted = try decrypt(parsed: parsed, credentialHex: usableSource)
                log(L("c1f2 无法解开 priv，改用提供的源凭证解密"))
            } catch {
                throw IPAPersonalizerError.sourceCredentialMismatch
            }
        }
        guard let decrypted else {
            throw targetError ?? IPAPersonalizerError.sinfNotC1F2
        }
        let clear = decrypted.clear
        let innerAtoms = try SINFAtomCodec.parseInner(clear)

        let outerNamePayload = parsed.schiAtoms[parsed.nameIndex].payload
        let outerNameC = cString(outerNamePayload)
        let outerUser = parsed.schiAtoms[parsed.userIndex].payload
        let outerKey = parsed.schiAtoms[parsed.keyIndex].payload
        let targetNameBytes = Array(targetBuyer.utf8)
        let outerIsTarget = outerUser == targetUser && outerKey == targetKey && outerNameC == targetNameBytes

        var innerIsTarget = true
        for atom in innerAtoms {
            let payload = Array(clear[atom.payloadOffset..<(atom.payloadOffset + atom.payloadLength)])
            if atom.type == "name" {
                if cString(payload) != targetNameBytes { innerIsTarget = false }
            } else if atom.type == "user" || atom.type == "key " {
                // 4 字节的是 selector；16 字节的 key 是 work key，必须保留。
                if atom.payloadLength == 4 {
                    let wanted = atom.type == "user" ? targetUser : targetKey
                    if payload != wanted { innerIsTarget = false }
                }
            }
        }

        if usedTargetCredential && outerIsTarget && innerIsTarget {
            log(L("外层 selector/name 已是目标值，解密校验通过，跳过修改"))
            return SINFProcessOutcome(data: sinfData, modified: false)
        }
        if !usedTargetCredential {
            log(L("将用 c1f2 重新加密 priv 并改写 selector/name"))
        }

        let credential = try credentialBytes(targetCredentialHex)
        let credKey = Data(SINFKeybagCrypto.xorCredential(credential))
        let iviv = parsed.schiAtoms[parsed.ivivIndex].payload
        guard iviv.count == 16 else {
            throw IPAPersonalizerError.sinfMalformed(String(format: L("iviv 长度不是 16 字节（%d）"), Int(iviv.count)))
        }

        // 重建 clear：保留原顺序、work key/iviv/tmpr/righ/vers，仅改 user/key selector 与 name。
        var newClear: [UInt8] = Array("itun".utf8)
        for atom in innerAtoms {
            let oldPayload = Array(clear[atom.payloadOffset..<(atom.payloadOffset + atom.payloadLength)])
            var newPayload = oldPayload
            if atom.type == "name" {
                newPayload = makeNamePayload(oldLength: oldPayload.count)
            } else if (atom.type == "user" || atom.type == "key "), oldPayload.count == 4 {
                newPayload = atom.type == "user" ? targetUser : targetKey
            }
            let atomType = Array(atom.type.utf8)
            guard atomType.count == 4 else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("内部 atom 类型无效：%@"), String(atom.type)))
            }
            // 保留原 atom 声明的 payload 长度（含被 8 字节零尾截断的 name），只在长度变化时调整。
            let delta = newPayload.count - atom.payloadLength
            let declaredPayloadLength = max(atom.declaredPayloadLength + delta, newPayload.count)
            let size = UInt32(declaredPayloadLength + 8)
            newClear.append(UInt8((size >> 24) & 0xFF))
            newClear.append(UInt8((size >> 16) & 0xFF))
            newClear.append(UInt8((size >> 8) & 0xFF))
            newClear.append(UInt8(size & 0xFF))
            newClear.append(contentsOf: atomType)
            newClear.append(contentsOf: newPayload)
        }
        while newClear.count % 16 != 0 { newClear.append(0) }

        // 新 IV 使用新的 outer name C 字符串 + 原 outer iviv。
        let newIV = Array(try SINFKeybagCrypto.md5(Data(targetNameBytes + iviv)))
        let newCipherData = try SINFKeybagCrypto.aes128CBC(Data(newClear), key: credKey, iv: Data(newIV), encrypt: true)
        var newPriv = Array(newCipherData)
        if decrypted.trailerLength == 8 {
            newPriv.append(contentsOf: [UInt8](repeating: 0, count: 8))
        }

        var newSchiAtoms = parsed.schiAtoms
        newSchiAtoms[parsed.userIndex].payload = targetUser
        newSchiAtoms[parsed.keyIndex].payload = targetKey
        newSchiAtoms[parsed.nameIndex].payload = makeNamePayload(oldLength: outerNamePayload.count)
        newSchiAtoms[parsed.privIndex].payload = newPriv

        var newRootChildren = parsed.rootChildren
        newRootChildren[parsed.schiIndex].payload = try SINFAtomCodec.serialize(newSchiAtoms)
        let finalBytes = try SINFAtomCodec.serialize([SINFAtom(type: "sinf", payload: try SINFAtomCodec.serialize(newRootChildren))])
        let finalData = Data(finalBytes)

        // 自校验：重新解析并用新 outer 字段解密，明文必须逐字节一致。
        let checkParsed = try parseStructure(finalBytes)
        let checkDecrypted = try decrypt(parsed: checkParsed, credentialHex: targetCredentialHex)
        guard checkDecrypted.clear == newClear else {
            throw IPAPersonalizerError.cryptoFailed(L("priv 重新加密后的自校验明文不一致"))
        }
        guard checkParsed.schiAtoms[checkParsed.userIndex].payload == targetUser,
              checkParsed.schiAtoms[checkParsed.keyIndex].payload == targetKey,
              cString(checkParsed.schiAtoms[checkParsed.nameIndex].payload) == targetNameBytes else {
            throw IPAPersonalizerError.cryptoFailed(L("重新个性化后的 selector 自校验失败"))
        }
        log(L("已更新 selector 为 user=e3cfae50 key=00000002 name=Anonymous，priv 自校验通过"))
        return SINFProcessOutcome(data: finalData, modified: true)
    }

    private static func parseStructure(_ bytes: [UInt8]) throws -> Parsed {
        let roots = try SINFAtomCodec.parse(bytes)
        guard roots.count == 1, roots[0].type == "sinf" else {
            throw IPAPersonalizerError.sinfMalformed(L("缺少 sinf 根 atom"))
        }
        let rootChildren = try SINFAtomCodec.parse(roots[0].payload)
        let schiIndices = rootChildren.indices.filter { rootChildren[$0].type == "schi" }
        guard schiIndices.count == 1 else {
            throw IPAPersonalizerError.sinfMalformed(String(format: L("sinf 内应有且仅有一个 schi（实际 %d）"), Int(schiIndices.count)))
        }
        let schiIndex = schiIndices[0]
        let schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
        func uniqueIndex(_ type: String) throws -> Int {
            let matches = schiAtoms.indices.filter { schiAtoms[$0].type == type }
            guard matches.count == 1 else {
                throw IPAPersonalizerError.sinfMalformed(String(format: L("schi 内应有且仅有一个 %@ atom（实际 %d）"), String(type), Int(matches.count)))
            }
            return matches[0]
        }
        return Parsed(
            rootChildren: rootChildren,
            schiIndex: schiIndex,
            schiAtoms: schiAtoms,
            userIndex: try uniqueIndex("user"),
            keyIndex: try uniqueIndex("key "),
            ivivIndex: try uniqueIndex("iviv"),
            nameIndex: try uniqueIndex("name"),
            privIndex: try uniqueIndex("priv")
        )
    }

    private static func decrypt(parsed: Parsed, credentialHex: String) throws -> SINFDecrypted {
        let user = parsed.schiAtoms[parsed.userIndex].payload
        let key = parsed.schiAtoms[parsed.keyIndex].payload
        let iviv = parsed.schiAtoms[parsed.ivivIndex].payload
        let namePayload = parsed.schiAtoms[parsed.nameIndex].payload
        let privPayload = parsed.schiAtoms[parsed.privIndex].payload
        guard iviv.count == 16 else {
            throw IPAPersonalizerError.sinfMalformed(String(format: L("iviv 长度不是 16 字节（%d）"), Int(iviv.count)))
        }
        guard user.count == 4, key.count == 4 else {
            throw IPAPersonalizerError.sinfMalformed(L("user/key selector 长度不是 4 字节"))
        }
        let credential = try credentialBytes(credentialHex)
        let credKey = Data(SINFKeybagCrypto.xorCredential(credential))
        let nameC = cString(namePayload)
        let iv = try SINFKeybagCrypto.md5(Data(nameC + iviv))
        let (cipher, trailer) = try splitPriv(privPayload)
        let clearData = try SINFKeybagCrypto.aes128CBC(cipher, key: credKey, iv: iv, encrypt: false)
        let clear = Array(clearData)
        let innerAtoms = try SINFAtomCodec.parseInner(clear)
        try validateInnerAtoms(innerAtoms)
        return SINFDecrypted(
            clear: clear,
            user: user,
            key: key,
            name: String(decoding: nameC, as: UTF8.self),
            iviv: iviv,
            trailerLength: trailer
        )
    }

    /// Validates the decrypted inner atom layout by name rather than fixed offsets,
    /// so SINF records with a different atom order or version still work.
    private static func validateInnerAtoms(_ atoms: [SINFAtomCodec.InnerAtom]) throws {
        // `key ` 可能同时出现 4 字节 selector 和 16 字节 work key，必须按长度找后者。
        guard atoms.contains(where: { $0.type == "key " && $0.payloadLength == 16 }) else {
            throw IPAPersonalizerError.sinfMalformed(L("priv 明文缺少 16 字节 key atom"))
        }
        guard atoms.contains(where: { $0.type == "iviv" && $0.payloadLength == 16 }) else {
            throw IPAPersonalizerError.sinfMalformed(L("priv 明文缺少 16 字节 iviv atom"))
        }
        guard atoms.contains(where: { $0.type == "name" && $0.payloadLength > 0 }) else {
            throw IPAPersonalizerError.sinfMalformed(L("priv 明文缺少 name atom"))
        }
    }

    private static func splitPriv(_ payload: [UInt8]) throws -> (cipher: Data, trailer: Int) {
        if payload.count > 0 && payload.count % 16 == 0 {
            return (Data(payload), 0)
        }
        if payload.count > 8 && (payload.count - 8) % 16 == 0 {
            guard payload.suffix(8).allSatisfy({ $0 == 0 }) else {
                throw IPAPersonalizerError.sinfMalformed(L("priv 尾部 8 字节不是零填充"))
            }
            return (Data(payload.prefix(payload.count - 8)), 8)
        }
        throw IPAPersonalizerError.sinfMalformed(String(format: L("priv 长度不受支持（%d 字节）"), Int(payload.count)))
    }

    private static func cString(_ bytes: [UInt8]) -> [UInt8] {
        if let zero = bytes.firstIndex(of: 0) { return Array(bytes[..<zero]) }
        return bytes
    }

    private static func makeNamePayload(oldLength: Int) -> [UInt8] {
        let name = Array(targetBuyer.utf8)
        if oldLength <= name.count { return name }
        return name + [UInt8](repeating: 0, count: oldLength - name.count)
    }

    static func credentialBytes(_ hex: String) throws -> Data {
        let chars = Array(hex.utf8)
        guard chars.count == 32 else {
            throw IPAPersonalizerError.cryptoFailed(L("credential 必须是 32 位十六进制"))
        }
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48
            case 65...70: return c - 55
            case 97...102: return c - 87
            default: return nil
            }
        }
        var out: [UInt8] = []
        out.reserveCapacity(16)
        var i = 0
        while i < chars.count {
            guard let hi = nibble(chars[i]), let lo = nibble(chars[i + 1]) else {
                throw IPAPersonalizerError.cryptoFailed(L("credential 含非十六进制字符"))
            }
            out.append((hi << 4) | lo)
            i += 2
        }
        return Data(out)
    }
}
