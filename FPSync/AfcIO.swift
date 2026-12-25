import Foundation
import IDevice

/// Small AFC wrapper for the AirFair files and IPA staging.
enum AfcIO {
    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static func describe(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> String {
        let code = err.pointee.code
        if let message = err.pointee.message {
            return "code=\(code) \(String(cString: message))"
        }
        return "code=\(code)"
    }

    static func readFile(client: OpaquePointer, path: String) throws -> Data {
        var file: OpaquePointer? = nil
        if let err = path.withCString({ afc_file_open(client, $0, AfcRdOnly, &file) }) {
            let detail = describe(err)
            idevice_error_free(err)
            throw Failure(message: String(format: L("打开 %@ 失败：%@"), String(path), String(detail)))
        }
        guard let file else { throw Failure(message: String(format: L("AFC 文件句柄为空：%@"), String(path))) }
        defer { if let err = afc_file_close(file) { idevice_error_free(err) } }

        var dataPtr: UnsafeMutablePointer<UInt8>? = nil
        var length = 0
        if let err = afc_file_read_entire(file, &dataPtr, &length) {
            let detail = describe(err)
            idevice_error_free(err)
            throw Failure(message: String(format: L("读取 %@ 失败：%@"), String(path), String(detail)))
        }
        guard let dataPtr, length > 0 else {
            return Data()
        }
        let data = Data(bytes: dataPtr, count: length)
        afc_file_read_data_free(dataPtr, length)
        return data
    }

    static func writeFile(client: OpaquePointer, path: String, data: Data) throws {
        var file: OpaquePointer? = nil
        if let err = path.withCString({ afc_file_open(client, $0, AfcWrOnly, &file) }) {
            let detail = describe(err)
            idevice_error_free(err)
            throw Failure(message: String(format: L("打开 %@ 写入失败：%@"), String(path), String(detail)))
        }
        guard let file else { throw Failure(message: String(format: L("AFC 文件句柄为空：%@"), String(path))) }
        defer { if let err = afc_file_close(file) { idevice_error_free(err) } }

        try data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let chunk = min(64 * 1024, data.count - offset)
                if let err = afc_file_write(file, base + offset, chunk) {
                    let detail = describe(err)
                    idevice_error_free(err)
                    throw Failure(message: String(format: L("写入 %@ 失败：%@"), String(path), String(detail)))
                }
                offset += chunk
            }
        }
    }

    final class WriteHandle {
        let file: OpaquePointer
        let path: String
        init(file: OpaquePointer, path: String) {
            self.file = file
            self.path = path
        }
    }

    static func openWrite(client: OpaquePointer, path: String) throws -> WriteHandle {
        var file: OpaquePointer? = nil
        if let err = path.withCString({ afc_file_open(client, $0, AfcWrOnly, &file) }) {
            let detail = describe(err)
            idevice_error_free(err)
            throw Failure(message: String(format: L("打开 %@ 写入失败：%@"), String(path), String(detail)))
        }
        guard let file else { throw Failure(message: String(format: L("AFC 文件句柄为空：%@"), String(path))) }
        return WriteHandle(file: file, path: path)
    }

    static func write(handle: WriteHandle, data: Data, checkCancelled: (() throws -> Void)? = nil) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress, !data.isEmpty else { return }
            var offset = 0
            while offset < data.count {
                try checkCancelled?()
                let chunk = min(64 * 1024, data.count - offset)
                if let err = afc_file_write(handle.file, base + offset, chunk) {
                    let detail = describe(err)
                    idevice_error_free(err)
                    throw Failure(message: String(format: L("写入 %@ 失败：%@"), String(handle.path), String(detail)))
                }
                offset += chunk
            }
        }
    }

    static func close(handle: WriteHandle) {
        if let err = afc_file_close(handle.file) {
            idevice_error_free(err)
        }
    }

    static func makeDirectory(client: OpaquePointer, path: String) {
        if let err = path.withCString({ afc_make_directory(client, $0) }) {
            idevice_error_free(err)
        }
    }

    static func remove(client: OpaquePointer, path: String) {
        if let err = path.withCString({ afc_remove_path(client, $0) }) {
            idevice_error_free(err)
        }
    }
}
