import CryptoKit
import Foundation

/// CPU/file work only: never capture a kit, transfer, diagnostic store or view.
/// The caller must use SampleRunLifecycle.prepare so Stop cancels AND joins it.
enum SampleFilePreparation {
    static let chunkSize = 64 * 1024

    struct Snapshot: Sendable {
        let data: Data
        let digest: [UInt8]
        var sha256Hex: String { digest.map { String(format: "%02x", $0) }.joined() }
    }

    static func preset(
        byteCount: Int,
        checkCancellation: () throws -> Void = { try Task.checkCancellation() }
    ) throws -> Snapshot {
        precondition(byteCount >= 0)
        try checkCancellation()
        var data = Data(count: byteCount)
        var hasher = SHA256()
        try data.withUnsafeMutableBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return
            }
            var offset = 0
            while offset < byteCount {
                try checkCancellation()
                let count = min(chunkSize, byteCount - offset)
                for index in 0..<count {
                    base[offset + index] = UInt8(truncatingIfNeeded: (offset + index) &* 31 &+ 7)
                }
                try checkCancellation()
                let slice = UnsafeRawBufferPointer(start: base.advanced(by: offset), count: count)
                hasher.update(bufferPointer: slice)
                offset += count
            }
        }
        try checkCancellation()
        return Snapshot(data: data, digest: Array(hasher.finalize()))
    }

    static func sha256File(
        at url: URL,
        checkCancellation: () throws -> Void = { try Task.checkCancellation() }
    ) throws -> String {
        try checkCancellation()
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            try checkCancellation()
            let chunk = try handle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            try checkCancellation()
            hasher.update(data: chunk)
        }
        try checkCancellation()
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
