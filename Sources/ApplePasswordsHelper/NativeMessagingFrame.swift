import Darwin
import Foundation

// MARK: - NativeMessagingFrame

/// Length-prefixed native messaging framing (32-bit native-endian length header + payload).
public enum NativeMessagingFrame {
	/// Upper bound on frame size (32 MiB) to reject absurd lengths before allocating.
	public static let maxFrameLength: Int = 32 * 1024 * 1024

	/// Encode `body` with its 4-byte native-endian length prefix.
	public static func encode(_ body: Data) throws -> Data {
		guard body.count <= maxFrameLength, let length = UInt32(exactly: body.count) else {
			throw PasswordsError.io(context: "frame encode", reason: "frame is too large to send")
		}
		var nativeLength: UInt32 = length
		var out: Data = .init(capacity: 4 + body.count)
		withUnsafeBytes(of: &nativeLength) { out.append(contentsOf: $0) }
		out.append(body)
		return out
	}

	/// Decode one frame starting at `offset`, advancing `offset`.
	///
	/// Returns `nil` only when `offset == data.count` (clean EOF between frames).
	public static func decode(from data: Data, offset: inout Int) throws -> Data? {
		guard offset < data.count else { return nil }
		guard data.count - offset >= 4 else {
			throw PasswordsError.io(context: "frame decode", reason: "unexpected EOF in frame header")
		}

		let headerSlice: Data = data[offset..<(offset + 4)]
		let length: Int = headerSlice.withUnsafeBytes { raw in
			Int(raw.loadUnaligned(as: UInt32.self))
		}
		offset += 4

		guard length <= maxFrameLength else {
			throw PasswordsError.io(
				context: "frame decode",
				reason: "frame length \(length) exceeds the \(maxFrameLength)-byte limit"
			)
		}
		guard data.count - offset >= length else {
			throw PasswordsError.io(context: "frame decode", reason: "unexpected EOF in frame body")
		}

		let body: Data = Data(data[offset..<(offset + length)])
		offset += length
		return body
	}

	/// Write a length-prefixed frame to a POSIX file descriptor.
	public static func write(to fileDescriptor: Int32, body: Data) throws {
		let frame: Data = try encode(body)
		try writeAll(to: fileDescriptor, data: frame)
	}

	/// Read a single length-prefixed frame from a POSIX file descriptor.
	///
	/// Returns `nil` when the peer closes cleanly between frames.
	public static func read(from fileDescriptor: Int32) throws -> Data? {
		guard let header = try readExactOrEOF(from: fileDescriptor, count: 4, allowZeroBytes: true) else {
			return nil
		}

		let length: Int = header.withUnsafeBytes { raw in
			Int(raw.loadUnaligned(as: UInt32.self))
		}
		guard length <= maxFrameLength else {
			throw PasswordsError.io(
				context: "frame read",
				reason: "frame length \(length) exceeds the \(maxFrameLength)-byte limit"
			)
		}
		if length == 0 {
			return Data()
		}
		guard let body = try readExactOrEOF(from: fileDescriptor, count: length, allowZeroBytes: false) else {
			throw PasswordsError.io(context: "frame read", reason: "unexpected EOF in frame body")
		}
		return body
	}

	internal static func writeAll(to fileDescriptor: Int32, data: Data) throws {
		guard !data.isEmpty else { return }
		try data.withUnsafeBytes { raw in
			guard let base = raw.baseAddress else { return }
			var written: Int = 0
			while written < data.count {
				let count: Int = Darwin.write(fileDescriptor, base.advanced(by: written), data.count - written)
				if count < 0 {
					let err: Int32 = errno
					if err == EINTR {
						continue
					}
					if err == EAGAIN || err == EWOULDBLOCK {
						throw PasswordsError.io(context: "write", reason: "timed out")
					}
					if err == EPIPE {
						throw PasswordsError.helperExited
					}
					throw PasswordsError.io(context: "write", reason: String(cString: strerror(err)))
				}
				written += count
			}
		}
	}

	private static func readExactOrEOF(
		from fileDescriptor: Int32,
		count: Int,
		allowZeroBytes: Bool
	) throws -> Data? {
		var buffer: [UInt8] = Array(repeating: 0, count: count)
		var totalRead: Int = 0

		while totalRead < count {
			let result: Int = buffer.withUnsafeMutableBytes { raw in
				guard let base = raw.baseAddress else { return -1 }
				return Darwin.read(fileDescriptor, base.advanced(by: totalRead), count - totalRead)
			}
			if result == 0 {
				if totalRead == 0, allowZeroBytes {
					return nil
				}
				throw PasswordsError.io(context: "read", reason: "unexpected EOF")
			}
			if result < 0 {
				let err: Int32 = errno
				if err == EINTR {
					continue
				}
				if err == EAGAIN || err == EWOULDBLOCK {
					throw PasswordsError.io(context: "read", reason: "timed out")
				}
				throw PasswordsError.io(context: "read", reason: String(cString: strerror(err)))
			}
			totalRead += result
		}
		return Data(buffer)
	}
}
