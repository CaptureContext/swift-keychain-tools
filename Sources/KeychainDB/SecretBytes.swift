import Darwin
import Foundation

// MARK: - SecretBytes

/// Byte buffer that zeroes its backing storage on deallocation and redacts debug output.
public struct SecretBytes: Sendable, Equatable, CustomDebugStringConvertible {
	public static func == (lhs: Self, rhs: Self) -> Bool {
		lhs.storage.bytes == rhs.storage.bytes
	}

	private final class Storage: @unchecked Sendable {
		internal var bytes: [UInt8]

		internal init(bytes: [UInt8]) {
			self.bytes = bytes
		}

		deinit {
			let count: Int = bytes.count
			guard count > 0 else { return }
			bytes.withUnsafeMutableBytes { buffer in
				if let baseAddress = buffer.baseAddress {
					_ = memset_s(baseAddress, count, 0, count)
				}
			}
		}
	}

	private let storage: Storage

	public init(_ bytes: [UInt8]) {
		self.storage = Storage(bytes: bytes)
	}

	public init(_ data: Data) {
		self.storage = Storage(bytes: Array(data))
	}

	public var bytes: [UInt8] { storage.bytes }

	public var data: Data { Data(storage.bytes) }

	public var count: Int { storage.bytes.count }

	public var isEmpty: Bool { storage.bytes.isEmpty }

	public var debugDescription: String { "SecretBytes([REDACTED])" }
}

// MARK: - Random bytes & hex helpers

/// Fill a buffer of `count` bytes from the macOS CSPRNG.
public func randomBytes(_ count: Int) -> Data {
	guard count > 0 else { return Data() }
	var bytes: [UInt8] = Array(repeating: 0, count: count)
	arc4random_buf(&bytes, count)
	return Data(bytes)
}

internal func hexEncode(_ data: Data) -> String {
	data.map { String(format: "%02x", $0) }.joined()
}

internal func hexEncode(_ bytes: [UInt8]) -> String {
	bytes.map { String(format: "%02x", $0) }.joined()
}

internal func hexDecode(_ text: String) -> Data? {
	let stripped: String = text.hasPrefix("0x") || text.hasPrefix("0X")
	? String(text.dropFirst(2))
	: text
	guard stripped.count.isMultiple(of: 2) else { return nil }
	var bytes: [UInt8] = []
	bytes.reserveCapacity(stripped.count / 2)
	var index: String.Index = stripped.startIndex
	while index < stripped.endIndex {
		let next: String.Index = stripped.index(index, offsetBy: 2)

		guard let value = UInt8(stripped[index..<next], radix: 16)
		else { return nil }

		bytes.append(value)
		index = next
	}
	return Data(bytes)
}
