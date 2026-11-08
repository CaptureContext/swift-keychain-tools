import CryptoKit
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

// MARK: - PasswordsCrypto

/// Hashing, big-integer serialization, and asymmetric AES-128-GCM framing for the Passwords helper.
public enum PasswordsCrypto {
	/// Length of the AES-GCM initialization vector in bytes.
	///
	/// The helper uses 16-byte IVs rather than GCM's standard 12-byte nonce.
	public static let ivLength: Int = 16

	/// Length of the AES-128 key derived from the front of the SRP shared key.
	public static let aesKeyLength: Int = 16

	/// Length of the AES-GCM authentication tag in bytes.
	public static let tagLength: Int = 16

	/// SHA-256 over the concatenation of `parts`.
	public static func sha256(_ parts: [Data]) -> Data {
		var hasher: SHA256 = .init()
		for part in parts {
			hasher.update(data: part)
		}
		return Data(hasher.finalize())
	}

	/// Fill a buffer of `count` bytes from the macOS CSPRNG.
	public static func randomBytes(_ count: Int) -> Data {
		guard count > 0 else { return Data() }
		var bytes: [UInt8] = Array(repeating: 0, count: count)
		arc4random_buf(&bytes, count)
		return Data(bytes)
	}

	/// Minimal-length big-endian bytes where zero encodes as empty data.
	public static func toBytesBE(_ value: BigUInt) -> Data {
		value.bigEndianBytes
	}

	/// Interpret big-endian bytes as an unsigned integer.
	public static func fromBytesBE(_ data: Data) -> BigUInt {
		BigUInt(bigEndianBytes: data)
	}

	/// Right-align `data` in a `length`-byte buffer, zero-padding on the left.
	///
	/// Inputs longer than `length` are truncated to their leading `length` bytes,
	/// matching the reference `pad` behavior.
	public static func padLeft(_ data: Data, to length: Int) -> Data {
		var output: [UInt8] = Array(repeating: 0, count: length)
		let take: Int = min(data.count, length)
		let offset: Int = max(0, length - data.count)
		data.withUnsafeBytes { raw in
			for index in 0..<take {
				output[offset + index] = raw[index]
			}
		}
		return Data(output)
	}

	/// Derive the 16-byte AES key from the front of the SRP shared key's minimal big-endian form.
	public static func aesKey(from sharedKey: BigUInt) throws -> SecretBytes {
		let bytes: Data = toBytesBE(sharedKey)
		guard bytes.count >= aesKeyLength else {
			throw PasswordsError.crypto("SRP shared key is too short to derive an AES key")
		}
		return SecretBytes(bytes.prefix(aesKeyLength))
	}

	/// Encrypt a request body with a fresh 16-byte IV.
	///
	/// Wire layout for client-to-helper requests is `ciphertext || tag || iv`.
	public static func seal(
		key: SecretBytes,
		plaintext: Data
	) throws -> Data {
		try seal(
			key: key,
			plaintext: plaintext,
			iv: randomBytes(ivLength)
		)
	}

	/// Encrypt a request body with a caller-supplied 16-byte IV (for deterministic test vectors).
	///
	/// Wire layout for client-to-helper requests is `ciphertext || tag || iv`.
	public static func seal(
		key: SecretBytes,
		plaintext: Data,
		iv: Data
	) throws -> Data {
		guard key.count == aesKeyLength else {
			throw PasswordsError.crypto("invalid AES key length")
		}
		guard iv.count == ivLength else {
			throw PasswordsError.crypto("initialization vector must be 16 bytes")
		}

		let symmetricKey: SymmetricKey = .init(data: key.data)
		let nonce: AES.GCM.Nonce
		do {
			nonce = try AES.GCM.Nonce(data: iv)
		} catch {
			throw PasswordsError.crypto("initialization vector must be 16 bytes")
		}

		let sealedBox: AES.GCM.SealedBox
		do {
			sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: nonce)
		} catch {
			throw PasswordsError.crypto("failed to encrypt request payload")
		}

		var output: Data = .init(capacity: sealedBox.ciphertext.count + sealedBox.tag.count + iv.count)
		output.append(sealedBox.ciphertext)
		output.append(sealedBox.tag)
		output.append(iv)
		return output
	}

	/// Decrypt a response body with layout `iv || ciphertext || tag`.
	public static func open(
		key: SecretBytes,
		data: Data
	) throws -> Data {
		guard key.count == aesKeyLength else {
			throw PasswordsError.crypto("invalid AES key length")
		}
		guard data.count >= ivLength + tagLength else {
			throw PasswordsError.crypto("encrypted payload is too short")
		}

		let iv: Data = data.prefix(ivLength)
		let body: Data = data.dropFirst(ivLength)
		let ciphertext: Data = body.dropLast(tagLength)
		let tag: Data = body.suffix(tagLength)

		let symmetricKey: SymmetricKey = .init(data: key.data)
		do {
			let nonce: AES.GCM.Nonce = try AES.GCM.Nonce(data: iv)
			let box: AES.GCM.SealedBox = try AES.GCM.SealedBox(
				nonce: nonce,
				ciphertext: ciphertext,
				tag: tag
			)
			return try AES.GCM.open(box, using: symmetricKey)
		} catch {
			throw PasswordsError.crypto("failed to decrypt response payload (stale session key?)")
		}
	}

	/// Constant-time byte comparison for proof values.
	public static func constantTimeEqual(_ left: Data, _ right: Data) -> Bool {
		guard left.count == right.count else { return false }
		var diff: UInt8 = 0
		for (a, b) in zip(left, right) {
			diff |= a ^ b
		}
		return diff == 0
	}

	/// Strip leading zero bytes for big-integer byte comparisons.
	public static func trimLeadingZeros(_ data: Data) -> Data {
		guard let firstNonZero = data.firstIndex(where: { $0 != 0 }) else {
			return Data()
		}
		return Data(data[firstNonZero...])
	}

	/// Lowercase hexadecimal representation.
	public static func hexEncode(_ data: Data) -> String {
		data.map { String(format: "%02x", $0) }.joined()
	}

	/// Decode hexadecimal bytes, accepting an optional `0x` prefix.
	public static func hexDecode(_ text: String) -> Data? {
		let stripped: String = text.hasPrefix("0x") || text.hasPrefix("0X")
		? String(text.dropFirst(2))
		: text
		guard stripped.count.isMultiple(of: 2) else { return nil }

		var bytes: [UInt8] = []
		bytes.reserveCapacity(stripped.count / 2)
		var index: String.Index = stripped.startIndex
		while index < stripped.endIndex {
			let next: String.Index = stripped.index(index, offsetBy: 2)
			guard let value = UInt8(stripped[index..<next], radix: 16) else { return nil }
			bytes.append(value)
			index = next
		}
		return Data(bytes)
	}
}
