import Foundation

// MARK: - SRPEncoding

/// How `PasswordManagerBrowserExtensionHelper` expects binary fields encoded in JSON.
public enum SRPEncoding: String, Sendable, Hashable, Codable {
	case base64
	case hex

	/// Encode `data` using this encoding.
	///
	/// - Parameters:
	///   - data: Raw bytes to encode.
	///   - prefix: When `true`, hex mode prepends `0x`; base64 ignores this flag.
	public func encode(_ data: Data, prefix: Bool) -> String {
		switch self {
		case .base64:
			return data.base64EncodedString()
		case .hex:
			let encoded: String = PasswordsCrypto.hexEncode(data)
			return prefix ? "0x\(encoded)" : encoded
		}
	}

	public func decode(_ text: String) throws -> Data {
		switch self {
		case .base64:
			guard let decoded = Data(base64Encoded: text) else {
				throw PasswordsError.protocol("value is not valid base64")
			}
			return decoded

		case .hex:
			guard let decoded = PasswordsCrypto.hexDecode(text) else {
				throw PasswordsError.protocol("value is not valid hex")
			}
			return decoded
		}
	}
}

// MARK: - SRPGroup

/// RFC 5054 appendix A 3072-bit SRP-6a group (`g = 5`) with SHA-256.
public enum SRPGroup {
	/// Group size in bytes (the width `PAD()` targets).
	public static let primeLength: Int = 3072 / 8

	private static let primeHex: String =
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
		+ "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B"
		+ "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9"
		+ "A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6"
		+ "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8"
		+ "FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D"
		+ "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C"
		+ "180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
		+ "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D"
		+ "04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D"
		+ "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226"
		+ "1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
		+ "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC"
		+ "E0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

	public static let prime: BigUInt = BigUInt(hexString: primeHex)!
	public static let generator: BigUInt = BigUInt(5)

	internal static func computeU(clientPublic: BigUInt, serverPublic: BigUInt) -> BigUInt {
		let paddedA: Data = PasswordsCrypto.padLeft(
			PasswordsCrypto.toBytesBE(clientPublic),
			to: primeLength
		)
		let paddedB: Data = PasswordsCrypto.padLeft(
			PasswordsCrypto.toBytesBE(serverPublic),
			to: primeLength
		)
		return PasswordsCrypto.fromBytesBE(PasswordsCrypto.sha256([paddedA, paddedB]))
	}

	internal static func computeK() -> BigUInt {
		let primeBytes: Data = PasswordsCrypto.toBytesBE(prime)
		let paddedGenerator: Data = PasswordsCrypto.padLeft(
			PasswordsCrypto.toBytesBE(generator),
			to: primeLength
		)
		return PasswordsCrypto.fromBytesBE(PasswordsCrypto.sha256([primeBytes, paddedGenerator]))
	}

	internal static func computeX(username: String, pin: String, salt: BigUInt) -> BigUInt {
		let identityHash: Data = PasswordsCrypto.sha256([
			Data(username.utf8),
			Data(":".utf8),
			Data(pin.utf8),
		])
		return PasswordsCrypto.fromBytesBE(
			PasswordsCrypto.sha256([
				PasswordsCrypto.toBytesBE(salt),
				identityHash,
			])
		)
	}

	internal static func computeSharedKey(premaster: BigUInt) -> BigUInt {
		PasswordsCrypto.fromBytesBE(
			PasswordsCrypto.sha256([PasswordsCrypto.toBytesBE(premaster)])
		)
	}

	internal static func computeM(
		username: String,
		salt: BigUInt,
		clientPublic: BigUInt,
		serverPublic: BigUInt,
		sharedKey: BigUInt
	) -> Data {
		let nHash: Data = PasswordsCrypto.sha256([PasswordsCrypto.toBytesBE(prime)])
		let gHash: Data = PasswordsCrypto.sha256([
			PasswordsCrypto.padLeft(PasswordsCrypto.toBytesBE(generator), to: primeLength),
		])
		var groupHash: [UInt8] = Array(repeating: 0, count: 32)
		for index in 0..<32 {
			groupHash[index] = nHash[index] ^ gHash[index]
		}
		return PasswordsCrypto.sha256([
			Data(groupHash),
			PasswordsCrypto.sha256([Data(username.utf8)]),
			PasswordsCrypto.toBytesBE(salt),
			PasswordsCrypto.toBytesBE(clientPublic),
			PasswordsCrypto.toBytesBE(serverPublic),
			PasswordsCrypto.toBytesBE(sharedKey),
		])
	}

	internal static func computeHAMK(
		clientPublic: BigUInt,
		m: Data,
		sharedKey: BigUInt
	) -> Data {
		PasswordsCrypto.sha256([
			PasswordsCrypto.toBytesBE(clientPublic),
			m,
			PasswordsCrypto.toBytesBE(sharedKey),
		])
	}
}

// MARK: - SRPSession

/// Client-side SRP-6a session for `PasswordManagerBrowserExtensionHelper`.
public struct SRPSession: Sendable {
	public let encoding: SRPEncoding
	/// Session identity `I`, already in wire form.
	public let username: String
	/// Ephemeral private key `a`.
	public let clientPrivate: BigUInt
	/// Server public key `B`, learned from the server hello.
	public private(set) var serverPublic: BigUInt?
	/// Salt `s`, learned from the server hello.
	public private(set) var salt: BigUInt?
	/// Shared key `K`, present once the PIN has been processed.
	public private(set) var sharedKey: BigUInt?

	/// Start a fresh handshake with a random 16-byte identity and 32-byte ephemeral private key.
	public init(encoding: SRPEncoding = .base64) {
		self.encoding = encoding
		self.username = encoding.encode(PasswordsCrypto.randomBytes(16), prefix: true)
		self.clientPrivate = PasswordsCrypto.fromBytesBE(PasswordsCrypto.randomBytes(32))
		self.serverPublic = nil
		self.salt = nil
		self.sharedKey = nil
	}

	/// Restore an authenticated session from persisted credentials.
	public init(
		encoding: SRPEncoding,
		username: String,
		sharedKey: BigUInt
	) {
		self.encoding = encoding
		self.username = username
		self.clientPrivate = .zero
		self.serverPublic = nil
		self.salt = nil
		self.sharedKey = sharedKey
	}

	/// Resume a handshake started earlier with explicit parameters.
	public init(
		encoding: SRPEncoding,
		username: String,
		clientPrivate: BigUInt,
		serverPublic: BigUInt,
		salt: BigUInt
	) {
		self.encoding = encoding
		self.username = username
		self.clientPrivate = clientPrivate
		self.serverPublic = serverPublic
		self.salt = salt
		self.sharedKey = nil
	}

	public var hasSharedKey: Bool { sharedKey != nil }

	/// Client public key `A = g^a mod N`.
	public var clientPublic: BigUInt {
		SRPGroup.generator.modPow(clientPrivate, modulus: SRPGroup.prime)
	}

	public func encode(_ data: Data, prefix: Bool) -> String {
		encoding.encode(data, prefix: prefix)
	}

	public func decode(_ text: String) throws -> Data {
		try encoding.decode(text)
	}

	/// Record `B` and `s` received from the server hello.
	public mutating func setServerHello(serverPublic: BigUInt, salt: BigUInt) throws {
		guard !(serverPublic % SRPGroup.prime).isZero else {
			throw PasswordsError.protocol("server public key is a multiple of the group prime")
		}
		self.serverPublic = serverPublic
		self.salt = salt
	}

	/// Derive shared key `K` from the six-digit PIN macOS displayed.
	@discardableResult
	public mutating func deriveSharedKey(pin: String) throws -> BigUInt {
		guard let serverPublic else {
			throw PasswordsError.crypto("handshake state is missing the server public key")
		}
		guard let salt else {
			throw PasswordsError.crypto("handshake state is missing the salt")
		}

		let n: BigUInt = SRPGroup.prime
		let aPub: BigUInt = clientPublic
		let u: BigUInt = SRPGroup.computeU(clientPublic: aPub, serverPublic: serverPublic)
		let k: BigUInt = SRPGroup.computeK()
		let x: BigUInt = SRPGroup.computeX(username: username, pin: pin, salt: salt)

		// S = (B - k * g^x) ^ (a + u * x) mod N, adding N before subtracting so base stays non-negative.
		let kgx: BigUInt = (k * SRPGroup.generator.modPow(x, modulus: n)) % n
		let base: BigUInt = ((n + (serverPublic % n)) - kgx) % n
		let exponent: BigUInt = clientPrivate + (u * x)
		let premaster: BigUInt = base.modPow(exponent, modulus: n)

		let derived: BigUInt = SRPGroup.computeSharedKey(premaster: premaster)
		sharedKey = derived
		return derived
	}

	/// Client proof `M = H(H(N) XOR H(PAD(g)) | H(I) | s | A | B | K)`.
	public func computeM() throws -> Data {
		guard let serverPublic else {
			throw PasswordsError.crypto("handshake state is missing the server public key")
		}
		guard let salt else {
			throw PasswordsError.crypto("handshake state is missing the salt")
		}
		guard let sharedKey else {
			throw PasswordsError.crypto("handshake state is missing the shared key")
		}

		return SRPGroup.computeM(
			username: username,
			salt: salt,
			clientPublic: clientPublic,
			serverPublic: serverPublic,
			sharedKey: sharedKey
		)
	}

	/// Expected server proof `HAMK = H(A | M | K)`.
	public func computeHAMK(m: Data) throws -> Data {
		guard let sharedKey else {
			throw PasswordsError.crypto("handshake state is missing the shared key")
		}
		return SRPGroup.computeHAMK(
			clientPublic: clientPublic,
			m: m,
			sharedKey: sharedKey
		)
	}

	/// Encrypt an encodable JSON request body into `ciphertext || tag || iv`.
	public func seal<T: Encodable>(_ value: T) throws -> Data {
		let plaintext: Data = try JSONEncoder().encode(value)
		return try PasswordsCrypto.seal(key: try aesKey(), plaintext: plaintext)
	}

	/// Decrypt a response body shaped `iv || ciphertext || tag`.
	public func open(_ data: Data) throws -> Data {
		try PasswordsCrypto.open(key: try aesKey(), data: data)
	}

	private func aesKey() throws -> SecretBytes {
		guard let sharedKey else { throw PasswordsError.noSession }
		return try PasswordsCrypto.aesKey(from: sharedKey)
	}
}

// MARK: - SRPServer

/// Verifier side of the SRP-6a handshake, mirroring what Apple's helper computes.
public struct SRPServer: Sendable {
	public let encoding: SRPEncoding
	public let username: String
	public let salt: BigUInt
	public let verifier: BigUInt
	private let serverPrivate: BigUInt
	public private(set) var clientPublic: BigUInt?
	public private(set) var sharedKey: BigUInt?

	public init(
		encoding: SRPEncoding = .base64,
		username: String,
		pin: String,
		salt: BigUInt? = nil
	) {
		let resolvedSalt: BigUInt = salt ?? PasswordsCrypto.fromBytesBE(PasswordsCrypto.randomBytes(16))
		let x: BigUInt = SRPGroup.computeX(username: username, pin: pin, salt: resolvedSalt)
		self.encoding = encoding
		self.username = username
		self.salt = resolvedSalt
		self.verifier = SRPGroup.generator.modPow(x, modulus: SRPGroup.prime)
		self.serverPrivate = PasswordsCrypto.fromBytesBE(PasswordsCrypto.randomBytes(32))
		self.clientPublic = nil
		self.sharedKey = nil
	}

	/// Server public key `B = (k * v + g^b) mod N`.
	public var serverPublic: BigUInt {
		let n: BigUInt = SRPGroup.prime
		let kv: BigUInt = (SRPGroup.computeK() * verifier) % n
		let gb: BigUInt = SRPGroup.generator.modPow(serverPrivate, modulus: n)
		return (kv + gb) % n
	}

	/// Derive shared key `K` from the client's `A`: `S = (A * v^u) ^ b mod N`.
	@discardableResult
	public mutating func deriveSharedKey(clientPublic: BigUInt) throws -> BigUInt {
		let n: BigUInt = SRPGroup.prime
		guard !(clientPublic % n).isZero else {
			throw PasswordsError.protocol("client public key is a multiple of the group prime")
		}

		let u: BigUInt = SRPGroup.computeU(clientPublic: clientPublic, serverPublic: serverPublic)
		let base: BigUInt = (clientPublic * verifier.modPow(u, modulus: n)) % n
		let premaster: BigUInt = base.modPow(serverPrivate, modulus: n)
		let derived: BigUInt = SRPGroup.computeSharedKey(premaster: premaster)

		self.clientPublic = clientPublic
		self.sharedKey = derived
		return derived
	}

	/// Verify the client's proof `M` and return `HAMK`.
	public func verifyClient(m: Data) throws -> Data {
		guard
			let clientPublic,
			let sharedKey
		else {
			throw PasswordsError.crypto("server has not derived the shared key yet")
		}

		let expected: Data = SRPGroup.computeM(
			username: username,
			salt: salt,
			clientPublic: clientPublic,
			serverPublic: serverPublic,
			sharedKey: sharedKey
		)
		guard PasswordsCrypto.constantTimeEqual(m, expected) else {
			throw PasswordsError.incorrectPin
		}
		return SRPGroup.computeHAMK(
			clientPublic: clientPublic,
			m: m,
			sharedKey: sharedKey
		)
	}

	/// Encrypt a reply body in helper-to-client layout (`iv || ciphertext || tag`).
	public func sealReply<T: Encodable>(_ value: T) throws -> Data {
		let plaintext: Data = try JSONEncoder().encode(value)
		let sealed: Data = try PasswordsCrypto.seal(key: try aesKey(), plaintext: plaintext)
		let splitIndex: Int = sealed.count - PasswordsCrypto.ivLength
		var reply: Data = .init(capacity: sealed.count)
		reply.append(sealed.suffix(PasswordsCrypto.ivLength))
		reply.append(sealed.prefix(splitIndex))
		return reply
	}

	/// Decrypt a request body in client-to-helper layout (`ciphertext || tag || iv`).
	public func openRequest(_ data: Data) throws -> Data {
		guard data.count >= PasswordsCrypto.ivLength + PasswordsCrypto.tagLength else {
			throw PasswordsError.crypto("encrypted payload is too short")
		}
		let splitIndex: Int = data.count - PasswordsCrypto.ivLength
		var reordered: Data = .init(capacity: data.count)
		reordered.append(data.suffix(PasswordsCrypto.ivLength))
		reordered.append(data.prefix(splitIndex))
		return try PasswordsCrypto.open(key: try aesKey(), data: reordered)
	}

	public func encode(_ data: Data, prefix: Bool) -> String {
		encoding.encode(data, prefix: prefix)
	}

	public func decode(_ text: String) throws -> Data {
		try encoding.decode(text)
	}

	private func aesKey() throws -> SecretBytes {
		guard let sharedKey else { throw PasswordsError.noSession }
		return try PasswordsCrypto.aesKey(from: sharedKey)
	}
}
