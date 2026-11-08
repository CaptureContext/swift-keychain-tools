import CommonCrypto
import CryptoKit
import Foundation

// MARK: - KeychainCrypto

/// Keychain database cryptography: PBKDF2-HMAC-SHA1, 3DES-EDE3-CBC, Apple key wrap, and blob signatures.
public enum KeychainCrypto {
	public static let blobMagic: UInt32 = 0xfade_0711
	public static let blobVersionMacOS10_0: UInt32 = 0x0000_0100
	public static let blobVersionMacOS10_1: UInt32 = 0x0000_0101
	public static let blobVersionPartition: UInt32 = 0x0000_0200
	public static let defaultBlobVersion: UInt32 = blobVersionMacOS10_0

	public static let blockSize: Int = 8
	public static let keyLength: Int = 24
	public static let saltLength: Int = 20
	public static let pbkdf2Iterations: UInt32 = 1000
	public static let dbBlobLength: Int = 92
	public static let keyBlobLength: Int = 136
	public static let ssgpHeaderLength: Int = 28

	/// Fixed IV used for the outer pass of Apple's custom key wrapping.
	public static let magicCMSIV: Data = Data([0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05])
	public static let ssgpMagic: Data = Data("ssgp".utf8)

	/// Derive the 24-byte 3DES master key from `password` and `salt`.
	public static func masterKey(password: Data, salt: Data) throws -> SecretBytes {
		try pbkdf2HMACSHA1(
			password: password,
			salt: salt,
			iterations: pbkdf2Iterations,
			derivedLength: keyLength
		)
	}

	internal static func pbkdf2HMACSHA1(
		password: Data,
		salt: Data,
		iterations: UInt32,
		derivedLength: Int
	) throws -> SecretBytes {
		var derived: [UInt8] = Array(repeating: 0, count: derivedLength)
		let passwordBytes: [Int8] = password.map { Int8(bitPattern: $0) }
		let saltBytes: [UInt8] = Array(salt)

		let status: Int32 = passwordBytes.withUnsafeBufferPointer { pwPtr in
			saltBytes.withUnsafeBufferPointer { saltPtr in
				derived.withUnsafeMutableBufferPointer { outPtr in
					CCKeyDerivationPBKDF(
						CCPBKDFAlgorithm(kCCPBKDF2),
						pwPtr.baseAddress,
						pwPtr.count,
						saltPtr.baseAddress,
						saltPtr.count,
						CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
						iterations,
						outPtr.baseAddress,
						outPtr.count
					)
				}
			}
		}
		guard status == kCCSuccess else {
			throw KeychainError.crypto("PBKDF2 key derivation failed")
		}
		return SecretBytes(derived)
	}

	/// 3DES-EDE3-CBC decrypt with CSSM/PKCS#7 padding verification.
	public static func decrypt(
		key: Data,
		iv: Data,
		data: Data
	) throws -> Data {
		guard key.count == keyLength else {
			throw KeychainError.crypto("3DES key must be 24 bytes")
		}
		guard iv.count == blockSize else {
			throw KeychainError.crypto("3DES IV must be 8 bytes")
		}
		guard !data.isEmpty, data.count.isMultiple(of: blockSize) else {
			throw KeychainError.crypto("ciphertext length is not a multiple of the block size")
		}

		var output: [UInt8] = Array(repeating: 0, count: data.count)
		var outLength: Int = 0
		let status: CCCryptorStatus = key.withUnsafeBytes { keyRaw in
			iv.withUnsafeBytes { ivRaw in
				data.withUnsafeBytes { dataRaw in
					output.withUnsafeMutableBytes { outRaw in
						CCCrypt(
							CCOperation(kCCDecrypt),
							CCAlgorithm(kCCAlgorithm3DES),
							CCOptions(0),
							keyRaw.baseAddress,
							key.count,
							ivRaw.baseAddress,
							dataRaw.baseAddress,
							data.count,
							outRaw.baseAddress,
							outRaw.count,
							&outLength
						)
					}
				}
			}
		}
		guard status == kCCSuccess, outLength == data.count else {
			throw KeychainError.crypto("3DES decryption failed")
		}

		let pad: Int = Int(output[output.count - 1])
		guard pad > 0, pad <= blockSize, pad <= output.count else {
			throw KeychainError.wrongPassword
		}
		for index in (output.count - pad)..<output.count {
			if Int(output[index]) != pad {
				throw KeychainError.wrongPassword
			}
		}
		return Data(output.prefix(output.count - pad))
	}

	/// 3DES-EDE3-CBC encrypt with CSSM/PKCS#7 padding.
	public static func encrypt(
		key: Data,
		iv: Data,
		data: Data
	) throws -> Data {
		guard key.count == keyLength else {
			throw KeychainError.crypto("3DES key must be 24 bytes")
		}
		guard iv.count == blockSize else {
			throw KeychainError.crypto("3DES IV must be 8 bytes")
		}

		let pad: Int = blockSize - (data.count % blockSize)
		var input: [UInt8] = Array(data)
		input.append(contentsOf: repeatElement(UInt8(pad), count: pad))

		var output: [UInt8] = Array(repeating: 0, count: input.count)
		var outLength: Int = 0
		let status: CCCryptorStatus = key.withUnsafeBytes { keyRaw in
			iv.withUnsafeBytes { ivRaw in
				input.withUnsafeBytes { inputRaw in
					output.withUnsafeMutableBytes { outRaw in
						CCCrypt(
							CCOperation(kCCEncrypt),
							CCAlgorithm(kCCAlgorithm3DES),
							CCOptions(0),
							keyRaw.baseAddress,
							key.count,
							ivRaw.baseAddress,
							inputRaw.baseAddress,
							input.count,
							outRaw.baseAddress,
							outRaw.count,
							&outLength
						)
					}
				}
			}
		}
		guard status == kCCSuccess, outLength == input.count else {
			throw KeychainError.crypto("3DES encryption failed")
		}
		return Data(output)
	}

	/// Sign blob chunks using legacy BSafe HMAC for version `0x100` and standard HMAC-SHA1 otherwise.
	public static func signBlob(
		version: UInt32,
		key: Data,
		chunks: [Data]
	) -> Data {
		if version == blobVersionMacOS10_0 {
			return legacyHMACSHA1(key: key, chunks: chunks)
		}
		var mac: HMAC<Insecure.SHA1> = .init(key: SymmetricKey(data: key))
		for chunk in chunks {
			mac.update(data: chunk)
		}
		return Data(mac.finalize())
	}

	/// Apple's `CSSM_ALGID_SHA1HMAC_LEGACY` ("BSafe bug compatibility").
	///
	/// Each chunk updates the running SHA-1 context with `k_ipad || chunk`, finalizes `inner`,
	/// resets, and updates `k_opad || inner` without finalizing until after the loop completes.
	public static func legacyHMACSHA1(key: Data, chunks: [Data]) -> Data {
		var kIpad: [UInt8] = Array(repeating: 0x36, count: 64)
		var kOpad: [UInt8] = Array(repeating: 0x5c, count: 64)
		let keyBytes: [UInt8] = Array(key)
		for index in 0..<min(keyBytes.count, 64) {
			kIpad[index] = keyBytes[index] ^ 0x36
			kOpad[index] = keyBytes[index] ^ 0x5c
		}

		var context: Insecure.SHA1 = .init()
		for chunk in chunks {
			context.update(data: kIpad)
			context.update(data: chunk)
			let inner: Data = Data(context.finalize())
			context = Insecure.SHA1()
			context.update(data: kOpad)
			context.update(data: inner)
		}
		return Data(context.finalize())
	}

	/// Unwrap a 24-byte symmetric item key using Apple's two-pass reversed 3DES-CBC scheme.
	public static func unwrapKey(
		encryptionKey: Data,
		iv: Data,
		wrapped: Data
	) throws -> SecretBytes {
		let material: SecretBytes = try unwrapBlob(
			encryptionKey: encryptionKey,
			iv: iv,
			wrapped: wrapped
		)
		guard material.count == keyLength else {
			throw KeychainError.crypto("unwrapped key is not 24 bytes")
		}
		return material
	}

	/// Unwrap key material of any length (24-byte item key or PKCS#8 private key).
	public static func unwrapBlob(
		encryptionKey: Data,
		iv: Data,
		wrapped: Data
	) throws -> SecretBytes {
		var outer: [UInt8] = Array(try decrypt(key: encryptionKey, iv: magicCMSIV, data: wrapped))
		guard outer.count >= blockSize + 2 * blockSize else {
			throw KeychainError.crypto("wrapped key is too short")
		}
		outer.reverse()

		let embeddedIV: Data = Data(outer[0..<blockSize])
		let innerCiphertext: Data = Data(outer[blockSize...])
		let effectiveIV: Data = embeddedIV == iv ? embeddedIV : iv

		let inner: [UInt8] = Array(try decrypt(key: encryptionKey, iv: effectiveIV, data: innerCiphertext))
		guard inner.count >= 4 else {
			throw KeychainError.crypto("unwrapped key has no descriptive-data length")
		}
		let descriptiveLength: Int = Int(readBE32(inner, at: 0))
		let keyStart: Int = 4 + descriptiveLength
		guard inner.count > keyStart else {
			throw KeychainError.crypto("unwrapped key is too short")
		}
		return SecretBytes(Array(inner[keyStart...]))
	}

	/// Wrap a 24-byte item key using Apple's two-pass reversed 3DES-CBC scheme.
	public static func wrapKey(
		encryptionKey: Data,
		iv: Data,
		key: Data
	) throws -> Data {
		guard key.count == keyLength else {
			throw KeychainError.crypto("item key must be 24 bytes")
		}
		return try wrapBlob(encryptionKey: encryptionKey, iv: iv, key: key)
	}

	/// Wrap key material of arbitrary length using Apple's two-pass reversed 3DES-CBC scheme.
	public static func wrapBlob(
		encryptionKey: Data,
		iv: Data,
		key: Data
	) throws -> Data {
		guard iv.count == blockSize else {
			throw KeychainError.crypto("3DES IV must be 8 bytes")
		}

		var inner: Data = .init(capacity: 4 + key.count)
		appendBE32(0, to: &inner)
		inner.append(key)

		var buffer: [UInt8] = Array(iv)
		buffer.append(contentsOf: try encrypt(key: encryptionKey, iv: iv, data: inner))
		buffer.reverse()
		return try encrypt(key: encryptionKey, iv: magicCMSIV, data: Data(buffer))
	}
}

// MARK: - DbKeys

/// `DbBlob::PrivateBlob`: database encryption key, signing key, and opaque private ACL.
public struct DbKeys: Sendable, Equatable {
	public let encryptionKey: SecretBytes
	public let signingKey: SecretBytes
	public let privateACL: Data

	public init(
		encryptionKey: SecretBytes,
		signingKey: SecretBytes,
		privateACL: Data
	) {
		self.encryptionKey = encryptionKey
		self.signingKey = signingKey
		self.privateACL = privateACL
	}

	public static func parse(_ plain: Data) throws -> Self {
		guard plain.count >= KeychainCrypto.keyLength + 20 else {
			throw KeychainError.crypto("database key blob is too short")
		}
		let bytes: [UInt8] = Array(plain)
		return Self(
			encryptionKey: SecretBytes(Array(bytes[0..<KeychainCrypto.keyLength])),
			signingKey: SecretBytes(Array(bytes[KeychainCrypto.keyLength..<(KeychainCrypto.keyLength + 20)])),
			privateACL: Data(bytes[(KeychainCrypto.keyLength + 20)...])
		)
	}

	public func toData() -> Data {
		var output: Data = .init(capacity: KeychainCrypto.keyLength + 20 + privateACL.count)
		output.append(encryptionKey.data)
		output.append(signingKey.data)
		output.append(privateACL)
		return output
	}
}

// MARK: - DbBlob

/// Metadata record database blob holding PBKDF2 salt, IV, lock settings, and encrypted database keys.
public struct DbBlob: Sendable, Equatable {
	private static let signatureOffset: Int = 72

	public var version: UInt32
	public var startCryptoBlob: UInt32
	public var totalLength: UInt32
	public var randomSignature: Data
	public var sequence: UInt32
	public var idleTimeout: UInt32
	public var lockOnSleep: Bool
	public var parametersPadding: Data
	public var salt: Data
	public var iv: Data
	public var blobSignature: Data
	public var publicACL: Data
	public var cryptoBlob: Data

	public init(
		version: UInt32,
		startCryptoBlob: UInt32,
		totalLength: UInt32,
		randomSignature: Data,
		sequence: UInt32,
		idleTimeout: UInt32,
		lockOnSleep: Bool,
		parametersPadding: Data,
		salt: Data,
		iv: Data,
		blobSignature: Data,
		publicACL: Data,
		cryptoBlob: Data
	) {
		self.version = version
		self.startCryptoBlob = startCryptoBlob
		self.totalLength = totalLength
		self.randomSignature = randomSignature
		self.sequence = sequence
		self.idleTimeout = idleTimeout
		self.lockOnSleep = lockOnSleep
		self.parametersPadding = parametersPadding
		self.salt = salt
		self.iv = iv
		self.blobSignature = blobSignature
		self.publicACL = publicACL
		self.cryptoBlob = cryptoBlob
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		guard bytes.count >= KeychainCrypto.dbBlobLength else {
			throw KeychainError.format("database blob is shorter than its fixed header")
		}
		let magic: UInt32 = readBE32(bytes, at: 0)
		guard magic == KeychainCrypto.blobMagic else {
			throw KeychainError.format(
				String(format: "database blob magic is 0x%08x, expected 0x%08x", magic, KeychainCrypto.blobMagic)
			)
		}

		let startCryptoBlob: UInt32 = readBE32(bytes, at: 8)
		let totalLength: UInt32 = readBE32(bytes, at: 12)
		guard
			Int(startCryptoBlob) >= KeychainCrypto.dbBlobLength,
			totalLength >= startCryptoBlob,
			Int(totalLength) <= bytes.count
		else {
			throw KeychainError.format("database blob offsets are inconsistent")
		}

		return Self(
			version: readBE32(bytes, at: 4),
			startCryptoBlob: startCryptoBlob,
			totalLength: totalLength,
			randomSignature: Data(bytes[16..<32]),
			sequence: readBE32(bytes, at: 32),
			idleTimeout: readBE32(bytes, at: 36),
			lockOnSleep: bytes[40] != 0,
			parametersPadding: Data(bytes[41..<44]),
			salt: Data(bytes[44..<64]),
			iv: Data(bytes[64..<72]),
			blobSignature: Data(bytes[72..<92]),
			publicACL: Data(bytes[KeychainCrypto.dbBlobLength..<Int(startCryptoBlob)]),
			cryptoBlob: Data(bytes[Int(startCryptoBlob)..<Int(totalLength)])
		)
	}

	public func toData() -> Data {
		let computedStart: UInt32 = UInt32(KeychainCrypto.dbBlobLength + publicACL.count)
		let computedTotal: UInt32 = computedStart + UInt32(cryptoBlob.count)

		var output: Data = .init(capacity: Int(computedTotal))
		appendBE32(KeychainCrypto.blobMagic, to: &output)
		appendBE32(version, to: &output)
		appendBE32(computedStart, to: &output)
		appendBE32(computedTotal, to: &output)
		output.append(randomSignature)
		appendBE32(sequence, to: &output)
		appendBE32(idleTimeout, to: &output)
		output.append(lockOnSleep ? 1 : 0)
		output.append(parametersPadding)
		output.append(salt)
		output.append(iv)
		output.append(blobSignature)
		output.append(publicACL)
		output.append(cryptoBlob)
		return output
	}

	public func unlock(password: Data) throws -> DbKeys {
		let master: SecretBytes = try KeychainCrypto.masterKey(password: password, salt: salt)
		let plain: Data = try KeychainCrypto.decrypt(key: master.data, iv: iv, data: cryptoBlob)
		return try DbKeys.parse(plain)
	}

	public mutating func seal(password: Data, keys: DbKeys) throws {
		let master: SecretBytes = try KeychainCrypto.masterKey(password: password, salt: salt)
		cryptoBlob = try KeychainCrypto.encrypt(key: master.data, iv: iv, data: keys.toData())
		startCryptoBlob = UInt32(KeychainCrypto.dbBlobLength + publicACL.count)
		totalLength = startCryptoBlob + UInt32(cryptoBlob.count)
		sign(signingKey: keys.signingKey.data)
	}

	public mutating func sign(signingKey: Data) {
		blobSignature = Data(repeating: 0, count: 20)
		let bytes: Data = toData()
		blobSignature = KeychainCrypto.signBlob(
			version: version,
			key: signingKey,
			chunks: Self.signedChunks(bytes)
		)
	}

	public func verify(signingKey: Data) -> Bool {
		let bytes: Data = toData()
		let computed: Data = KeychainCrypto.signBlob(
			version: version,
			key: signingKey,
			chunks: Self.signedChunks(bytes)
		)
		return computed == blobSignature
	}

	private static func signedChunks(_ bytes: Data) -> [Data] {
		[
			Data(bytes.prefix(signatureOffset)),
			Data(bytes.dropFirst(KeychainCrypto.dbBlobLength)),
		]
	}
}

// MARK: - PublicACL

public enum PublicACL: Sendable, Hashable {
	case parsed(ACLBlob)
	case raw(Data)

	public static func parse(_ data: Data) -> Self {
		if let blob = try? ACLBlob.parse(data), blob.toData() == data {
			return .parsed(blob)
		}
		return .raw(data)
	}

	public func toData() -> Data {
		switch self {
		case let .parsed(blob): blob.toData()
		case let .raw(data): data
		}
	}

	public var count: Int {
		switch self {
		case let .parsed(blob): blob.encodedLength
		case let .raw(data): data.count
		}
	}

	public var isEmpty: Bool { count == 0 }

	public var itemName: String? {
		guard case let .parsed(blob) = self else { return nil }
		return blob.itemName
	}

	public var trustedPaths: [String] {
		guard case let .parsed(blob) = self else { return [] }
		return blob.trustedPaths
	}

	public var trustedApplications: [TrustedApplication]? {
		guard case let .parsed(blob) = self else { return nil }
		return blob.trustedApplications
	}

	public var applicationAccess: ApplicationAccess? {
		guard case let .parsed(blob) = self else { return nil }
		return blob.applicationAccess
	}
}

// MARK: - KeyBlob

/// Wrapped key blob stored inside symmetric-key or private-key records.
public struct KeyBlob: Sendable, Equatable {
	private static let signatureOffset: Int = 116

	public var version: UInt32
	public var startCryptoBlob: UInt32
	public var totalLength: UInt32
	public var iv: Data
	public var header: KeyHeader
	public var wrapped: WrappedKeyFields
	public var blobSignature: Data
	public var publicACL: PublicACL
	public var cryptoBlob: Data

	public init(
		version: UInt32,
		startCryptoBlob: UInt32,
		totalLength: UInt32,
		iv: Data,
		header: KeyHeader,
		wrapped: WrappedKeyFields,
		blobSignature: Data,
		publicACL: PublicACL,
		cryptoBlob: Data
	) {
		self.version = version
		self.startCryptoBlob = startCryptoBlob
		self.totalLength = totalLength
		self.iv = iv
		self.header = header
		self.wrapped = wrapped
		self.blobSignature = blobSignature
		self.publicACL = publicACL
		self.cryptoBlob = cryptoBlob
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		guard bytes.count >= KeychainCrypto.keyBlobLength else {
			throw KeychainError.format("key blob is shorter than its fixed header")
		}
		let magic: UInt32 = readBE32(bytes, at: 0)
		guard magic == KeychainCrypto.blobMagic else {
			throw KeychainError.format(
				String(format: "key blob magic is 0x%08x, expected 0x%08x", magic, KeychainCrypto.blobMagic)
			)
		}

		let startCryptoBlob: UInt32 = readBE32(bytes, at: 8)
		let totalLength: UInt32 = readBE32(bytes, at: 12)
		guard
			Int(startCryptoBlob) >= KeychainCrypto.keyBlobLength,
			totalLength >= startCryptoBlob,
			Int(totalLength) <= bytes.count
		else {
			throw KeychainError.format("key blob offsets are inconsistent")
		}

		return Self(
			version: readBE32(bytes, at: 4),
			startCryptoBlob: startCryptoBlob,
			totalLength: totalLength,
			iv: Data(bytes[16..<24]),
			header: try KeyHeader.parse(Data(bytes[24..<100])),
			wrapped: try WrappedKeyFields.parse(Data(bytes[100..<116])),
			blobSignature: Data(bytes[116..<136]),
			publicACL: PublicACL.parse(Data(bytes[KeychainCrypto.keyBlobLength..<Int(startCryptoBlob)])),
			cryptoBlob: Data(bytes[Int(startCryptoBlob)..<Int(totalLength)])
		)
	}

	public func toData() -> Data {
		let aclData: Data = publicACL.toData()
		let computedStart: UInt32 = UInt32(KeychainCrypto.keyBlobLength + aclData.count)
		let computedTotal: UInt32 = computedStart + UInt32(cryptoBlob.count)

		var output: Data = .init(capacity: Int(computedTotal))
		appendBE32(KeychainCrypto.blobMagic, to: &output)
		appendBE32(version, to: &output)
		appendBE32(computedStart, to: &output)
		appendBE32(computedTotal, to: &output)
		output.append(iv)
		header.write(to: &output)
		wrapped.write(to: &output)
		output.append(blobSignature)
		output.append(aclData)
		output.append(cryptoBlob)
		return output
	}

	public func unwrapKey(encryptionKey: Data) throws -> SecretBytes {
		try KeychainCrypto.unwrapKey(
			encryptionKey: encryptionKey,
			iv: iv,
			wrapped: cryptoBlob
		)
	}

	public mutating func sign(signingKey: Data) {
		blobSignature = Data(repeating: 0, count: 20)
		let bytes: Data = toData()
		blobSignature = KeychainCrypto.signBlob(
			version: version,
			key: signingKey,
			chunks: Self.signedChunks(bytes)
		)
	}

	public func verify(signingKey: Data) -> Bool {
		let bytes: Data = toData()
		let computed: Data = KeychainCrypto.signBlob(
			version: version,
			key: signingKey,
			chunks: Self.signedChunks(bytes)
		)
		return computed == blobSignature
	}

	private static func signedChunks(_ bytes: Data) -> [Data] {
		[
			Data(bytes.prefix(signatureOffset)),
			Data(bytes.dropFirst(KeychainCrypto.keyBlobLength)),
		]
	}
}

// MARK: - SSGP

/// Encrypted password item payload (`ssgp` magic + 16-byte label + 8-byte IV + ciphertext).
public struct SSGP: Sendable, Equatable {
	/// Full 20-byte label (`ssgp` + 16-byte random identifier) matching the key record's `Label`.
	public let label: Data
	public let iv: Data
	public let ciphertext: Data

	public init(label: Data, iv: Data, ciphertext: Data) {
		self.label = label
		self.iv = iv
		self.ciphertext = ciphertext
	}

	public static func parse(_ data: Data) throws -> Self {
		guard data.count > KeychainCrypto.ssgpHeaderLength else {
			throw KeychainError.format("item has no secure-storage payload")
		}
		guard data.prefix(4) == KeychainCrypto.ssgpMagic else {
			throw KeychainError.format("item payload is not a secure-storage group")
		}
		let bytes: [UInt8] = Array(data)
		return Self(
			label: Data(bytes[0..<20]),
			iv: Data(bytes[20..<28]),
			ciphertext: Data(bytes[KeychainCrypto.ssgpHeaderLength...])
		)
	}

	public func toData() -> Data {
		var output: Data = .init(capacity: KeychainCrypto.ssgpHeaderLength + ciphertext.count)
		output.append(label)
		output.append(iv)
		output.append(ciphertext)
		return output
	}

	public static func seal(
		label: Data,
		iv: Data,
		itemKey: Data,
		secret: Data
	) throws -> Self {
		Self(
			label: label,
			iv: iv,
			ciphertext: try KeychainCrypto.encrypt(key: itemKey, iv: iv, data: secret)
		)
	}

	public func open(itemKey: Data) throws -> SecretBytes {
		SecretBytes(try KeychainCrypto.decrypt(key: itemKey, iv: iv, data: ciphertext))
	}

	public var labelHex: String {
		hexEncode(Data(label.dropFirst(4)))
	}
}
