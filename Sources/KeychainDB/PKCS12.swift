import CommonCrypto
import CryptoKit
import Foundation

// MARK: - PKCS12Identity

/// One certificate and private-key pair decoded from combined PEM or PKCS#12/PFX.
public struct PKCS12Identity: Sendable, Equatable {
	/// Leaf X.509 certificate, DER-encoded.
	public let certificate: Data
	/// Matching private key as PKCS#8 `PrivateKeyInfo`, DER-encoded.
	public let privateKey: Data
	/// Friendly name from PKCS#12 attributes, when present.
	public let friendlyName: String?

	public init(
		certificate: Data,
		privateKey: Data,
		friendlyName: String? = nil
	) {
		self.certificate = certificate
		self.privateKey = privateKey
		self.friendlyName = friendlyName
	}

	/// Decode a combined PEM containing a certificate and an unencrypted PKCS#8 or PKCS#1 RSA key.
	public static func fromPEM(_ data: Data) throws -> Self {
		Self(
			certificate: try DER.pemBlock(data, label: DER.pemCertificate),
			privateKey: try DER.decodePrivateKey(data),
			friendlyName: nil
		)
	}

	/// Encode as a certificate followed by an unencrypted PKCS#8 private key in PEM.
	public func toPEM() -> String {
		DER.toPEM(label: DER.pemCertificate, der: certificate)
			+ DER.toPEM(label: DER.pemPrivateKey, der: privateKey)
	}

	/// Encode as a DER PKCS#12/PFX container.
	public func toPKCS12(password: String) throws -> Data {
		try PKCS12.encode(self, password: password)
	}

	/// Encode as a PEM-wrapped PKCS#12/PFX container.
	public func toPKCS12PEM(password: String) throws -> String {
		DER.toPEM(label: DER.pemPKCS12, der: try toPKCS12(password: password))
	}
}

// MARK: - PKCS12

/// Pure Swift + CommonCrypto RFC 7292 PKCS#12/PFX encoder and decoder (no Security framework).
public enum PKCS12 {
	// PKCS#7 / CMS OIDs
	private static let oidData: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01])
	private static let oidEncryptedData: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06])

	// PKCS#12 Bag OIDs
	private static let oidKeyBag: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01])
	private static let oidPKCS8ShroudedKeyBag: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02])
	private static let oidCertBag: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03])
	private static let oidX509Certificate: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01])

	// PKCS#9 Attribute OIDs
	private static let oidFriendlyName: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14])
	private static let oidLocalKeyID: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15])

	// Hash / PRF OIDs
	private static let oidSHA1: Data = Data([0x2b, 0x0e, 0x03, 0x02, 0x1a])
	private static let oidSHA256: Data = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
	private static let oidHMACWithSHA1: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07])
	private static let oidHMACWithSHA256: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09])

	// PBE / PBES2 OIDs
	private static let oidPBES2: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d])
	private static let oidPBKDF2: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c])
	private static let oidAES128CBC: Data = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02])
	private static let oidAES192CBC: Data = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16])
	private static let oidAES256CBC: Data = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a])
	private static let oidDESEDE3CBC: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07])
	private static let oidPBEWithSHA1And3Key3DES: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03])
	private static let oidPBEWithSHA1And40BitRC2: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06])

	/// Whether `data` looks like a combined PEM holding a certificate and unencrypted private key.
	public static func isCombinedPEM(_ data: Data) -> Bool {
		guard let text = String(bytes: data, encoding: .utf8) else { return false }
		return text.contains("-----BEGIN CERTIFICATE-----")
			&& (text.contains("-----BEGIN PRIVATE KEY-----") || text.contains("-----BEGIN RSA PRIVATE KEY-----"))
	}

	/// Auto-detect and decode either combined PEM or DER/PEM PKCS#12.
	public static func decodeIdentity(_ data: Data, password: String?) throws -> PKCS12Identity {
		if isCombinedPEM(data) {
			return try PKCS12Identity.fromPEM(data)
		}
		guard let password else {
			throw KeychainError.other("a PKCS#12 identity requires a password")
		}
		return try decode(try DER.pemOrDER(data), password: password)
	}

	/// Decode a DER PKCS#12/PFX container containing a single private-key/certificate identity.
	public static func decode(_ data: Data, password: String) throws -> PKCS12Identity {
		let bytes: [UInt8] = Array(data)
		let pfx: DERTLV = try DER.readTagged(bytes, at: 0, expected: DERTag.sequence)
		let version: DERTLV = try DER.readTagged(bytes, at: pfx.start, expected: DERTag.integer)
		guard version.contents(in: bytes) == Data([3]) else {
			throw KeychainError.other("unsupported PKCS#12 version")
		}

		let authSafe: DERTLV = try DER.readTagged(bytes, at: version.next, expected: DERTag.sequence)
		let authSafeOID: DERTLV = try DER.readTagged(bytes, at: authSafe.start, expected: DERTag.oid)
		guard authSafeOID.contents(in: bytes) == oidData else {
			throw KeychainError.other("unsupported PKCS#12 authSafe content type")
		}
		let authSafeExplicit: DERTLV = try DER.readTagged(bytes, at: authSafeOID.next, expected: DERTag.context0)
		let authSafeOctets: DERTLV = try DER.readTagged(bytes, at: authSafeExplicit.start, expected: DERTag.octetString)
		let authSafeBytes: Data = authSafeOctets.contents(in: bytes)

		if authSafe.next < pfx.end {
			let macData: DERTLV = try DER.readTagged(bytes, at: authSafe.next, expected: DERTag.sequence)
			try verifyMAC(macData: macData, bytes: bytes, authSafeBytes: authSafeBytes, password: password)
		}

		var keys: [(key: Data, localKeyID: Data?, friendlyName: String?)] = []
		var certs: [(cert: Data, localKeyID: Data?, friendlyName: String?)] = []

		let safeBytes: [UInt8] = Array(authSafeBytes)
		let authenticatedSafe: DERTLV = try DER.readTagged(safeBytes, at: 0, expected: DERTag.sequence)
		var contentOffset: Int = authenticatedSafe.start
		while contentOffset < authenticatedSafe.end {
			let contentInfo: DERTLV = try DER.readTagged(safeBytes, at: contentOffset, expected: DERTag.sequence)
			let contentType: DERTLV = try DER.readTagged(safeBytes, at: contentInfo.start, expected: DERTag.oid)
			let contentExplicit: DERTLV = try DER.readTagged(safeBytes, at: contentType.next, expected: DERTag.context0)

			let safeContentsData: Data
			if contentType.contents(in: safeBytes) == oidData {
				let octets: DERTLV = try DER.readTagged(safeBytes, at: contentExplicit.start, expected: DERTag.octetString)
				safeContentsData = octets.contents(in: safeBytes)
			} else if contentType.contents(in: safeBytes) == oidEncryptedData {
				safeContentsData = try decryptEncryptedData(
					bytes: safeBytes,
					at: contentExplicit.start,
					password: password
				)
			} else {
				contentOffset = contentInfo.next
				continue
			}

			try parseSafeContents(
				safeContentsData,
				password: password,
				keys: &keys,
				certs: &certs
			)
			contentOffset = contentInfo.next
		}

		guard !keys.isEmpty else {
			throw KeychainError.other("the PKCS#12 container has no private key with a matching certificate")
		}
		guard keys.count == 1 else {
			throw KeychainError.other("the PKCS#12 container contains more than one identity")
		}

		let entry = keys[0]
		let matchingCert: (cert: Data, localKeyID: Data?, friendlyName: String?)?
		if let keyID = entry.localKeyID {
			matchingCert = certs.first { $0.localKeyID == keyID } ?? certs.first
		} else {
			matchingCert = certs.first
		}
		guard let leaf = matchingCert else {
			throw KeychainError.other("the PKCS#12 private key has no matching leaf certificate")
		}

		let friendlyName: String? = entry.friendlyName ?? leaf.friendlyName
		return PKCS12Identity(
			certificate: leaf.cert,
			privateKey: entry.key,
			friendlyName: (friendlyName?.isEmpty == false) ? friendlyName : nil
		)
	}

	/// Encode one identity into a DER PKCS#12/PFX container using PBES2 (AES-256-CBC + PBKDF2-HMAC-SHA256) and HMAC-SHA256 MAC.
	public static func encode(_ identity: PKCS12Identity, password: String) throws -> Data {
		let parsedCert: X509CertificateDER = try .parse(identity.certificate)
		let keyID: Data = parsedCert.publicKeyHash
		let alias: String = identity.friendlyName ?? "identity"

		let attributes: Data = encodeBagAttributes(friendlyName: alias, localKeyID: keyID)

		// CertSafeBag
		var certBagValue: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidX509Certificate, to: &certBagValue)
		DER.appendElement(
			tag: DERTag.context0,
			contents: DER.encodeElement(tag: DERTag.octetString, contents: identity.certificate),
			to: &certBagValue
		)
		let certBagSeq: Data = DER.encodeElement(tag: DERTag.sequence, contents: certBagValue)

		var certSafeBagBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidCertBag, to: &certSafeBagBody)
		DER.appendElement(tag: DERTag.context0, contents: certBagSeq, to: &certSafeBagBody)
		certSafeBagBody.append(attributes)
		let certSafeContents: Data = DER.encodeElement(
			tag: DERTag.sequence,
			contents: DER.encodeElement(tag: DERTag.sequence, contents: certSafeBagBody)
		)

		// EncryptedData ContentInfo for certs
		let (certAlgID, certCiphertext): (Data, Data) = try encryptPBES2AES256CBC(
			plaintext: certSafeContents,
			password: password
		)
		var encContentInfo: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidData, to: &encContentInfo)
		encContentInfo.append(certAlgID)
		DER.appendElement(tag: 0x80, contents: certCiphertext, to: &encContentInfo)

		var encDataBody: Data = .init()
		DER.appendElement(tag: DERTag.integer, contents: Data([0]), to: &encDataBody)
		DER.appendElement(tag: DERTag.sequence, contents: encContentInfo, to: &encDataBody)
		var certContentInfoBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidEncryptedData, to: &certContentInfoBody)
		DER.appendElement(
			tag: DERTag.context0,
			contents: DER.encodeElement(tag: DERTag.sequence, contents: encDataBody),
			to: &certContentInfoBody
		)
		let certContentInfo: Data = DER.encodeElement(tag: DERTag.sequence, contents: certContentInfoBody)

		// ShroudedKeyBag
		let (keyAlgID, keyCiphertext): (Data, Data) = try encryptPBES2AES256CBC(
			plaintext: identity.privateKey,
			password: password
		)
		var encryptedKeyInfo: Data = .init()
		encryptedKeyInfo.append(keyAlgID)
		DER.appendElement(tag: DERTag.octetString, contents: keyCiphertext, to: &encryptedKeyInfo)
		let shroudedKeySeq: Data = DER.encodeElement(tag: DERTag.sequence, contents: encryptedKeyInfo)

		var keySafeBagBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidPKCS8ShroudedKeyBag, to: &keySafeBagBody)
		DER.appendElement(tag: DERTag.context0, contents: shroudedKeySeq, to: &keySafeBagBody)
		keySafeBagBody.append(attributes)
		let keySafeContents: Data = DER.encodeElement(
			tag: DERTag.sequence,
			contents: DER.encodeElement(tag: DERTag.sequence, contents: keySafeBagBody)
		)

		var keyContentInfoBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidData, to: &keyContentInfoBody)
		DER.appendElement(
			tag: DERTag.context0,
			contents: DER.encodeElement(tag: DERTag.octetString, contents: keySafeContents),
			to: &keyContentInfoBody
		)
		let keyContentInfo: Data = DER.encodeElement(tag: DERTag.sequence, contents: keyContentInfoBody)

		// AuthenticatedSafe
		var safeContentsList: Data = .init()
		safeContentsList.append(certContentInfo)
		safeContentsList.append(keyContentInfo)
		let authSafeBytes: Data = DER.encodeElement(tag: DERTag.sequence, contents: safeContentsList)

		var authSafeInfoBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidData, to: &authSafeInfoBody)
		DER.appendElement(
			tag: DERTag.context0,
			contents: DER.encodeElement(tag: DERTag.octetString, contents: authSafeBytes),
			to: &authSafeInfoBody
		)
		let authSafeInfo: Data = DER.encodeElement(tag: DERTag.sequence, contents: authSafeInfoBody)

		// MacData (HMAC-SHA256 with PKCS#12 KDF)
		let macSalt: Data = randomBytes(16)
		let macIterations: Int = 2048
		let macKey: Data = pkcs12KDF(
			password: password,
			salt: macSalt,
			iterations: macIterations,
			id: 3,
			length: 32,
			useSHA256: true
		)
		let macDigest: Data = Data(HMAC<SHA256>.authenticationCode(for: authSafeBytes, using: SymmetricKey(data: macKey)))

		var sha256AlgBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidSHA256, to: &sha256AlgBody)
		DER.appendElement(tag: DERTag.null, contents: Data(), to: &sha256AlgBody)
		var digestInfoBody: Data = .init()
		DER.appendElement(tag: DERTag.sequence, contents: sha256AlgBody, to: &digestInfoBody)
		DER.appendElement(tag: DERTag.octetString, contents: macDigest, to: &digestInfoBody)

		var macDataBody: Data = .init()
		DER.appendElement(tag: DERTag.sequence, contents: digestInfoBody, to: &macDataBody)
		DER.appendElement(tag: DERTag.octetString, contents: macSalt, to: &macDataBody)
		DER.appendElement(tag: DERTag.integer, contents: encodeDERInteger(macIterations), to: &macDataBody)
		let macDataSeq: Data = DER.encodeElement(tag: DERTag.sequence, contents: macDataBody)

		// PFX
		var pfxBody: Data = .init()
		DER.appendElement(tag: DERTag.integer, contents: Data([3]), to: &pfxBody)
		pfxBody.append(authSafeInfo)
		pfxBody.append(macDataSeq)
		return DER.encodeElement(tag: DERTag.sequence, contents: pfxBody)
	}

	// MARK: - Internal helpers

	private static func verifyMAC(
		macData: DERTLV,
		bytes: [UInt8],
		authSafeBytes: Data,
		password: String
	) throws {
		let digestInfo: DERTLV = try DER.readTagged(bytes, at: macData.start, expected: DERTag.sequence)
		let algSeq: DERTLV = try DER.readTagged(bytes, at: digestInfo.start, expected: DERTag.sequence)
		let algOID: DERTLV = try DER.readTagged(bytes, at: algSeq.start, expected: DERTag.oid)
		let digestOctets: DERTLV = try DER.readTagged(bytes, at: algSeq.next, expected: DERTag.octetString)
		let macSaltTLV: DERTLV = try DER.readTagged(bytes, at: digestInfo.next, expected: DERTag.octetString)
		let iterations: Int
		if macSaltTLV.next < macData.end {
			let iterTLV: DERTLV = try DER.readTagged(bytes, at: macSaltTLV.next, expected: DERTag.integer)
			iterations = decodeDERInteger(iterTLV.contents(in: bytes))
		} else {
			iterations = 1
		}

		let expectedMAC: Data = digestOctets.contents(in: bytes)
		let salt: Data = macSaltTLV.contents(in: bytes)
		let computedMAC: Data
		if algOID.contents(in: bytes) == oidSHA1 {
			let key: Data = pkcs12KDF(password: password, salt: salt, iterations: iterations, id: 3, length: 20, useSHA256: false)
			computedMAC = Data(HMAC<Insecure.SHA1>.authenticationCode(for: authSafeBytes, using: SymmetricKey(data: key)))
		} else if algOID.contents(in: bytes) == oidSHA256 {
			let key: Data = pkcs12KDF(password: password, salt: salt, iterations: iterations, id: 3, length: 32, useSHA256: true)
			computedMAC = Data(HMAC<SHA256>.authenticationCode(for: authSafeBytes, using: SymmetricKey(data: key)))
		} else {
			throw KeychainError.other("unsupported PKCS#12 MAC digest algorithm")
		}

		guard computedMAC == expectedMAC else {
			throw KeychainError.other("could not decode PKCS#12: MAC verification failed (wrong password)")
		}
	}

	private static func decryptEncryptedData(
		bytes: [UInt8],
		at offset: Int,
		password: String
	) throws -> Data {
		let encData: DERTLV = try DER.readTagged(bytes, at: offset, expected: DERTag.sequence)
		let version: DERTLV = try DER.readTagged(bytes, at: encData.start, expected: DERTag.integer)
		let encContentInfo: DERTLV = try DER.readTagged(bytes, at: version.next, expected: DERTag.sequence)
		let contentType: DERTLV = try DER.readTagged(bytes, at: encContentInfo.start, expected: DERTag.oid)
		let algID: DERTLV = try DER.readTagged(bytes, at: contentType.next, expected: DERTag.sequence)
		let encContent: DERTLV = try DER.read(bytes, at: algID.next)
		let ciphertext: Data = encContent.contents(in: bytes)
		return try decryptPBE(
			algorithmBytes: bytes,
			algorithmTLV: algID,
			ciphertext: ciphertext,
			password: password
		)
	}

	private static func parseSafeContents(
		_ data: Data,
		password: String,
		keys: inout [(key: Data, localKeyID: Data?, friendlyName: String?)],
		certs: inout [(cert: Data, localKeyID: Data?, friendlyName: String?)]
	) throws {
		let bytes: [UInt8] = Array(data)
		let seq: DERTLV = try DER.readTagged(bytes, at: 0, expected: DERTag.sequence)
		var offset: Int = seq.start
		while offset < seq.end {
			let bag: DERTLV = try DER.readTagged(bytes, at: offset, expected: DERTag.sequence)
			let bagID: DERTLV = try DER.readTagged(bytes, at: bag.start, expected: DERTag.oid)
			let bagValueExplicit: DERTLV = try DER.readTagged(bytes, at: bagID.next, expected: DERTag.context0)

			var localKeyID: Data?
			var friendlyName: String?
			if bagValueExplicit.next < bag.end {
				let attrsSet: DERTLV = try DER.readTagged(bytes, at: bagValueExplicit.next, expected: DERTag.set)
				var attrOffset: Int = attrsSet.start
				while attrOffset < attrsSet.end {
					let attr: DERTLV = try DER.readTagged(bytes, at: attrOffset, expected: DERTag.sequence)
					let attrOID: DERTLV = try DER.readTagged(bytes, at: attr.start, expected: DERTag.oid)
					let attrValues: DERTLV = try DER.readTagged(bytes, at: attrOID.next, expected: DERTag.set)
					if attrValues.start < attrValues.end {
						let firstVal: DERTLV = try DER.read(bytes, at: attrValues.start)
						if attrOID.contents(in: bytes) == oidLocalKeyID, firstVal.tag == DERTag.octetString {
							localKeyID = firstVal.contents(in: bytes)
						} else if attrOID.contents(in: bytes) == oidFriendlyName, firstVal.tag == DERTag.bmpString {
							friendlyName = String(data: firstVal.contents(in: bytes), encoding: .utf16BigEndian)
						}
					}
					attrOffset = attr.next
				}
			}

			let oid: Data = bagID.contents(in: bytes)
			if oid == oidKeyBag {
				let keyTLV: DERTLV = try DER.readTagged(bytes, at: bagValueExplicit.start, expected: DERTag.sequence)
				keys.append((keyTLV.element(in: bytes), localKeyID, friendlyName))
			} else if oid == oidPKCS8ShroudedKeyBag {
				let encKeyInfo: DERTLV = try DER.readTagged(bytes, at: bagValueExplicit.start, expected: DERTag.sequence)
				let algID: DERTLV = try DER.readTagged(bytes, at: encKeyInfo.start, expected: DERTag.sequence)
				let encData: DERTLV = try DER.readTagged(bytes, at: algID.next, expected: DERTag.octetString)
				let plaintext: Data = try decryptPBE(
					algorithmBytes: bytes,
					algorithmTLV: algID,
					ciphertext: encData.contents(in: bytes),
					password: password
				)
				keys.append((plaintext, localKeyID, friendlyName))
			} else if oid == oidCertBag {
				let certBag: DERTLV = try DER.readTagged(bytes, at: bagValueExplicit.start, expected: DERTag.sequence)
				let certType: DERTLV = try DER.readTagged(bytes, at: certBag.start, expected: DERTag.oid)
				if certType.contents(in: bytes) == oidX509Certificate {
					let certExplicit: DERTLV = try DER.readTagged(bytes, at: certType.next, expected: DERTag.context0)
					let certOctets: DERTLV = try DER.readTagged(bytes, at: certExplicit.start, expected: DERTag.octetString)
					certs.append((certOctets.contents(in: bytes), localKeyID, friendlyName))
				}
			}
			offset = bag.next
		}
	}

	private static func decryptPBE(
		algorithmBytes bytes: [UInt8],
		algorithmTLV: DERTLV,
		ciphertext: Data,
		password: String
	) throws -> Data {
		let oidTLV: DERTLV = try DER.readTagged(bytes, at: algorithmTLV.start, expected: DERTag.oid)
		let oid: Data = oidTLV.contents(in: bytes)

		if oid == oidPBEWithSHA1And3Key3DES {
			let params: DERTLV = try DER.readTagged(bytes, at: oidTLV.next, expected: DERTag.sequence)
			let salt: DERTLV = try DER.readTagged(bytes, at: params.start, expected: DERTag.octetString)
			let iterations: DERTLV = try DER.readTagged(bytes, at: salt.next, expected: DERTag.integer)
			let count: Int = decodeDERInteger(iterations.contents(in: bytes))
			let key: Data = pkcs12KDF(password: password, salt: salt.contents(in: bytes), iterations: count, id: 1, length: 24, useSHA256: false)
			let iv: Data = pkcs12KDF(password: password, salt: salt.contents(in: bytes), iterations: count, id: 2, length: 8, useSHA256: false)
			return try ccCrypt(operation: kCCDecrypt, algorithm: kCCAlgorithm3DES, key: key, iv: iv, data: ciphertext)
		}

		if oid == oidPBEWithSHA1And40BitRC2 {
			let params: DERTLV = try DER.readTagged(bytes, at: oidTLV.next, expected: DERTag.sequence)
			let salt: DERTLV = try DER.readTagged(bytes, at: params.start, expected: DERTag.octetString)
			let iterations: DERTLV = try DER.readTagged(bytes, at: salt.next, expected: DERTag.integer)
			let count: Int = decodeDERInteger(iterations.contents(in: bytes))
			let key: Data = pkcs12KDF(password: password, salt: salt.contents(in: bytes), iterations: count, id: 1, length: 5, useSHA256: false)
			let iv: Data = pkcs12KDF(password: password, salt: salt.contents(in: bytes), iterations: count, id: 2, length: 8, useSHA256: false)
			return try ccCrypt(operation: kCCDecrypt, algorithm: kCCAlgorithmRC2, key: key, iv: iv, data: ciphertext)
		}

		if oid == oidPBES2 {
			let params: DERTLV = try DER.readTagged(bytes, at: oidTLV.next, expected: DERTag.sequence)
			let kdfSeq: DERTLV = try DER.readTagged(bytes, at: params.start, expected: DERTag.sequence)
			let kdfOID: DERTLV = try DER.readTagged(bytes, at: kdfSeq.start, expected: DERTag.oid)
			guard kdfOID.contents(in: bytes) == oidPBKDF2 else {
				throw KeychainError.other("unsupported PBES2 KDF")
			}
			let pbkdf2Params: DERTLV = try DER.readTagged(bytes, at: kdfOID.next, expected: DERTag.sequence)
			let saltTLV: DERTLV = try DER.readTagged(bytes, at: pbkdf2Params.start, expected: DERTag.octetString)
			let iterTLV: DERTLV = try DER.readTagged(bytes, at: saltTLV.next, expected: DERTag.integer)
			let iterations: UInt32 = UInt32(decodeDERInteger(iterTLV.contents(in: bytes)))

			var prfAlg: CCPseudoRandomAlgorithm = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
			var explicitKeyLength: Int?
			var cursor: Int = iterTLV.next
			while cursor < pbkdf2Params.end {
				let next: DERTLV = try DER.read(bytes, at: cursor)
				if next.tag == DERTag.integer {
					explicitKeyLength = decodeDERInteger(next.contents(in: bytes))
				} else if next.tag == DERTag.sequence {
					let prfOID: DERTLV = try DER.readTagged(bytes, at: next.start, expected: DERTag.oid)
					if prfOID.contents(in: bytes) == oidHMACWithSHA256 {
						prfAlg = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
					} else if prfOID.contents(in: bytes) == oidHMACWithSHA1 {
						prfAlg = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
					} else {
						throw KeychainError.other("unsupported PBKDF2 PRF")
					}
				}
				cursor = next.next
			}

			let encSeq: DERTLV = try DER.readTagged(bytes, at: kdfSeq.next, expected: DERTag.sequence)
			let encOID: DERTLV = try DER.readTagged(bytes, at: encSeq.start, expected: DERTag.oid)
			let ivTLV: DERTLV = try DER.readTagged(bytes, at: encOID.next, expected: DERTag.octetString)

			let ccAlgorithm: Int
			let keyLength: Int
			switch encOID.contents(in: bytes) {
			case oidAES128CBC:
				ccAlgorithm = kCCAlgorithmAES
				keyLength = explicitKeyLength ?? 16
			case oidAES192CBC:
				ccAlgorithm = kCCAlgorithmAES
				keyLength = explicitKeyLength ?? 24
			case oidAES256CBC:
				ccAlgorithm = kCCAlgorithmAES
				keyLength = explicitKeyLength ?? 32
			case oidDESEDE3CBC:
				ccAlgorithm = kCCAlgorithm3DES
				keyLength = explicitKeyLength ?? 24
			default:
				throw KeychainError.other("unsupported PBES2 cipher")
			}

			let derivedKey: Data = try pbkdf2(
				password: Data(password.utf8),
				salt: saltTLV.contents(in: bytes),
				iterations: iterations,
				prf: prfAlg,
				derivedLength: keyLength
			)
			return try ccCrypt(
				operation: kCCDecrypt,
				algorithm: ccAlgorithm,
				key: derivedKey,
				iv: ivTLV.contents(in: bytes),
				data: ciphertext
			)
		}

		throw KeychainError.other("unsupported PKCS#12 encryption algorithm")
	}

	private static func encryptPBES2AES256CBC(
		plaintext: Data,
		password: String
	) throws -> (algorithmIdentifier: Data, ciphertext: Data) {
		let salt: Data = randomBytes(16)
		let iv: Data = randomBytes(16)
		let iterations: UInt32 = 2048
		let key: Data = try pbkdf2(
			password: Data(password.utf8),
			salt: salt,
			iterations: iterations,
			prf: CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
			derivedLength: 32
		)
		let ciphertext: Data = try ccCrypt(
			operation: kCCEncrypt,
			algorithm: kCCAlgorithmAES,
			key: key,
			iv: iv,
			data: plaintext
		)

		var prfSeqBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidHMACWithSHA256, to: &prfSeqBody)
		DER.appendElement(tag: DERTag.null, contents: Data(), to: &prfSeqBody)

		var pbkdf2ParamsBody: Data = .init()
		DER.appendElement(tag: DERTag.octetString, contents: salt, to: &pbkdf2ParamsBody)
		DER.appendElement(tag: DERTag.integer, contents: encodeDERInteger(Int(iterations)), to: &pbkdf2ParamsBody)
		DER.appendElement(tag: DERTag.sequence, contents: prfSeqBody, to: &pbkdf2ParamsBody)

		var kdfSeqBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidPBKDF2, to: &kdfSeqBody)
		DER.appendElement(tag: DERTag.sequence, contents: pbkdf2ParamsBody, to: &kdfSeqBody)

		var encSeqBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidAES256CBC, to: &encSeqBody)
		DER.appendElement(tag: DERTag.octetString, contents: iv, to: &encSeqBody)

		var pbes2ParamsBody: Data = .init()
		DER.appendElement(tag: DERTag.sequence, contents: kdfSeqBody, to: &pbes2ParamsBody)
		DER.appendElement(tag: DERTag.sequence, contents: encSeqBody, to: &pbes2ParamsBody)

		var algIDBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidPBES2, to: &algIDBody)
		DER.appendElement(tag: DERTag.sequence, contents: pbes2ParamsBody, to: &algIDBody)
		return (DER.encodeElement(tag: DERTag.sequence, contents: algIDBody), ciphertext)
	}

	private static func encodeBagAttributes(friendlyName: String, localKeyID: Data) -> Data {
		let bmpName: Data = friendlyName.data(using: .utf16BigEndian) ?? Data()

		var nameAttrBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidFriendlyName, to: &nameAttrBody)
		DER.appendElement(
			tag: DERTag.set,
			contents: DER.encodeElement(tag: DERTag.bmpString, contents: bmpName),
			to: &nameAttrBody
		)

		var keyIDAttrBody: Data = .init()
		DER.appendElement(tag: DERTag.oid, contents: oidLocalKeyID, to: &keyIDAttrBody)
		DER.appendElement(
			tag: DERTag.set,
			contents: DER.encodeElement(tag: DERTag.octetString, contents: localKeyID),
			to: &keyIDAttrBody
		)

		var setBody: Data = .init()
		DER.appendElement(tag: DERTag.sequence, contents: nameAttrBody, to: &setBody)
		DER.appendElement(tag: DERTag.sequence, contents: keyIDAttrBody, to: &setBody)
		return DER.encodeElement(tag: DERTag.set, contents: setBody)
	}

	private static func pbkdf2(
		password: Data,
		salt: Data,
		iterations: UInt32,
		prf: CCPseudoRandomAlgorithm,
		derivedLength: Int
	) throws -> Data {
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
						prf,
						iterations,
						outPtr.baseAddress,
						outPtr.count
					)
				}
			}
		}
		guard status == kCCSuccess else {
			throw KeychainError.other("PKCS#12 PBKDF2 derivation failed")
		}
		return Data(derived)
	}

	private static func ccCrypt(
		operation: Int,
		algorithm: Int,
		key: Data,
		iv: Data,
		data: Data
	) throws -> Data {
		var output: [UInt8] = Array(repeating: 0, count: data.count + kCCBlockSizeAES128)
		var outLength: Int = 0
		let status: CCCryptorStatus = key.withUnsafeBytes { keyRaw in
			iv.withUnsafeBytes { ivRaw in
				data.withUnsafeBytes { dataRaw in
					output.withUnsafeMutableBytes { outRaw in
						CCCrypt(
							CCOperation(operation),
							CCAlgorithm(algorithm),
							CCOptions(kCCOptionPKCS7Padding),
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
		guard status == kCCSuccess else {
			throw KeychainError.other("could not decode PKCS#12 (wrong password or unsupported algorithm)")
		}
		return Data(output.prefix(outLength))
	}

	/// RFC 7292 Appendix B.2 PKCS#12 key derivation function.
	private static func pkcs12KDF(
		password: String,
		salt: Data,
		iterations: Int,
		id: UInt8,
		length: Int,
		useSHA256: Bool
	) -> Data {
		let u: Int = useSHA256 ? 32 : 20
		let v: Int = 64

		let d: [UInt8] = Array(repeating: id, count: v)
		var pBytes: [UInt8] = []
		if !password.isEmpty {
			for unit in password.utf16 {
				pBytes.append(UInt8((unit >> 8) & 0xff))
				pBytes.append(UInt8(unit & 0xff))
			}
			pBytes.append(0)
			pBytes.append(0)
		}

		func repeatToMultiple(_ source: [UInt8]) -> [UInt8] {
			guard !source.isEmpty else { return [] }
			let count: Int = v * ((source.count + v - 1) / v)
			return (0..<count).map { source[$0 % source.count] }
		}

		var iBytes: [UInt8] = repeatToMultiple(Array(salt)) + repeatToMultiple(pBytes)
		let c: Int = (length + u - 1) / u
		var derived: [UInt8] = []
		derived.reserveCapacity(c * u)

		for _ in 0..<c {
			var a: [UInt8] = hash(Data(d + iBytes), useSHA256: useSHA256)
			for _ in 1..<iterations {
				a = hash(Data(a), useSHA256: useSHA256)
			}
			derived.append(contentsOf: a)

			if derived.count >= length {
				break
			}

			let b: [UInt8] = (0..<v).map { a[$0 % a.count] }
			let chunkCount: Int = iBytes.count / v
			for chunk in 0..<chunkCount {
				var carry: UInt16 = 1
				for index in stride(from: v - 1, through: 0, by: -1) {
					let pos: Int = chunk * v + index
					let sum: UInt16 = UInt16(iBytes[pos]) + UInt16(b[index]) + carry
					iBytes[pos] = UInt8(sum & 0xff)
					carry = sum >> 8
				}
			}
		}

		return Data(derived.prefix(length))
	}

	private static func hash(_ data: Data, useSHA256: Bool) -> [UInt8] {
		if useSHA256 {
			return Array(SHA256.hash(data: data))
		}
		return Array(Insecure.SHA1.hash(data: data))
	}

	private static func encodeDERInteger(_ value: Int) -> Data {
		if value == 0 {
			return Data([0])
		}
		var n: Int = value
		var bytes: [UInt8] = []
		while n > 0 {
			bytes.append(UInt8(n & 0xff))
			n >>= 8
		}
		bytes.reverse()
		if let first = bytes.first, (first & 0x80) != 0 {
			bytes.insert(0, at: 0)
		}
		return Data(bytes)
	}

	private static func decodeDERInteger(_ data: Data) -> Int {
		var value: Int = 0
		for byte in data {
			value = (value << 8) | Int(byte)
		}
		return value
	}
}
