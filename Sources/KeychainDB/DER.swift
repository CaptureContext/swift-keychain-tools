import CryptoKit
import Foundation

// MARK: - DERTag & DERTLV

public enum DERTag {
	public static let integer: UInt8 = 0x02
	public static let bitString: UInt8 = 0x03
	public static let octetString: UInt8 = 0x04
	public static let null: UInt8 = 0x05
	public static let oid: UInt8 = 0x06
	public static let bmpString: UInt8 = 0x1e
	public static let sequence: UInt8 = 0x30
	public static let set: UInt8 = 0x31
	public static let context0: UInt8 = 0xa0
	public static let context3: UInt8 = 0xa3
}

public struct DERTLV: Sendable, Hashable {
	public let tag: UInt8
	public let headerStart: Int
	public let start: Int
	public let end: Int
	public let next: Int

	public init(
		tag: UInt8,
		headerStart: Int,
		start: Int,
		end: Int,
		next: Int
	) {
		self.tag = tag
		self.headerStart = headerStart
		self.start = start
		self.end = end
		self.next = next
	}

	public var count: Int { end - start }
	public var isEmpty: Bool { count == 0 }

	public func contents(in bytes: [UInt8]) -> Data {
		Data(bytes[start..<end])
	}

	public func element(in bytes: [UInt8]) -> Data {
		Data(bytes[headerStart..<end])
	}
}

// MARK: - DER parsing & encoding helpers

public enum DER {
	public static let pemCertificate: String = "CERTIFICATE"
	public static let pemPrivateKey: String = "PRIVATE KEY"
	public static let pemRSAPrivateKey: String = "RSA PRIVATE KEY"
	public static let pemPKCS12: String = "PKCS12"

	public static let oidRSAEncryption: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])
	public static let oidECPublicKey: Data = Data([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])

	private static let oidSubjectKeyIdentifier: Data = Data([0x55, 0x1d, 0x0e])
	private static let oidCommonName: Data = Data([0x55, 0x04, 0x03])

	public static func read(_ bytes: [UInt8], at offset: Int) throws -> DERTLV {
		guard offset < bytes.count else {
			throw malformed("element runs past the end")
		}
		let tag: UInt8 = bytes[offset]
		guard offset + 1 < bytes.count else {
			throw malformed("element has no length")
		}
		let first: UInt8 = bytes[offset + 1]

		let length: Int
		let headerLength: Int
		if first < 0x80 {
			length = Int(first)
			headerLength = 2
		} else {
			let count: Int = Int(first & 0x7f)
			guard count > 0, count <= 4 else {
				throw malformed("unsupported DER length encoding")
			}
			guard offset + 2 + count <= bytes.count else {
				throw malformed("truncated DER length")
			}
			var decoded: Int = 0
			for index in 0..<count {
				decoded = (decoded << 8) | Int(bytes[offset + 2 + index])
			}
			length = decoded
			headerLength = 2 + count
		}

		let start: Int = offset + headerLength
		let (end, overflow): (Int, Bool) = start.addingReportingOverflow(length)
		guard !overflow, end <= bytes.count else {
			throw malformed("DER element extends past the input")
		}
		return DERTLV(
			tag: tag,
			headerStart: offset,
			start: start,
			end: end,
			next: end
		)
	}

	public static func readTagged(_ bytes: [UInt8], at offset: Int, expected: UInt8) throws -> DERTLV {
		let tlv: DERTLV = try read(bytes, at: offset)
		guard tlv.tag == expected else {
			throw malformed(
				String(format: "expected tag 0x%02x at offset %d, found 0x%02x", expected, offset, tlv.tag)
			)
		}
		return tlv
	}

	public static func appendElement(tag: UInt8, contents: Data, to output: inout Data) {
		output.append(tag)
		appendLength(contents.count, to: &output)
		output.append(contents)
	}

	public static func encodeElement(tag: UInt8, contents: Data) -> Data {
		var output: Data = .init(capacity: contents.count + 6)
		appendElement(tag: tag, contents: contents, to: &output)
		return output
	}

	public static func appendLength(_ length: Int, to output: inout Data) {
		if length < 0x80 {
			output.append(UInt8(length))
			return
		}
		var value: Int = length
		var lengthBytes: [UInt8] = []
		while value > 0 {
			lengthBytes.append(UInt8(value & 0xff))
			value >>= 8
		}
		lengthBytes.reverse()
		output.append(0x80 | UInt8(lengthBytes.count))
		output.append(contentsOf: lengthBytes)
	}

	/// Decode an unencrypted PKCS#8 or PKCS#1 RSA private key from PEM or DER, normalizing to PKCS#8 DER.
	public static func decodePrivateKey(_ data: Data) throws -> Data {
		let label: String
		if let text = String(bytes: data, encoding: .utf8), text.contains("-----BEGIN RSA PRIVATE KEY-----") {
			label = pemRSAPrivateKey
		} else {
			label = pemPrivateKey
		}

		let der: Data
		do {
			der = try pemBlock(data, label: label)
		} catch {
			throw KeychainError.other("could not decode private key: \(error)")
		}

		if (try? PrivateKeyInfoDER.parse(der)) != nil {
			return der
		}
		guard isPKCS1RSAPrivateKey(der) else {
			throw KeychainError.other(
				"unsupported private key: expected an unencrypted PKCS#8 or PKCS#1 RSA key in PEM or DER form"
			)
		}

		let version: Data = Data([0x02, 0x01, 0x00])
		let rsaAlgorithm: Data = Data([
			0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
			0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
		])
		var body: Data = .init(capacity: version.count + rsaAlgorithm.count + der.count + 8)
		body.append(version)
		body.append(rsaAlgorithm)
		appendElement(tag: DERTag.octetString, contents: der, to: &body)
		return encodeElement(tag: DERTag.sequence, contents: body)
	}

	/// Extract the DER inside a labelled PEM block, falling back to `pemOrDER`.
	public static func pemBlock(_ data: Data, label: String) throws -> Data {
		guard let text = String(bytes: data, encoding: .utf8) else {
			return data
		}
		let beginMarker: String = "-----BEGIN \(label)-----"
		guard let startRange = text.range(of: beginMarker) else {
			return try pemOrDER(data)
		}
		let lines: [Substring] = text[startRange.lowerBound...].split(whereSeparator: \.isNewline)
		let body: String = lines
			.dropFirst()
			.prefix(while: { !$0.hasPrefix("-----END") })
			.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
			.joined()
		guard let decoded = Data(base64Encoded: body) else {
			throw malformed("invalid base64 in PEM")
		}
		return decoded
	}

	/// Decode PEM if present, otherwise return raw DER bytes.
	public static func pemOrDER(_ data: Data) throws -> Data {
		guard let text = String(bytes: data, encoding: .utf8), text.contains("-----BEGIN") else {
			return data
		}
		let lines: [Substring] = text.split(whereSeparator: \.isNewline)
		guard let beginIndex = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN") }) else {
			return data
		}
		let body: String = lines[(beginIndex + 1)...]
			.prefix(while: { !$0.hasPrefix("-----END") })
			.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
			.joined()
		guard let decoded = Data(base64Encoded: body) else {
			throw malformed("invalid base64 in PEM")
		}
		return decoded
	}

	/// Wrap DER bytes in standard 64-column PEM armor.
	public static func toPEM(label: String, der: Data) -> String {
		let encoded: String = der.base64EncodedString()
		var output: String = "-----BEGIN \(label)-----\n"
		var index: String.Index = encoded.startIndex
		while index < encoded.endIndex {
			let next: String.Index = encoded.index(index, offsetBy: 64, limitedBy: encoded.endIndex) ?? encoded.endIndex
			output.append(contentsOf: encoded[index..<next])
			output.append("\n")
			index = next
		}
		output.append("-----END \(label)-----\n")
		return output
	}

	private static func isPKCS1RSAPrivateKey(_ data: Data) -> Bool {
		let bytes: [UInt8] = Array(data)
		guard let sequence = try? readTagged(bytes, at: 0, expected: DERTag.sequence) else {
			return false
		}
		guard sequence.next == bytes.count else { return false }
		guard let version = try? readTagged(bytes, at: sequence.start, expected: DERTag.integer) else {
			return false
		}
		let versionBytes: Data = version.contents(in: bytes)
		guard versionBytes == Data([0]) || versionBytes == Data([1]) else {
			return false
		}

		var offset: Int = version.next
		for _ in 0..<8 {
			guard let integer = try? readTagged(bytes, at: offset, expected: DERTag.integer) else {
				return false
			}
			guard !integer.isEmpty else { return false }
			offset = integer.next
		}

		if versionBytes == Data([0]) {
			return offset == sequence.end
		}
		if let otherPrimes = try? readTagged(bytes, at: offset, expected: DERTag.sequence) {
			return otherPrimes.next == sequence.end
		}
		return false
	}

	internal static func malformed(_ detail: String) -> KeychainError {
		.format("malformed certificate: \(detail)")
	}

	internal static func extractSubjectKeyIdentifier(
		bytes: [UInt8],
		tbs: DERTLV,
		startingAt startOffset: Int
	) throws -> Data? {
		var offset: Int = startOffset
		while offset < tbs.end {
			let field: DERTLV = try read(bytes, at: offset)
			guard field.tag == DERTag.context3 else {
				offset = field.next
				continue
			}

			let extensions: DERTLV = try readTagged(bytes, at: field.start, expected: DERTag.sequence)
			var extOffset: Int = extensions.start
			while extOffset < extensions.end {
				let ext: DERTLV = try readTagged(bytes, at: extOffset, expected: DERTag.sequence)
				let oid: DERTLV = try readTagged(bytes, at: ext.start, expected: DERTag.oid)
				var valueOffset: Int = oid.next
				var octetValue: DERTLV?
				while valueOffset < ext.end {
					let next: DERTLV = try read(bytes, at: valueOffset)
					if next.tag == DERTag.octetString {
						octetValue = next
						break
					}
					valueOffset = next.next
				}
				guard let value = octetValue else {
					throw malformed("extension has no value")
				}
				if oid.contents(in: bytes) == oidSubjectKeyIdentifier {
					let inner: DERTLV = try readTagged(bytes, at: value.start, expected: DERTag.octetString)
					return inner.contents(in: bytes)
				}
				extOffset = ext.next
			}
			return nil
		}
		return nil
	}

	internal static func extractCommonName(bytes: [UInt8], subject: DERTLV) -> String? {
		var offset: Int = subject.start
		while offset < subject.end {
			guard let rdn = try? read(bytes, at: offset) else { return nil }
			if rdn.tag == DERTag.set {
				var pairOffset: Int = rdn.start
				while pairOffset < rdn.end {
					guard
						let pair = try? read(bytes, at: pairOffset),
						let oid = try? read(bytes, at: pair.start)
					else {
						return nil
					}
					if oid.tag == DERTag.oid, oid.contents(in: bytes) == oidCommonName {
						guard let value = try? read(bytes, at: oid.next) else { return nil }
						return String(decoding: value.contents(in: bytes), as: UTF8.self)
					}
					pairOffset = pair.next
				}
			}
			offset = rdn.next
		}
		return nil
	}
}

// MARK: - X509CertificateDER

public struct X509CertificateDER: Sendable, Equatable {
	public let serialNumber: Data
	public let issuer: Data
	public let subject: Data
	public let subjectPublicKey: Data
	public let subjectKeyIdentifier: Data?
	public let commonName: String?

	public init(
		serialNumber: Data,
		issuer: Data,
		subject: Data,
		subjectPublicKey: Data,
		subjectKeyIdentifier: Data?,
		commonName: String?
	) {
		self.serialNumber = serialNumber
		self.issuer = issuer
		self.subject = subject
		self.subjectPublicKey = subjectPublicKey
		self.subjectKeyIdentifier = subjectKeyIdentifier
		self.commonName = commonName
	}

	/// `PublicKeyHash`: SHA-1 of the `subjectPublicKey` BIT STRING contents (excluding the unused-bits byte).
	public var publicKeyHash: Data {
		Data(Insecure.SHA1.hash(data: subjectPublicKey))
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		let certificate: DERTLV = try DER.readTagged(bytes, at: 0, expected: DERTag.sequence)
		let tbs: DERTLV = try DER.readTagged(bytes, at: certificate.start, expected: DERTag.sequence)

		var offset: Int = tbs.start
		let first: DERTLV = try DER.read(bytes, at: offset)
		if first.tag == DERTag.context0 {
			offset = first.next
		}

		let serial: DERTLV = try DER.readTagged(bytes, at: offset, expected: DERTag.integer)
		let signature: DERTLV = try DER.readTagged(bytes, at: serial.next, expected: DERTag.sequence)
		let issuer: DERTLV = try DER.readTagged(bytes, at: signature.next, expected: DERTag.sequence)
		let validity: DERTLV = try DER.readTagged(bytes, at: issuer.next, expected: DERTag.sequence)
		let subject: DERTLV = try DER.readTagged(bytes, at: validity.next, expected: DERTag.sequence)
		let spki: DERTLV = try DER.readTagged(bytes, at: subject.next, expected: DERTag.sequence)

		let algorithm: DERTLV = try DER.readTagged(bytes, at: spki.start, expected: DERTag.sequence)
		let publicKey: DERTLV = try DER.readTagged(bytes, at: algorithm.next, expected: DERTag.bitString)
		guard publicKey.start + 1 <= publicKey.end else {
			throw DER.malformed("empty subject public key")
		}
		let subjectPublicKey: Data = Data(bytes[(publicKey.start + 1)..<publicKey.end])

		return Self(
			serialNumber: serial.contents(in: bytes),
			issuer: issuer.element(in: bytes),
			subject: subject.element(in: bytes),
			subjectPublicKey: subjectPublicKey,
			subjectKeyIdentifier: try DER.extractSubjectKeyIdentifier(
				bytes: bytes,
				tbs: tbs,
				startingAt: spki.next
			),
			commonName: DER.extractCommonName(bytes: bytes, subject: subject)
		)
	}
}

// MARK: - PrivateKeyInfoDER

public struct PrivateKeyInfoDER: Sendable, Equatable {
	public let algorithmOID: Data
	public let privateKey: Data

	public init(algorithmOID: Data, privateKey: Data) {
		self.algorithmOID = algorithmOID
		self.privateKey = privateKey
	}

	public var isRSA: Bool { algorithmOID == DER.oidRSAEncryption }
	public var isEC: Bool { algorithmOID == DER.oidECPublicKey }

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		let info: DERTLV = try DER.readTagged(bytes, at: 0, expected: DERTag.sequence)
		let version: DERTLV = try DER.readTagged(bytes, at: info.start, expected: DERTag.integer)
		let algorithm: DERTLV = try DER.readTagged(bytes, at: version.next, expected: DERTag.sequence)
		let oid: DERTLV = try DER.readTagged(bytes, at: algorithm.start, expected: DERTag.oid)
		let key: DERTLV = try DER.readTagged(bytes, at: algorithm.next, expected: DERTag.octetString)
		return Self(
			algorithmOID: oid.contents(in: bytes),
			privateKey: key.contents(in: bytes)
		)
	}

	public func rsaKeySizeInBits() throws -> UInt32 {
		guard isRSA else {
			throw DER.malformed("key size is only computed for RSA keys")
		}
		let bytes: [UInt8] = Array(privateKey)
		let sequence: DERTLV = try DER.readTagged(bytes, at: 0, expected: DERTag.sequence)
		let version: DERTLV = try DER.readTagged(bytes, at: sequence.start, expected: DERTag.integer)
		let modulus: DERTLV = try DER.readTagged(bytes, at: version.next, expected: DERTag.integer)
		let modulusBytes: [UInt8] = Array(modulus.contents(in: bytes))
		let significant: Int = modulusBytes.firstIndex(where: { $0 != 0 }) ?? modulusBytes.count
		return UInt32((modulusBytes.count - significant) * 8)
	}
}
