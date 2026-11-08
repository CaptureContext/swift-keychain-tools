import Foundation

// MARK: - AttributeWriter

private struct AttributeWriter {
	private let relation: Relation
	private var values: [Value?]

	internal init(relation: Relation) {
		self.relation = relation
		self.values = Array(repeating: nil, count: relation.attributes.count)
	}

	internal mutating func set(_ name: String, _ value: Value) {
		if let index = relation.index(of: name) {
			values[index] = value
		}
	}

	internal mutating func flag(_ name: String, _ value: Bool) {
		set(name, .uint32(value ? 1 : 0))
	}

	internal func finish() -> [Value?] {
		values
	}
}

// MARK: - Record constants

public enum KeychainRecordConstants {
	public static let keyClassSymmetric: UInt32 = 0x11
	public static let keyType3DES3Key: UInt32 = 0x11
	public static let certTypeX509V3: UInt32 = 1
	public static let certEncodingDER: UInt32 = 3
	public static let keyClassPrivate: UInt32 = 0x10
	public static let keyTypeRSA: UInt32 = 42

	internal static let alwaysPresentAttributes: Set<String> = ["desc", "icmt", "sdmn", "gena"]
}

// MARK: - ItemKeyRecord

/// Attribute set for a symmetric key record protecting one password item.
public struct ItemKeyRecord: Sendable, Equatable {
	public var keyClass: UInt32
	public var printName: Data
	public var alias: Data
	public var permanent: Bool
	public var isPrivate: Bool
	public var modifiable: Bool
	public var label: Data
	public var applicationTag: Data
	public var keyCreator: Data
	public var keyType: UInt32
	public var keySizeInBits: UInt32
	public var effectiveKeySize: UInt32
	public var startDate: Data
	public var endDate: Data
	public var sensitive: Bool
	public var alwaysSensitive: Bool
	public var extractable: Bool
	public var neverExtractable: Bool
	public var encrypt: Bool
	public var decrypt: Bool
	public var derive: Bool
	public var sign: Bool
	public var verify: Bool
	public var signRecover: Bool
	public var verifyRecover: Bool
	public var wrap: Bool
	public var unwrap: Bool

	public init(
		keyClass: UInt32,
		printName: Data,
		alias: Data,
		permanent: Bool,
		isPrivate: Bool,
		modifiable: Bool,
		label: Data,
		applicationTag: Data,
		keyCreator: Data,
		keyType: UInt32,
		keySizeInBits: UInt32,
		effectiveKeySize: UInt32,
		startDate: Data,
		endDate: Data,
		sensitive: Bool,
		alwaysSensitive: Bool,
		extractable: Bool,
		neverExtractable: Bool,
		encrypt: Bool,
		decrypt: Bool,
		derive: Bool,
		sign: Bool,
		verify: Bool,
		signRecover: Bool,
		verifyRecover: Bool,
		wrap: Bool,
		unwrap: Bool
	) {
		self.keyClass = keyClass
		self.printName = printName
		self.alias = alias
		self.permanent = permanent
		self.isPrivate = isPrivate
		self.modifiable = modifiable
		self.label = label
		self.applicationTag = applicationTag
		self.keyCreator = keyCreator
		self.keyType = keyType
		self.keySizeInBits = keySizeInBits
		self.effectiveKeySize = effectiveKeySize
		self.startDate = startDate
		self.endDate = endDate
		self.sensitive = sensitive
		self.alwaysSensitive = alwaysSensitive
		self.extractable = extractable
		self.neverExtractable = neverExtractable
		self.encrypt = encrypt
		self.decrypt = decrypt
		self.derive = derive
		self.sign = sign
		self.verify = verify
		self.signRecover = signRecover
		self.verifyRecover = verifyRecover
		self.wrap = wrap
		self.unwrap = unwrap
	}

	public static func forItemKey(label: Data) -> Self {
		Self(
			keyClass: KeychainRecordConstants.keyClassSymmetric,
			printName: label,
			alias: Data(),
			permanent: true,
			isPrivate: false,
			modifiable: false,
			label: label,
			applicationTag: Data(),
			keyCreator: Data("{\(creatorGUIDString())}\0".utf8),
			keyType: KeychainRecordConstants.keyType3DES3Key,
			keySizeInBits: 192,
			effectiveKeySize: 192,
			startDate: Data(repeating: 0, count: 8),
			endDate: Data(repeating: 0, count: 8),
			sensitive: true,
			alwaysSensitive: true,
			extractable: false,
			neverExtractable: true,
			encrypt: true,
			decrypt: true,
			derive: false,
			sign: false,
			verify: false,
			signRecover: false,
			verifyRecover: false,
			wrap: false,
			unwrap: false
		)
	}

	internal static func creatorGUIDString() -> String {
		let guid: CSSMGuid = .appleCSP
		let tail: String = guid.data4.dropFirst(2).map { String(format: "%02x", $0) }.joined()
		return String(
			format: "%08x-%04x-%04x-%02x%02x-%@",
			guid.data1,
			guid.data2,
			guid.data3,
			guid.data4[0],
			guid.data4[1],
			tail
		)
	}

	public func toAttributes(for relation: Relation) -> [Value?] {
		var writer: AttributeWriter = .init(relation: relation)
		writer.set("KeyClass", .uint32(keyClass))
		writer.set("PrintName", .blob(printName))
		writer.set("Alias", .blob(alias))
		writer.flag("Permanent", permanent)
		writer.flag("Private", isPrivate)
		writer.flag("Modifiable", modifiable)
		writer.set("Label", .blob(label))
		writer.set("ApplicationTag", .blob(applicationTag))
		writer.set("KeyCreator", .blob(keyCreator))
		writer.set("KeyType", .uint32(keyType))
		writer.set("KeySizeInBits", .uint32(keySizeInBits))
		writer.set("EffectiveKeySize", .uint32(effectiveKeySize))
		writer.set("StartDate", .blob(startDate))
		writer.set("EndDate", .blob(endDate))
		writer.flag("Sensitive", sensitive)
		writer.flag("AlwaysSensitive", alwaysSensitive)
		writer.flag("Extractable", extractable)
		writer.flag("NeverExtractable", neverExtractable)
		writer.flag("Encrypt", encrypt)
		writer.flag("Decrypt", decrypt)
		writer.flag("Derive", derive)
		writer.flag("Sign", sign)
		writer.flag("Verify", verify)
		writer.flag("SignRecover", signRecover)
		writer.flag("VerifyRecover", verifyRecover)
		writer.flag("Wrap", wrap)
		writer.flag("Unwrap", unwrap)
		return writer.finish()
	}
}

// MARK: - PasswordRecord

public struct PasswordRecord: Sendable, Equatable {
	public var created: String
	public var modified: String
	public var printName: String
	public var description: String?
	public var comment: String?
	public var account: String?
	public var service: String?
	public var generic: Data?
	public var server: String?
	public var securityDomain: String?
	public var path: String?
	public var port: UInt32?
	public var protocolCode: [UInt8]?
	public var authType: [UInt8]?
	public var volume: String?
	public var address: String?
	public var signature: String?

	public init(
		created: String = "",
		modified: String = "",
		printName: String = "",
		description: String? = nil,
		comment: String? = nil,
		account: String? = nil,
		service: String? = nil,
		generic: Data? = nil,
		server: String? = nil,
		securityDomain: String? = nil,
		path: String? = nil,
		port: UInt32? = nil,
		protocolCode: [UInt8]? = nil,
		authType: [UInt8]? = nil,
		volume: String? = nil,
		address: String? = nil,
		signature: String? = nil
	) {
		self.created = created
		self.modified = modified
		self.printName = printName
		self.description = description
		self.comment = comment
		self.account = account
		self.service = service
		self.generic = generic
		self.server = server
		self.securityDomain = securityDomain
		self.path = path
		self.port = port
		self.protocolCode = protocolCode
		self.authType = authType
		self.volume = volume
		self.address = address
		self.signature = signature
	}

	public func toAttributes(for relation: Relation) -> [Value?] {
		var writer: AttributeWriter = .init(relation: relation)
		writer.set("cdat", .date(Data("\(created)\0".utf8)))
		writer.set("mdat", .date(Data("\(modified)\0".utf8)))
		writer.set("PrintName", .blob(Data(printName.utf8)))

		func setText(_ name: String, _ value: String?) {
			if let value {
				writer.set(name, .blob(Data(value.utf8)))
			} else if KeychainRecordConstants.alwaysPresentAttributes.contains(name) {
				writer.set(name, .blob(Data()))
			}
		}

		setText("desc", description)
		setText("icmt", comment)
		setText("acct", account)
		setText("svce", service)
		setText("srvr", server)
		setText("sdmn", securityDomain)
		setText("path", path)
		setText("vlme", volume)
		setText("addr", address)
		setText("ssig", signature)

		writer.set("gena", .blob(generic ?? Data()))
		if let port {
			writer.set("port", .uint32(port))
		}
		if let protocolCode, protocolCode.count == 4 {
			writer.set("ptcl", .uint32(readBE32(protocolCode, at: 0)))
		}
		if let authType {
			writer.set("atyp", .blob(Data(authType)))
		}
		return writer.finish()
	}
}

// MARK: - CertificateRecord

public struct CertificateRecord: Sendable, Equatable {
	public var certType: UInt32
	public var certEncoding: UInt32
	public var printName: String
	public var alias: Data
	public var subject: Data
	public var issuer: Data
	public var serialNumber: Data
	public var subjectKeyIdentifier: Data?
	public var publicKeyHash: Data

	public init(
		certType: UInt32,
		certEncoding: UInt32,
		printName: String,
		alias: Data,
		subject: Data,
		issuer: Data,
		serialNumber: Data,
		subjectKeyIdentifier: Data?,
		publicKeyHash: Data
	) {
		self.certType = certType
		self.certEncoding = certEncoding
		self.printName = printName
		self.alias = alias
		self.subject = subject
		self.issuer = issuer
		self.serialNumber = serialNumber
		self.subjectKeyIdentifier = subjectKeyIdentifier
		self.publicKeyHash = publicKeyHash
	}

	public static func forCertificate(label: String, certificate: X509CertificateDER) -> Self {
		Self(
			certType: KeychainRecordConstants.certTypeX509V3,
			certEncoding: KeychainRecordConstants.certEncodingDER,
			printName: label,
			alias: Data(label.utf8),
			subject: certificate.subject,
			issuer: certificate.issuer,
			serialNumber: certificate.serialNumber,
			subjectKeyIdentifier: certificate.subjectKeyIdentifier,
			publicKeyHash: certificate.publicKeyHash
		)
	}

	public func toAttributes(for relation: Relation) -> [Value?] {
		var writer: AttributeWriter = .init(relation: relation)
		writer.set("CertType", .uint32(certType))
		writer.set("CertEncoding", .uint32(certEncoding))
		writer.set("PrintName", .blob(Data(printName.utf8)))
		writer.set("Alias", .blob(alias))
		writer.set("Subject", .blob(subject))
		writer.set("Issuer", .blob(issuer))
		writer.set("SerialNumber", .blob(serialNumber))
		writer.set("PublicKeyHash", .blob(publicKeyHash))
		if let subjectKeyIdentifier {
			writer.set("SubjectKeyIdentifier", .blob(subjectKeyIdentifier))
		}
		return writer.finish()
	}
}

// MARK: - PrivateKeyRecord

public struct PrivateKeyRecord: Sendable, Equatable {
	public var keyClass: UInt32
	public var printName: String
	public var alias: Data
	public var permanent: Bool
	public var isPrivate: Bool
	public var modifiable: Bool
	public var label: Data
	public var applicationTag: Data
	public var keyCreator: Data
	public var keyType: UInt32
	public var keySizeInBits: UInt32
	public var effectiveKeySize: UInt32
	public var startDate: Data
	public var endDate: Data
	public var sensitive: Bool
	public var alwaysSensitive: Bool
	public var extractable: Bool
	public var neverExtractable: Bool
	public var encrypt: Bool
	public var decrypt: Bool
	public var derive: Bool
	public var sign: Bool
	public var verify: Bool
	public var signRecover: Bool
	public var verifyRecover: Bool
	public var wrap: Bool
	public var unwrap: Bool

	public init(
		keyClass: UInt32,
		printName: String,
		alias: Data,
		permanent: Bool,
		isPrivate: Bool,
		modifiable: Bool,
		label: Data,
		applicationTag: Data,
		keyCreator: Data,
		keyType: UInt32,
		keySizeInBits: UInt32,
		effectiveKeySize: UInt32,
		startDate: Data,
		endDate: Data,
		sensitive: Bool,
		alwaysSensitive: Bool,
		extractable: Bool,
		neverExtractable: Bool,
		encrypt: Bool,
		decrypt: Bool,
		derive: Bool,
		sign: Bool,
		verify: Bool,
		signRecover: Bool,
		verifyRecover: Bool,
		wrap: Bool,
		unwrap: Bool
	) {
		self.keyClass = keyClass
		self.printName = printName
		self.alias = alias
		self.permanent = permanent
		self.isPrivate = isPrivate
		self.modifiable = modifiable
		self.label = label
		self.applicationTag = applicationTag
		self.keyCreator = keyCreator
		self.keyType = keyType
		self.keySizeInBits = keySizeInBits
		self.effectiveKeySize = effectiveKeySize
		self.startDate = startDate
		self.endDate = endDate
		self.sensitive = sensitive
		self.alwaysSensitive = alwaysSensitive
		self.extractable = extractable
		self.neverExtractable = neverExtractable
		self.encrypt = encrypt
		self.decrypt = decrypt
		self.derive = derive
		self.sign = sign
		self.verify = verify
		self.signRecover = signRecover
		self.verifyRecover = verifyRecover
		self.wrap = wrap
		self.unwrap = unwrap
	}

	public static func forPrivateKey(
		label: String,
		publicKeyHash: Data,
		keySizeInBits: UInt32
	) -> Self {
		Self(
			keyClass: KeychainRecordConstants.keyClassPrivate,
			printName: label,
			alias: Data(),
			permanent: true,
			isPrivate: false,
			modifiable: false,
			label: publicKeyHash,
			applicationTag: Data(),
			keyCreator: ItemKeyRecord.forItemKey(label: Data(repeating: 0, count: 20)).keyCreator,
			keyType: KeychainRecordConstants.keyTypeRSA,
			keySizeInBits: keySizeInBits,
			effectiveKeySize: keySizeInBits,
			startDate: Data(repeating: 0, count: 8),
			endDate: Data(repeating: 0, count: 8),
			sensitive: true,
			alwaysSensitive: true,
			extractable: true,
			neverExtractable: false,
			encrypt: true,
			decrypt: true,
			derive: true,
			sign: true,
			verify: true,
			signRecover: true,
			verifyRecover: true,
			wrap: true,
			unwrap: true
		)
	}

	public func toAttributes(for relation: Relation) -> [Value?] {
		var writer: AttributeWriter = .init(relation: relation)
		writer.set("KeyClass", .uint32(keyClass))
		writer.set("PrintName", .blob(Data(printName.utf8)))
		writer.set("Alias", .blob(alias))
		writer.flag("Permanent", permanent)
		writer.flag("Private", isPrivate)
		writer.flag("Modifiable", modifiable)
		writer.set("Label", .blob(label))
		writer.set("ApplicationTag", .blob(applicationTag))
		writer.set("KeyCreator", .blob(keyCreator))
		writer.set("KeyType", .uint32(keyType))
		writer.set("KeySizeInBits", .uint32(keySizeInBits))
		writer.set("EffectiveKeySize", .uint32(effectiveKeySize))
		writer.set("StartDate", .blob(startDate))
		writer.set("EndDate", .blob(endDate))
		writer.flag("Sensitive", sensitive)
		writer.flag("AlwaysSensitive", alwaysSensitive)
		writer.flag("Extractable", extractable)
		writer.flag("NeverExtractable", neverExtractable)
		writer.flag("Encrypt", encrypt)
		writer.flag("Decrypt", decrypt)
		writer.flag("Derive", derive)
		writer.flag("Sign", sign)
		writer.flag("Verify", verify)
		writer.flag("SignRecover", signRecover)
		writer.flag("VerifyRecover", verifyRecover)
		writer.flag("Wrap", wrap)
		writer.flag("Unwrap", unwrap)
		return writer.finish()
	}
}
