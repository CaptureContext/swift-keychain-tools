import Dependencies
import Foundation

// MARK: - CreateOptions

/// Settings for creating a new keychain database. Defaults match `security create-keychain`.
public struct CreateOptions: Sendable, Equatable {
	public var idleTimeout: UInt32
	public var lockOnSleep: Bool

	public init(
		idleTimeout: UInt32 = 300,
		lockOnSleep: Bool = true
	) {
		self.idleTimeout = idleTimeout
		self.lockOnSleep = lockOnSleep
	}
}

// MARK: - NewItem

/// Attributes for storing a new password item.
public struct NewItem: Sendable, Equatable {
	public var label: String?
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
	public var description: String?
	public var comment: String?
	public var trustedApplications: [TrustedApplication]

	public init(
		label: String? = nil,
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
		signature: String? = nil,
		description: String? = nil,
		comment: String? = nil,
		trustedApplications: [TrustedApplication] = []
	) {
		self.label = label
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
		self.description = description
		self.comment = comment
		self.trustedApplications = trustedApplications
	}

	internal func printName() -> String {
		label ?? service ?? server ?? volume ?? account ?? ""
	}

	internal func toPasswordRecord(printName: String, timestamp: String) -> PasswordRecord {
		PasswordRecord(
			created: timestamp,
			modified: timestamp,
			printName: printName,
			description: description,
			comment: comment,
			account: account,
			service: service,
			generic: generic,
			server: server,
			securityDomain: securityDomain,
			path: path,
			port: port,
			protocolCode: protocolCode,
			authType: authType,
			volume: volume,
			address: address,
			signature: signature
		)
	}
}

// MARK: - NewIdentity

/// Certificate and matching PKCS#8 private key to import into a keychain.
public struct NewIdentity: Sendable, Equatable {
	public var certificate: Data
	public var privateKey: Data
	public var label: String?
	public var trustedApplications: [TrustedApplication]

	public init(
		certificate: Data,
		privateKey: Data,
		label: String? = nil,
		trustedApplications: [TrustedApplication] = []
	) {
		self.certificate = certificate
		self.privateKey = privateKey
		self.label = label
		self.trustedApplications = trustedApplications
	}
}

// MARK: - Timestamp helpers

/// Format Unix epoch seconds into macOS keychain UTC timestamp `YYYYMMDDhhmmssZ`.
public func formatKeychainTimestamp(_ unixSeconds: Int64) -> String {
	let days: Int64 = floorDiv(unixSeconds, 86_400)
	let seconds: Int64 = unixSeconds - days * 86_400
	let (year, month, day): (Int64, UInt32, UInt32) = civilFromDays(days)
	let hour: Int64 = seconds / 3_600
	let minute: Int64 = (seconds % 3_600) / 60
	let second: Int64 = seconds % 60
	return String(format: "%04lld%02u%02u%02lld%02lld%02lldZ", year, month, day, hour, minute, second)
}

/// Current keychain timestamp using `@Dependency(\.date.now)`.
public func nowKeychainTimestamp() -> String {
	@Dependency(\.date.now)
	var now

	return formatKeychainTimestamp(Int64(now.timeIntervalSince1970))
}

private func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
	let q: Int64 = a / b
	let r: Int64 = a % b
	return (r != 0 && ((r < 0) != (b < 0))) ? q - 1 : q
}

private func civilFromDays(_ days: Int64) -> (Int64, UInt32, UInt32) {
	let z: Int64 = days + 719_468
	let era: Int64 = floorDiv(z, 146_097)
	let dayOfEra: Int64 = z - era * 146_097
	let yearOfEra: Int64 = (dayOfEra - dayOfEra / 1_460 + dayOfEra / 36_524 - dayOfEra / 146_096) / 365
	let year: Int64 = yearOfEra + era * 400
	let dayOfYear: Int64 = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
	let monthPrime: Int64 = (5 * dayOfYear + 2) / 153
	let day: UInt32 = UInt32(dayOfYear - (153 * monthPrime + 2) / 5 + 1)
	let month: UInt32 = UInt32(monthPrime < 10 ? monthPrime + 3 : monthPrime - 9)
	return (month <= 2 ? year + 1 : year, month, day)
}

// MARK: - KeychainFile Creation & Insertion

extension KeychainFile {
	private static let keyRecordUnknown3: UInt32 = 4
	private static let privateKeyRecordUnknown3: UInt32 = 5

	/// Create a new unlocked keychain database protected by `password`.
	public static func create(
		password: Data,
		options: CreateOptions = CreateOptions()
	) throws -> Self {
		var tables: [Table] = []
		tables.reserveCapacity(AppleSchema.tables.count)

		for template in AppleSchema.tables {
			let recordType: RecordType = .init(template.relationID)
			let templateOffset: Int = KeychainFormat.tableHeaderLength + 4
			let indexes: TableIndexes
			if let parsed = try? IndexBlob.parse(template.indexData, tableOffset: templateOffset, relation: nil) {
				indexes = .parsed(parsed)
			} else {
				indexes = .raw(template.indexData)
			}

			var slots: [Slot] = []
			switch recordType {
			case .schemaInfo:
				for (number, row) in AppleSchema.relations.enumerated() {
					slots.append(
						.record(
							Self.schemaRecord(
								number: UInt32(number),
								attributes: [
									.uint32(row.relationID),
									row.name.map { .string($0) },
								]
							)
						)
					)
				}

			case .schemaIndexes:
				for (number, row) in AppleSchema.indexes.enumerated() {
					slots.append(
						.record(
							Self.schemaRecord(
								number: UInt32(number),
								attributes: [
									.uint32(row.relationID),
									.uint32(row.indexID),
									.uint32(row.attributeID),
									.uint32(row.indexType),
									.uint32(row.indexedDataLocation),
								]
							)
						)
					)
				}

			case .schemaAttributes:
				for (number, row) in AppleSchema.attributes.enumerated() {
					slots.append(
						.record(
							Self.schemaRecord(
								number: UInt32(number),
								attributes: [
									.uint32(row.relationID),
									.uint32(row.attributeID),
									.uint32(row.nameFormat),
									row.name.map { .string($0) },
									row.nameID.map { .blob($0) },
									.uint32(row.format),
								]
							)
						)
					)
				}

			case .metadata:
				break

			default:
				slots.append(.empty)
			}

			let layout: [Int] = slots.enumerated().compactMap { $0.element.record == nil ? nil : $0.offset }
			tables.append(
				Table(
					recordType: recordType,
					freeListHead: template.freeList,
					slots: slots,
					layout: layout,
					indexes: indexes
				)
			)
		}

		let keys: DbKeys = .init(
			encryptionKey: SecretBytes(randomBytes(KeychainCrypto.keyLength)),
			signingKey: SecretBytes(randomBytes(20)),
			privateACL: Data()
		)
		var blob: DbBlob = .init(
			version: KeychainCrypto.defaultBlobVersion,
			startCryptoBlob: 0,
			totalLength: 0,
			randomSignature: randomBytes(16),
			sequence: 0,
			idleTimeout: options.idleTimeout,
			lockOnSleep: options.lockOnSleep,
			parametersPadding: Data(repeating: 0, count: 3),
			salt: randomBytes(KeychainCrypto.saltLength),
			iv: randomBytes(KeychainCrypto.blockSize),
			blobSignature: Data(repeating: 0, count: 20),
			publicACL: ACLBlob.databasePublicACL(),
			cryptoBlob: Data()
		)
		try blob.seal(password: password, keys: keys)

		guard let metadataIndex = tables.firstIndex(where: { $0.recordType == .metadata }) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_METADATA")
		}
		tables[metadataIndex].slots.append(
			.record(
				Record(
					number: 0,
					version: AppleSchema.recordVersion,
					unknown3: 0,
					unknown5: 0,
					keyData: blob.toData(),
					attributes: []
				)
			)
		)
		tables[metadataIndex].layout = [0]

		let container: KeychainContainer = .init(
			version: KeychainFormat.version,
			headerSize: KeychainFormat.headerSizeField,
			authOffset: 0,
			tables: tables,
			commitVersion: 1
		)

		var file: Self = try fromData(container.toData())
		try file.unlock(password: password)
		return file
	}

	public static func create(
		password: String,
		options: CreateOptions = CreateOptions()
	) throws -> Self {
		try create(password: Data(password.utf8), options: options)
	}

	/// Store a password item with its own wrapped 3DES item key.
	public mutating func addPassword(
		recordType: RecordType,
		item: NewItem,
		secret: Data,
		timestamp: String? = nil
	) throws {
		let access: ApplicationAccess = item.trustedApplications.isEmpty
		? .allowAny
		: .trustedApplications(item.trustedApplications)
		try addPassword(
			recordType: recordType,
			item: item,
			secret: secret,
			timestamp: timestamp ?? nowKeychainTimestamp(),
			access: access
		)
	}

	/// Store a password item with an explicit native `ApplicationAccess` policy.
	public mutating func addPassword(
		recordType: RecordType,
		item: NewItem,
		secret: Data,
		timestamp: String,
		access: ApplicationAccess
	) throws {
		guard let keys else { throw KeychainError.locked }
		let encryptionKey: Data = keys.encryptionKey.data
		let signingKey: Data = keys.signingKey.data

		let itemKey: SecretBytes = .init(randomBytes(KeychainCrypto.keyLength))
		var label: Data = .init(capacity: 20)
		label.append(KeychainCrypto.ssgpMagic)
		label.append(randomBytes(16))

		let printName: String = item.printName()
		guard let keyRelation = schema.relation(for: .symmetricKey) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_SYMMETRIC_KEY")
		}
		let keyAttributes: [Value?] = ItemKeyRecord.forItemKey(label: label).toAttributes(for: keyRelation)
		let keyBlobData: Data = try wrapItemKey(
			itemKey: itemKey,
			encryptionKey: encryptionKey,
			signingKey: signingKey,
			printName: printName,
			access: access
		)

		let ssgpIV: Data = randomBytes(KeychainCrypto.blockSize)
		let ssgp: SSGP = try .seal(label: label, iv: ssgpIV, itemKey: itemKey.data, secret: secret)

		guard let itemRelation = schema.relation(for: recordType) else {
			throw KeychainError.format(String(format: "keychain has no 0x%08x relation", recordType.rawValue))
		}
		var itemAttributes: [Value?] = item
			.toPasswordRecord(printName: printName, timestamp: timestamp)
			.toAttributes(for: itemRelation)
		if let table = keychain.table(for: recordType), let uniqueIDs = table.uniqueIndexAttributeIDs {
			Self.fillUniqueKey(relation: itemRelation, uniqueIDs: uniqueIDs, attributes: &itemAttributes)
		}

		if
			let table = keychain.table(for: recordType),
			table.hasRecordWithUniqueKey(relation: itemRelation, attributes: itemAttributes)
		{
			throw KeychainError.duplicateItem
		}

		guard let keyTableIndex = keychain.tableIndex(for: .symmetricKey) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_SYMMETRIC_KEY")
		}
		guard let itemTableIndex = keychain.tableIndex(for: recordType) else {
			throw KeychainError.missingTable("password table")
		}

		keychain.bumpCommitVersion()
		let version: UInt32 = keychain.commitVersion ?? 1

		keychain.tables[keyTableIndex].insert(
			Record(
				number: 0,
				version: version,
				unknown3: Self.keyRecordUnknown3,
				unknown5: 0,
				keyData: keyBlobData,
				attributes: keyAttributes
			)
		)
		keychain.tables[itemTableIndex].insert(
			Record(
				number: 0,
				version: version,
				unknown3: 0,
				unknown5: 0,
				keyData: ssgp.toData(),
				attributes: itemAttributes
			)
		)

		for touched in [RecordType.symmetricKey, recordType] {
			guard
				let relation = schema.relation(for: touched),
				let tableIndex = keychain.tableIndex(for: touched)
			else {
				continue
			}
			try keychain.tables[tableIndex].rebuildIndexes(relation: relation)
		}

		rememberItemKey(label: label, key: itemKey)
	}

	/// Store an X.509 certificate and matching RSA PKCS#8 private key, returning the 20-byte public key hash.
	@discardableResult
	public mutating func addIdentity(_ identity: NewIdentity) throws -> Data {
		let access: ApplicationAccess = identity.trustedApplications.isEmpty
		? .allowAny
		: .trustedApplications(identity.trustedApplications)
		return try addIdentity(identity, access: access)
	}

	/// Store an identity with an explicit native `ApplicationAccess` policy, returning the 20-byte public key hash.
	@discardableResult
	public mutating func addIdentity(
		_ identity: NewIdentity,
		access: ApplicationAccess
	) throws -> Data {
		try ensureRelation(.x509Certificate)
		guard let keys else { throw KeychainError.locked }
		let encryptionKey: Data = keys.encryptionKey.data
		let signingKey: Data = keys.signingKey.data

		let certificate: X509CertificateDER = try .parse(identity.certificate)
		let publicKeyHash: Data = certificate.publicKeyHash
		let label: String = identity.label ?? certificate.commonName ?? hexEncode(publicKeyHash)

		let keyInfo: PrivateKeyInfoDER = try .parse(identity.privateKey)
		guard keyInfo.isRSA else {
			throw KeychainError.other("only RSA private keys are supported")
		}
		let keySize: UInt32 = try keyInfo.rsaKeySizeInBits()

		guard let certRelation = schema.relation(for: .x509Certificate) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_X509_CERTIFICATE")
		}
		guard let keyRelation = schema.relation(for: .privateKey) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_PRIVATE_KEY")
		}

		let certAttributes: [Value?] = CertificateRecord
			.forCertificate(label: label, certificate: certificate)
			.toAttributes(for: certRelation)
		let keyAttributes: [Value?] = PrivateKeyRecord
			.forPrivateKey(label: label, publicKeyHash: publicKeyHash, keySizeInBits: keySize)
			.toAttributes(for: keyRelation)

		let keyBlobData: Data = try wrapPrivateKey(
			privateKey: identity.privateKey,
			encryptionKey: encryptionKey,
			signingKey: signingKey,
			label: label,
			keySize: keySize,
			access: access
		)

		guard let keyTableIndex = keychain.tableIndex(for: .privateKey) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_PRIVATE_KEY")
		}
		guard let certTableIndex = keychain.tableIndex(for: .x509Certificate) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_X509_CERTIFICATE")
		}

		keychain.bumpCommitVersion()
		let version: UInt32 = keychain.commitVersion ?? 1

		keychain.tables[keyTableIndex].insert(
			Record(
				number: 0,
				version: version,
				unknown3: Self.privateKeyRecordUnknown3,
				unknown5: 0,
				keyData: keyBlobData,
				attributes: keyAttributes
			)
		)
		keychain.tables[certTableIndex].insert(
			Record(
				number: 0,
				version: version,
				unknown3: 0,
				unknown5: 0,
				keyData: identity.certificate,
				attributes: certAttributes
			)
		)

		for touched in [RecordType.privateKey, RecordType.x509Certificate] {
			guard
				let relation = schema.relation(for: touched),
				let tableIndex = keychain.tableIndex(for: touched)
			else {
				continue
			}
			try keychain.tables[tableIndex].rebuildIndexes(relation: relation)
		}

		return publicKeyHash
	}

	private mutating func ensureRelation(_ recordType: RecordType) throws {
		if keychain.table(for: recordType) != nil {
			return
		}
		guard let definition = AppleSchema.onDemandRelations.first(where: { $0.relation.relationID == recordType.rawValue }) else {
			throw KeychainError.other("this keychain has no \(recordType.name) table, and adding that relation is not supported")
		}

		guard let infoIndex = keychain.tableIndex(for: .schemaInfo) else {
			throw KeychainError.missingTable("CSSM_DL_DB_SCHEMA_INFO")
		}
		keychain.tables[infoIndex].insert(
			Self.schemaRecord(
				number: 0,
				attributes: [
					.uint32(definition.relation.relationID),
					definition.relation.name.map { .string($0) },
				]
			)
		)

		guard let attrsIndex = keychain.tableIndex(for: .schemaAttributes) else {
			throw KeychainError.missingTable("CSSM_DL_DB_SCHEMA_ATTRIBUTES")
		}
		for row in definition.attributes {
			keychain.tables[attrsIndex].insert(
				Self.schemaRecord(
					number: 0,
					attributes: [
						.uint32(row.relationID),
						.uint32(row.attributeID),
						.uint32(row.nameFormat),
						row.name.map { .string($0) },
						row.nameID.map { .blob($0) },
						.uint32(row.format),
					]
				)
			)
		}

		guard let indexesIndex = keychain.tableIndex(for: .schemaIndexes) else {
			throw KeychainError.missingTable("CSSM_DL_DB_SCHEMA_INDEXES")
		}
		for row in definition.indexes {
			keychain.tables[indexesIndex].insert(
				Self.schemaRecord(
					number: 0,
					attributes: [
						.uint32(row.relationID),
						.uint32(row.indexID),
						.uint32(row.attributeID),
						.uint32(row.indexType),
						.uint32(row.indexedDataLocation),
					]
				)
			)
		}

		let table: Table = .init(
			recordType: recordType,
			freeListHead: definition.freeList,
			slots: [.empty],
			layout: [],
			indexes: .parsed(Self.indexDeclarations(from: definition.indexes))
		)
		let insertionIndex: Int = keychain.tables.firstIndex { $0.recordType.rawValue > recordType.rawValue }
			?? keychain.tables.count
		keychain.tables.insert(table, at: insertionIndex)
		try reloadSchema()
	}

	private func wrapItemKey(
		itemKey: SecretBytes,
		encryptionKey: Data,
		signingKey: Data,
		printName: String,
		access: ApplicationAccess
	) throws -> Data {
		let iv: Data = randomBytes(KeychainCrypto.blockSize)
		var blob: KeyBlob = .init(
			version: KeychainCrypto.defaultBlobVersion,
			startCryptoBlob: 0,
			totalLength: 0,
			iv: iv,
			header: .itemKey(),
			wrapped: .itemKey(),
			blobSignature: Data(repeating: 0, count: 20),
			publicACL: .parsed(ACLBlob.forItem(named: printName, access: access)),
			cryptoBlob: try KeychainCrypto.wrapKey(encryptionKey: encryptionKey, iv: iv, key: itemKey.data)
		)
		blob.sign(signingKey: signingKey)
		return blob.toData()
	}

	private func wrapPrivateKey(
		privateKey: Data,
		encryptionKey: Data,
		signingKey: Data,
		label: String,
		keySize: UInt32,
		access: ApplicationAccess
	) throws -> Data {
		let iv: Data = randomBytes(KeychainCrypto.blockSize)
		var blob: KeyBlob = .init(
			version: KeychainCrypto.defaultBlobVersion,
			startCryptoBlob: 0,
			totalLength: 0,
			iv: iv,
			header: .privateKey(keySizeInBits: keySize),
			wrapped: .itemKey(),
			blobSignature: Data(repeating: 0, count: 20),
			publicACL: .parsed(ACLBlob.forItem(named: label, access: access)),
			cryptoBlob: try KeychainCrypto.wrapBlob(encryptionKey: encryptionKey, iv: iv, key: privateKey)
		)
		blob.sign(signingKey: signingKey)
		return blob.toData()
	}

	private static func fillUniqueKey(
		relation: Relation,
		uniqueIDs: [UInt32],
		attributes: inout [Value?]
	) {
		for id in uniqueIDs {
			guard let position = relation.attributes.firstIndex(where: { $0.id == id }) else { continue }
			guard position < attributes.count, attributes[position] == nil else { continue }
			switch relation.attributes[position].format {
			case .sint32: attributes[position] = .sint32(0)
			case .uint32: attributes[position] = .uint32(0)
			case .blob: attributes[position] = .blob(Data())
			case .string: attributes[position] = .string(Data())
			default: break
			}
		}
	}

	private static func indexDeclarations(from rows: [AppleSchema.IndexRow]) -> IndexBlob {
		var indexes: [TableIndex] = []
		for row in rows {
			if let existing = indexes.firstIndex(where: { $0.id == row.indexID }) {
				indexes[existing].attributeIDs.append(row.attributeID)
			} else {
				indexes.append(
					TableIndex(
						id: row.indexID,
						kind: row.indexType == 0 ? 1 : 0,
						attributeIDs: [row.attributeID],
						entries: []
					)
				)
			}
		}
		return IndexBlob(indexes: indexes)
	}

	private static func schemaRecord(number: UInt32, attributes: [Value?]) -> Record {
		Record(
			number: number,
			version: AppleSchema.recordVersion,
			unknown3: 0,
			unknown5: 0,
			keyData: Data(),
			attributes: attributes
		)
	}
}
