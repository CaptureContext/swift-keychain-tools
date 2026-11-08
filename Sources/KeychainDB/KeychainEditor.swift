import Foundation

// MARK: - ItemChanges

/// Patch of attribute changes to apply to an existing keychain item.
public struct ItemChanges: Sendable, Equatable {
	public var label: String?
	public var description: String?
	public var comment: String?
	public var generic: Data?
	public var securityDomain: String?
	public var attributes: [(String, Value)]

	public static func == (lhs: Self, rhs: Self) -> Bool {
		lhs.label == rhs.label
		&& lhs.description == rhs.description
		&& lhs.comment == rhs.comment
		&& lhs.generic == rhs.generic
		&& lhs.securityDomain == rhs.securityDomain
		&& lhs.attributes.count == rhs.attributes.count
		&& zip(lhs.attributes, rhs.attributes).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
	}

	public init(
		label: String? = nil,
		description: String? = nil,
		comment: String? = nil,
		generic: Data? = nil,
		securityDomain: String? = nil,
		attributes: [(String, Value)] = []
	) {
		self.label = label
		self.description = description
		self.comment = comment
		self.generic = generic
		self.securityDomain = securityDomain
		self.attributes = attributes
	}

	public var isEmpty: Bool {
		label == nil
		&& description == nil
		&& comment == nil
		&& generic == nil
		&& securityDomain == nil
		&& attributes.isEmpty
	}

	internal func pairs() -> [(String, Value)] {
		var result: [(String, Value)] = []
		if let label {
			result.append(("PrintName", .blob(Data(label.utf8))))
		}
		if let description {
			result.append(("desc", .blob(Data(description.utf8))))
		}
		if let comment {
			result.append(("icmt", .blob(Data(comment.utf8))))
		}
		if let securityDomain {
			result.append(("sdmn", .blob(Data(securityDomain.utf8))))
		}
		if let generic {
			result.append(("gena", .blob(generic)))
		}
		result.append(contentsOf: attributes)
		return result
	}
}

// MARK: - KeychainSettings

/// Keychain idle-lock and sleep-lock settings stored in `DbBlob`.
public struct KeychainSettings: Sendable, Equatable {
	/// Value macOS stores for "no idle timeout" (`INT_MAX`).
	public static let noTimeout: UInt32 = 0x7fff_ffff

	public var idleTimeout: UInt32
	public var lockOnSleep: Bool

	public init(idleTimeout: UInt32, lockOnSleep: Bool) {
		self.idleTimeout = idleTimeout
		self.lockOnSleep = lockOnSleep
	}

	public var neverTimesOut: Bool {
		idleTimeout == Self.noTimeout
	}

	internal func validate() throws {
		guard idleTimeout > 0, idleTimeout <= Self.noTimeout else {
			throw KeychainError.other(
				"an idle timeout of \(idleTimeout) is out of range; macOS accepts 1...\(Self.noTimeout) seconds"
			)
		}
	}
}

// MARK: - StoredIdentity

public struct StoredIdentity: Sendable, Equatable {
	public let label: String?
	public let publicKeyHash: Data
	public let certificateRecord: UInt32
	public let certificate: Data
	public let privateKeyRecord: UInt32?

	public init(
		label: String?,
		publicKeyHash: Data,
		certificateRecord: UInt32,
		certificate: Data,
		privateKeyRecord: UInt32?
	) {
		self.label = label
		self.publicKeyHash = publicKeyHash
		self.certificateRecord = certificateRecord
		self.certificate = certificate
		self.privateKeyRecord = privateKeyRecord
	}
}

// MARK: - KeychainFile Mutations

extension KeychainFile {
	/// Update an item's attributes, secret, or both in place.
	public mutating func updateItem(
		recordType: RecordType,
		recordNumber: UInt32,
		changes: ItemChanges,
		secret: Data? = nil,
		timestamp: String? = nil
	) throws {
		guard !changes.isEmpty || secret != nil else {
			throw KeychainError.other("nothing to change")
		}
		guard let relation = schema.relation(for: recordType) else {
			throw KeychainError.format(String(format: "keychain has no 0x%08x relation", recordType.rawValue))
		}

		let identityIDs: Set<UInt32> = Set(keychain.table(for: recordType)?.uniqueIndexAttributeIDs ?? [])
		var updates: [(Int, Value)] = []
		for (name, value) in changes.pairs() {
			guard let position = relation.index(of: name) else {
				throw KeychainError.other("\(recordType.name) has no attribute named \(name)")
			}
			let attribute: AttributeDef = relation.attributes[position]
			if identityIDs.contains(attribute.id) {
				throw KeychainError.other("\(name) identifies the item; change it by deleting and adding, not updating")
			}
			updates.append((position, try Self.coerce(name: name, value: value, format: attribute.format)))
		}

		let newPayload: Data?
		if let secret {
			guard let item = items(ofType: recordType).first(where: { $0.number == recordNumber }) else {
				throw KeychainError.noSuchItem
			}
			let ssgp: SSGP = try .parse(item.record.keyData)
			guard let key = itemKey(forLabel: ssgp.label) else {
				throw isUnlocked ? KeychainError.missingItemKey(label: ssgp.labelHex) : KeychainError.locked
			}
			let iv: Data = randomBytes(KeychainCrypto.blockSize)
			newPayload = try SSGP.seal(label: ssgp.label, iv: iv, itemKey: key.data, secret: secret).toData()
		} else {
			newPayload = nil
		}

		guard let tableIndex = keychain.tableIndex(for: recordType) else {
			throw KeychainError.missingTable("item table")
		}

		let effectiveTimestamp: String = timestamp ?? nowKeychainTimestamp()
		let modifiedIndex: Int? = relation.index(of: "mdat")
		keychain.bumpCommitVersion()
		let version: UInt32 = keychain.commitVersion ?? 1

		let found: Bool = try keychain.tables[tableIndex].mutateRecord(number: recordNumber) { record in
			for (position, value) in updates {
				record.setAttribute(at: position, to: value)
			}
			if let modifiedIndex {
				record.setAttribute(at: modifiedIndex, to: .date(Self.dateBytes(effectiveTimestamp)))
			}
			if let newPayload {
				record.keyData = newPayload
			}
			record.version = version
		}
		guard found else { throw KeychainError.noSuchItem }
		try keychain.tables[tableIndex].rebuildIndexes(relation: relation)
	}

	/// Delete an item and its associated symmetric item key. Returns the number of records removed.
	@discardableResult
	public mutating func deleteItem(
		recordType: RecordType,
		recordNumber: UInt32
	) throws -> Int {
		guard let item = items(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let label: Data? = (try? SSGP.parse(item.record.keyData))?.label
		let keyRecord: UInt32? = label.flatMap { keyRecordNumber(forLabel: $0) }

		guard let itemTableIndex = keychain.tableIndex(for: recordType) else {
			throw KeychainError.missingTable("item table")
		}

		var removed: Int = 0
		if keychain.tables[itemTableIndex].delete(recordNumber: recordNumber) {
			removed += 1
		}
		if let relation = schema.relation(for: recordType) {
			try keychain.tables[itemTableIndex].rebuildIndexes(relation: relation)
		}

		if
			let keyRecord,
			let keyTableIndex = keychain.tableIndex(for: .symmetricKey)
		{
			if keychain.tables[keyTableIndex].delete(recordNumber: keyRecord) {
				removed += 1
			}
			if let relation = schema.relation(for: .symmetricKey) {
				try keychain.tables[keyTableIndex].rebuildIndexes(relation: relation)
			}
		}

		for _ in 0..<removed {
			keychain.bumpCommitVersion()
		}
		if let label {
			forgetItemKey(label: label)
		}
		return removed
	}

	/// Delete a certificate record while leaving its private key in place.
	@discardableResult
	public mutating func deleteCertificate(publicKeyHash: Data) throws -> Int {
		try deleteIdentityRecords(publicKeyHash: publicKeyHash, includeKeys: false)
	}

	/// Delete a certificate and any matching private/public key records.
	@discardableResult
	public mutating func deleteIdentity(publicKeyHash: Data) throws -> Int {
		try deleteIdentityRecords(publicKeyHash: publicKeyHash, includeKeys: true)
	}

	/// Rewrite an item's native application access list (`[]` means allow any).
	public mutating func setItemTrust(
		recordType: RecordType,
		recordNumber: UInt32,
		trustedApplications: [TrustedApplication]
	) throws {
		let access: ApplicationAccess = trustedApplications.isEmpty
		? .allowAny
		: .trustedApplications(trustedApplications)
		try setItemAccess(recordType: recordType, recordNumber: recordNumber, access: access)
	}

	/// Rewrite an item's native application access (`allowAny`, `prompt`, or `trustedApplications`).
	public mutating func setItemAccess(
		recordType: RecordType,
		recordNumber: UInt32,
		access: ApplicationAccess
	) throws {
		guard let item = items(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let ssgp: SSGP = try .parse(item.record.keyData)
		guard let keyNumber = keyRecordNumber(forLabel: ssgp.label) else {
			throw KeychainError.missingItemKey(label: hexEncode(ssgp.label))
		}
		try setKeyRecordAccess(
			recordType: .symmetricKey,
			recordNumber: keyNumber,
			fallbackName: item.label ?? "",
			access: access
		)
	}

	public mutating func setPrivateKeyTrust(
		recordNumber: UInt32,
		trustedApplications: [TrustedApplication]
	) throws {
		let access: ApplicationAccess = trustedApplications.isEmpty
		? .allowAny
		: .trustedApplications(trustedApplications)
		try setPrivateKeyAccess(recordNumber: recordNumber, access: access)
	}

	public mutating func setPrivateKeyAccess(
		recordNumber: UInt32,
		access: ApplicationAccess
	) throws {
		guard let record = records(ofType: .privateKey).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let name: String = schema.attribute(for: .privateKey, in: record, named: "PrintName")?
			.bytesValue
			.map { String(decoding: trimNUL($0), as: UTF8.self) } ?? ""
		try setKeyRecordAccess(
			recordType: .privateKey,
			recordNumber: recordNumber,
			fallbackName: name,
			access: access
		)
	}

	public func itemApplicationAccess(
		recordType: RecordType,
		recordNumber: UInt32
	) throws -> ApplicationAccess? {
		guard let item = items(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let ssgp: SSGP = try .parse(item.record.keyData)
		guard let keyNumber = keyRecordNumber(forLabel: ssgp.label) else {
			throw KeychainError.missingItemKey(label: hexEncode(ssgp.label))
		}
		return try keyRecordApplicationAccess(recordType: .symmetricKey, recordNumber: keyNumber)
	}

	public func privateKeyApplicationAccess(recordNumber: UInt32) throws -> ApplicationAccess? {
		try keyRecordApplicationAccess(recordType: .privateKey, recordNumber: recordNumber)
	}

	public func itemTrustedApplications(
		recordType: RecordType,
		recordNumber: UInt32
	) throws -> [TrustedApplication]? {
		guard let item = items(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let ssgp: SSGP = try .parse(item.record.keyData)
		guard let keyNumber = keyRecordNumber(forLabel: ssgp.label) else {
			throw KeychainError.missingItemKey(label: hexEncode(ssgp.label))
		}
		return try keyRecordTrustedApplications(recordType: .symmetricKey, recordNumber: keyNumber)
	}

	public func privateKeyTrustedApplications(recordNumber: UInt32) throws -> [TrustedApplication]? {
		try keyRecordTrustedApplications(recordType: .privateKey, recordNumber: recordNumber)
	}

	/// Change the keychain master password, preserving all database and item keys.
	public mutating func changePassword(old: Data, new: Data) throws {
		var blob: DbBlob = try dbBlob()
		let unlockedKeys: DbKeys = try blob.unlock(password: old)
		blob.salt = randomBytes(KeychainCrypto.saltLength)
		blob.iv = randomBytes(KeychainCrypto.blockSize)
		try blob.seal(password: new, keys: unlockedKeys)
		try replaceDbBlob(blob)
		try unlock(password: new)
	}

	public mutating func changePassword(old: String, new: String) throws {
		try changePassword(old: Data(old.utf8), new: Data(new.utf8))
	}

	public func settings() throws -> KeychainSettings {
		let blob: DbBlob = try dbBlob()
		return KeychainSettings(idleTimeout: blob.idleTimeout, lockOnSleep: blob.lockOnSleep)
	}

	public mutating func setSettings(_ settings: KeychainSettings) throws {
		try settings.validate()
		guard let keys else { throw KeychainError.locked }
		var blob: DbBlob = try dbBlob()
		blob.idleTimeout = settings.idleTimeout
		blob.lockOnSleep = settings.lockOnSleep
		blob.sign(signingKey: keys.signingKey.data)
		try replaceDbBlob(blob)
	}

	/// Stored X.509 certificates paired with their matching private key record numbers.
	public func identities() -> [StoredIdentity] {
		var keyByLabel: [(Data, UInt32)] = []
		for record in records(ofType: .privateKey) {
			if let label = schema.attribute(for: .privateKey, in: record, named: "Label")?.bytesValue {
				keyByLabel.append((label, record.number))
			}
		}

		return records(ofType: .x509Certificate).map { record in
			let publicKeyHash: Data = schema
				.attribute(for: .x509Certificate, in: record, named: "PublicKeyHash")?
				.bytesValue ?? Data()
			let label: String? = schema
				.attribute(for: .x509Certificate, in: record, named: "PrintName")?
				.bytesValue
				.map { String(decoding: trimNUL($0), as: UTF8.self) }
				.flatMap { $0.isEmpty ? nil : $0 }
			let privateKeyRecord: UInt32? = keyByLabel.first { $0.0 == publicKeyHash }?.1
			return StoredIdentity(
				label: label,
				publicKeyHash: publicKeyHash,
				certificateRecord: record.number,
				certificate: record.keyData,
				privateKeyRecord: privateKeyRecord
			)
		}
	}

	/// Unwrap a stored private key record as PKCS#8 DER. Requires an unlocked keychain.
	public func privateKeyPKCS8(recordNumber: UInt32) throws -> SecretBytes {
		guard let keys else { throw KeychainError.locked }
		guard let record = records(ofType: .privateKey).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let blob: KeyBlob = try .parse(record.keyData)
		return try KeychainCrypto.unwrapBlob(
			encryptionKey: keys.encryptionKey.data,
			iv: blob.iv,
			wrapped: blob.cryptoBlob
		)
	}

	// MARK: - Private helpers

	private mutating func deleteIdentityRecords(
		publicKeyHash: Data,
		includeKeys: Bool
	) throws -> Int {
		var targets: [(RecordType, UInt32)] = []
		for record in records(ofType: .x509Certificate) {
			let stored: Data? = schema.attribute(for: .x509Certificate, in: record, named: "PublicKeyHash")?.bytesValue
			if stored == publicKeyHash {
				targets.append((.x509Certificate, record.number))
			}
		}
		if includeKeys {
			for recordType in [RecordType.privateKey, RecordType.publicKey] {
				for record in records(ofType: recordType) {
					let label: Data? = schema.attribute(for: recordType, in: record, named: "Label")?.bytesValue
					if label == publicKeyHash {
						targets.append((recordType, record.number))
					}
				}
			}
		}
		guard !targets.isEmpty else { throw KeychainError.noSuchItem }

		var removed: Int = 0
		for (recordType, number) in targets {
			guard let tableIndex = keychain.tableIndex(for: recordType) else { continue }
			if keychain.tables[tableIndex].delete(recordNumber: number) {
				removed += 1
			}
			if let relation = schema.relation(for: recordType) {
				try keychain.tables[tableIndex].rebuildIndexes(relation: relation)
			}
		}
		for _ in 0..<removed {
			keychain.bumpCommitVersion()
		}
		return removed
	}

	private func keyRecordTrustedApplications(
		recordType: RecordType,
		recordNumber: UInt32
	) throws -> [TrustedApplication]? {
		guard let record = records(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let blob: KeyBlob = try .parse(record.keyData)
		return blob.publicACL.trustedApplications
	}

	private func keyRecordApplicationAccess(
		recordType: RecordType,
		recordNumber: UInt32
	) throws -> ApplicationAccess? {
		guard let record = records(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let blob: KeyBlob = try .parse(record.keyData)
		return blob.publicACL.applicationAccess
	}

	private mutating func setKeyRecordAccess(
		recordType: RecordType,
		recordNumber: UInt32,
		fallbackName: String,
		access: ApplicationAccess
	) throws {
		guard let keys else { throw KeychainError.locked }
		let signingKey: Data = keys.signingKey.data

		guard let existingRecord = records(ofType: recordType).first(where: { $0.number == recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		let existingBlob: KeyBlob = try .parse(existingRecord.keyData)
		guard let existingName = existingBlob.publicACL.itemName else {
			throw KeychainError.other(
				"this item's access control is in a form this build does not parse; refusing to overwrite it"
			)
		}
		let name: String = existingName.isEmpty ? fallbackName : existingName
		let acl: ACLBlob = .forItem(named: name, access: access)

		guard let tableIndex = keychain.tableIndex(for: recordType) else {
			throw KeychainError.missingTable("key record table")
		}
		keychain.bumpCommitVersion()

		let updated: Bool = try keychain.tables[tableIndex].mutateRecord(number: recordNumber) { record in
			var blob: KeyBlob = try .parse(record.keyData)
			blob.publicACL = .parsed(acl)
			blob.sign(signingKey: signingKey)
			record.keyData = blob.toData()
		}
		guard updated else { throw KeychainError.noSuchItem }
	}

	private mutating func replaceDbBlob(_ blob: DbBlob) throws {
		let bytes: Data = blob.toData()
		guard let tableIndex = keychain.tableIndex(for: .metadata) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_METADATA")
		}
		keychain.bumpCommitVersion()
		let updated: Bool = try keychain.tables[tableIndex].mutateFirstRecord { record in
			record.keyData = bytes
			record.unknown3 = record.unknown3 &+ 1
		}
		guard updated else {
			throw KeychainError.format("metadata table has no record")
		}
	}

	private func keyRecordNumber(forLabel label: Data) -> UInt32? {
		records(ofType: .symmetricKey).first { record in
			schema.attribute(for: .symmetricKey, in: record, named: "Label")?.bytesValue == label
		}?.number
	}

	private static func coerce(
		name: String,
		value: Value,
		format: AttributeFormat
	) throws -> Value {
		let bytes: Data
		switch value {
		case let .blob(data), let .string(data):
			bytes = data
		case .uint32, .sint32:
			switch format {
			case .uint32, .sint32: return value
			default: throw KeychainError.other("\(name) is not a number attribute")
			}
		case .date:
			guard format == .timeDate else {
				throw KeychainError.other("\(name) is not a date attribute")
			}
			return value
		}

		let text: String = String(decoding: bytes, as: UTF8.self)
		switch format {
		case .blob, .string:
			return .blob(bytes)

		case .uint32, .sint32:
			if KeychainFile.fourCharCodeAttributes.contains(name), bytes.count == 4 {
				return .uint32(readBE32(Array(bytes), at: 0))
			}
			guard let number = Int64(text.trimmingCharacters(in: .whitespacesAndNewlines)) else {
				throw KeychainError.other("\(name) is a number attribute; \(text) is not a number")
			}
			if format == .uint32 {
				guard let u32 = UInt32(exactly: number) else {
					throw KeychainError.other("\(number) does not fit \(name)")
				}
				return .uint32(u32)
			}
			guard let i32 = Int32(exactly: number) else {
				throw KeychainError.other("\(number) does not fit \(name)")
			}
			return .sint32(i32)

		case .timeDate:
			let trimmed: String = text.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
			guard trimmed.utf8.count == 15, trimmed.hasSuffix("Z") else {
				throw KeychainError.other("\(name) is a date; expected YYYYMMDDhhmmssZ, got \(trimmed)")
			}
			return .date(dateBytes(trimmed))

		default:
			throw KeychainError.other("\(name) has attribute format \(format), which this build cannot write")
		}
	}

	private static func dateBytes(_ timestamp: String) -> Data {
		var bytes: [UInt8] = Array(timestamp.utf8)
		if bytes.count < 16 {
			bytes.append(contentsOf: repeatElement(0, count: 16 - bytes.count))
		}
		return Data(bytes.prefix(16))
	}
}
