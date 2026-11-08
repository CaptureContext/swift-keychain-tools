import Darwin
import Foundation

// MARK: - Item

/// A keychain record paired with its relation type and schema for typed attribute access.
public struct Item: Sendable, Equatable {
	public let recordType: RecordType
	public let record: Record
	private let schema: Schema

	public init(
		recordType: RecordType,
		record: Record,
		schema: Schema
	) {
		self.recordType = recordType
		self.record = record
		self.schema = schema
	}

	public var number: UInt32 { record.number }

	public func attribute(named name: String) -> Value? {
		schema.attribute(for: recordType, in: record, named: name)
	}

	/// Attribute bytes decoded as UTF-8, NUL-trimmed; returns `nil` when empty.
	public func text(named name: String) -> String? {
		guard let bytes = attribute(named: name)?.bytesValue else { return nil }
		let trimmed: Data = trimNUL(bytes)
		guard !trimmed.isEmpty else { return nil }
		return String(decoding: trimmed, as: UTF8.self)
	}

	public func numberAttribute(named name: String) -> UInt32? {
		attribute(named: name)?.uint32Value
	}

	public var account: String? { text(named: "acct") }
	public var service: String? { text(named: "svce") }
	public var server: String? { text(named: "srvr") }
	public var label: String? { text(named: "PrintName") }
	public var path: String? { text(named: "path") }
	public var port: UInt32? {
		guard let value = numberAttribute(named: "port"), value != 0 else { return nil }
		return value
	}
	public var volume: String? { text(named: "vlme") }
	public var address: String? { text(named: "addr") }
	public var signature: String? { text(named: "ssig") }
	public var created: String? { text(named: "cdat") }
	public var modified: String? { text(named: "mdat") }

	public func displayAttribute(named name: String) -> String? {
		guard let value = attribute(named: name) else { return nil }
		if
			KeychainFile.fourCharCodeAttributes.contains(name),
			let number = value.uint32Value
		{
			let bytes: [UInt8] = [
				UInt8((number >> 24) & 0xff),
				UInt8((number >> 16) & 0xff),
				UInt8((number >> 8) & 0xff),
				UInt8(number & 0xff),
			]
			if bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7f }) {
				return String(decoding: bytes, as: UTF8.self)
			}
		}
		return value.displayString
	}

	public var attributes: [(String, Value)] {
		schema.namedAttributes(for: recordType, in: record)
	}

	public var hasSecret: Bool {
		(try? SSGP.parse(record.keyData)) != nil
	}
}

// MARK: - ItemRef

/// Opaque, revision-bound item identity safe for read-then-write pipelines.
public struct ItemRef: Sendable, Hashable {
	private static let prefix: String = "kc-ref-v1:"

	public let keychainURL: URL
	public let commitVersion: UInt32
	public let recordType: RecordType
	public let recordNumber: UInt32

	internal init(
		keychainURL: URL,
		commitVersion: UInt32,
		recordType: RecordType,
		recordNumber: UInt32
	) {
		self.keychainURL = keychainURL
		self.commitVersion = commitVersion
		self.recordType = recordType
		self.recordNumber = recordNumber
	}

	public var className: String? {
		QueryHelpers.className(for: recordType)
	}

	private struct WirePayload: Codable {
		private enum CodingKeys: String, CodingKey {
			case keychain
			case commitVersion = "commit_version"
			case recordType = "record_type"
			case recordNumber = "record_number"
		}

		internal let keychain: String
		internal let commitVersion: UInt32
		internal let recordType: UInt32
		internal let recordNumber: UInt32
	}

	public func encode() throws -> String {
		let wire: WirePayload = .init(
			keychain: keychainURL.path,
			commitVersion: commitVersion,
			recordType: recordType.rawValue,
			recordNumber: recordNumber
		)
		let encoder: JSONEncoder = .init()
		encoder.outputFormatting = [.sortedKeys]
		let data: Data = try encoder.encode(wire)
		let base64URL: String = data.base64EncodedString()
			.replacingOccurrences(of: "+", with: "-")
			.replacingOccurrences(of: "/", with: "_")
			.replacingOccurrences(of: "=", with: "")
		return "\(Self.prefix)\(base64URL)"
	}

	public static func decode(_ encoded: String) throws -> Self {
		let trimmed: String = encoded.trimmingCharacters(in: .whitespacesAndNewlines)
		guard trimmed.hasPrefix(prefix) else {
			throw KeychainError.other("expected a kc-ref-v1 item reference")
		}
		var base64: String = String(trimmed.dropFirst(prefix.count))
			.replacingOccurrences(of: "-", with: "+")
			.replacingOccurrences(of: "_", with: "/")
		let remainder: Int = base64.count % 4
		if remainder != 0 {
			base64.append(String(repeating: "=", count: 4 - remainder))
		}
		guard let data = Data(base64Encoded: base64) else {
			throw KeychainError.other("invalid item reference: malformed base64")
		}
		let wire: WirePayload
		do {
			wire = try JSONDecoder().decode(WirePayload.self, from: data)
		} catch {
			throw KeychainError.other("invalid item reference: \(error)")
		}
		return Self(
			keychainURL: URL(fileURLWithPath: wire.keychain),
			commitVersion: wire.commitVersion,
			recordType: RecordType(wire.recordType),
			recordNumber: wire.recordNumber
		)
	}
}

// MARK: - Query

/// Structured attribute-match criteria for password lookups.
public struct Query: Sendable, Equatable {
	public var recordType: RecordType?
	public var account: String?
	public var service: String?
	public var server: String?
	public var label: String?
	public var path: String?
	public var port: UInt32?
	public var volume: String?
	public var address: String?
	public var signature: String?
	public var description: String?
	public var comment: String?
	public var securityDomain: String?
	public var generic: String?
	public var attributes: [(String, String)]

	public static func == (lhs: Self, rhs: Self) -> Bool {
		lhs.recordType == rhs.recordType
		&& lhs.account == rhs.account
		&& lhs.service == rhs.service
		&& lhs.server == rhs.server
		&& lhs.label == rhs.label
		&& lhs.path == rhs.path
		&& lhs.port == rhs.port
		&& lhs.volume == rhs.volume
		&& lhs.address == rhs.address
		&& lhs.signature == rhs.signature
		&& lhs.description == rhs.description
		&& lhs.comment == rhs.comment
		&& lhs.securityDomain == rhs.securityDomain
		&& lhs.generic == rhs.generic
		&& lhs.attributes.count == rhs.attributes.count
		&& zip(lhs.attributes, rhs.attributes).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
	}

	public init(
		recordType: RecordType? = nil,
		account: String? = nil,
		service: String? = nil,
		server: String? = nil,
		label: String? = nil,
		path: String? = nil,
		port: UInt32? = nil,
		volume: String? = nil,
		address: String? = nil,
		signature: String? = nil,
		description: String? = nil,
		comment: String? = nil,
		securityDomain: String? = nil,
		generic: String? = nil,
		attributes: [(String, String)] = []
	) {
		self.recordType = recordType
		self.account = account
		self.service = service
		self.server = server
		self.label = label
		self.path = path
		self.port = port
		self.volume = volume
		self.address = address
		self.signature = signature
		self.description = description
		self.comment = comment
		self.securityDomain = securityDomain
		self.generic = generic
		self.attributes = attributes
	}

	public static func generic() -> Self {
		Self(recordType: .genericPassword)
	}

	public static func internet() -> Self {
		Self(recordType: .internetPassword)
	}

	public static func appleShare() -> Self {
		Self(recordType: .appleSharePassword)
	}

	public var isEmpty: Bool {
		account == nil
		&& service == nil
		&& server == nil
		&& label == nil
		&& path == nil
		&& port == nil
		&& volume == nil
		&& address == nil
		&& signature == nil
		&& description == nil
		&& comment == nil
		&& securityDomain == nil
		&& generic == nil
		&& attributes.isEmpty
	}

	internal func matches(_ item: Item) -> Bool {
		func matchesText(_ wanted: String?, _ actual: String?) -> Bool {
			guard let wanted else { return true }
			return actual == wanted
		}

		return matchesText(account, item.account)
		&& matchesText(service, item.service)
		&& matchesText(server, item.server)
		&& matchesText(label, item.label)
		&& matchesText(path, item.path)
		&& matchesText(volume, item.volume)
		&& matchesText(address, item.address)
		&& matchesText(signature, item.signature)
		&& matchesText(description, item.text(named: "desc"))
		&& matchesText(comment, item.text(named: "icmt"))
		&& matchesText(securityDomain, item.text(named: "sdmn"))
		&& matchesText(generic, item.text(named: "gena"))
		&& (port == nil || item.port == port)
		&& attributes.allSatisfy { name, wanted in
			item.displayAttribute(named: name) == wanted
		}
	}
}

// MARK: - KeychainInfo

public struct KeychainInfo: Sendable, Equatable {
	public let version: UInt32
	public let tables: [(RecordType, Int)]
	public let blobVersion: UInt32
	public let sequence: UInt32
	public let idleTimeout: UInt32
	public let lockOnSleep: Bool
	public let salt: String
	public let iv: String
	public let pbkdf2Iterations: UInt32

	public static func == (lhs: Self, rhs: Self) -> Bool {
		lhs.version == rhs.version
		&& lhs.tables.count == rhs.tables.count
		&& zip(lhs.tables, rhs.tables).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
		&& lhs.blobVersion == rhs.blobVersion
		&& lhs.sequence == rhs.sequence
		&& lhs.idleTimeout == rhs.idleTimeout
		&& lhs.lockOnSleep == rhs.lockOnSleep
		&& lhs.salt == rhs.salt
		&& lhs.iv == rhs.iv
		&& lhs.pbkdf2Iterations == rhs.pbkdf2Iterations
	}

	public init(
		version: UInt32,
		tables: [(RecordType, Int)],
		blobVersion: UInt32,
		sequence: UInt32,
		idleTimeout: UInt32,
		lockOnSleep: Bool,
		salt: String,
		iv: String,
		pbkdf2Iterations: UInt32
	) {
		self.version = version
		self.tables = tables
		self.blobVersion = blobVersion
		self.sequence = sequence
		self.idleTimeout = idleTimeout
		self.lockOnSleep = lockOnSleep
		self.salt = salt
		self.iv = iv
		self.pbkdf2Iterations = pbkdf2Iterations
	}
}

// MARK: - KeychainVerification

public struct KeychainVerification: Sendable, Equatable {
	public let databaseSignatureValid: Bool
	public let verifiedKeyCount: Int
	public let totalKeyCount: Int
	public let readableItemCount: Int
	public let totalItemCount: Int
	public let parsedIndexTableCount: Int
	public let totalTableCount: Int

	public init(
		databaseSignatureValid: Bool,
		verifiedKeyCount: Int,
		totalKeyCount: Int,
		readableItemCount: Int,
		totalItemCount: Int,
		parsedIndexTableCount: Int,
		totalTableCount: Int
	) {
		self.databaseSignatureValid = databaseSignatureValid
		self.verifiedKeyCount = verifiedKeyCount
		self.totalKeyCount = totalKeyCount
		self.readableItemCount = readableItemCount
		self.totalItemCount = totalItemCount
		self.parsedIndexTableCount = parsedIndexTableCount
		self.totalTableCount = totalTableCount
	}

	public var isHealthy: Bool {
		databaseSignatureValid
		&& verifiedKeyCount == totalKeyCount
		&& readableItemCount == totalItemCount
		&& parsedIndexTableCount == totalTableCount
	}
}

// MARK: - KeychainFile

/// High-level handle to a `.keychain` / `.keychain-db` database file.
public struct KeychainFile: Sendable {
	public static let fourCharCodeAttributes: Set<String> = ["ptcl", "crtr", "type"]

	public internal(set) var url: URL?
	public internal(set) var keychain: KeychainContainer
	public internal(set) var schema: Schema
	internal var keys: DbKeys?
	internal var itemKeys: [Data: SecretBytes]

	public init(
		url: URL?,
		keychain: KeychainContainer,
		schema: Schema,
		keys: DbKeys? = nil,
		itemKeys: [Data: SecretBytes] = [:]
	) {
		self.url = url
		self.keychain = keychain
		self.schema = schema
		self.keys = keys
		self.itemKeys = itemKeys
	}

	public static func open(at url: URL) throws -> Self {
		let data: Data
		do {
			data = try Data(contentsOf: url)
		} catch {
			throw KeychainError.io(context: "could not read \(url.path)", reason: error.localizedDescription)
		}
		var file: Self = try fromData(data)
		file.url = url
		return file
	}

	public static func fromData(_ data: Data) throws -> Self {
		let keychain: KeychainContainer = try .parse(data)
		let schema: Schema = try keychain.schema()
		return Self(
			url: nil,
			keychain: keychain,
			schema: schema,
			keys: nil,
			itemKeys: [:]
		)
	}

	public var isUnlocked: Bool { keys != nil }

	public var itemKeyCount: Int { itemKeys.count }

	public func dbBlob() throws -> DbBlob {
		guard let table = keychain.table(for: .metadata) else {
			throw KeychainError.missingTable("CSSM_DL_DB_RECORD_METADATA")
		}
		guard let record = table.records.first else {
			throw KeychainError.format("metadata table has no record")
		}
		return try DbBlob.parse(record.keyData)
	}

	/// Derive database keys from `password` and unwrap all symmetric item keys.
	public mutating func unlock(password: Data) throws {
		let unlockedKeys: DbKeys = try dbBlob().unlock(password: password)
		itemKeys = unwrapItemKeys(with: unlockedKeys)
		keys = unlockedKeys
	}

	public mutating func unlock(password: String) throws {
		try unlock(password: Data(password.utf8))
	}

	public var items: [Item] {
		var result: [Item] = []
		for recordType in [
			RecordType.genericPassword,
			RecordType.internetPassword,
			RecordType.appleSharePassword,
		] {
			result.append(contentsOf: items(ofType: recordType))
		}
		return result
	}

	public func items(ofType recordType: RecordType) -> [Item] {
		guard let table = keychain.table(for: recordType) else { return [] }
		return table.records.map { record in
			Item(recordType: recordType, record: record, schema: schema)
		}
	}

	public var queryableItems: [Item] {
		let types: [RecordType] = [
			.genericPassword,
			.internetPassword,
			.appleSharePassword,
			.x509Certificate,
			.cert,
			.privateKey,
			.publicKey,
			.symmetricKey,
		]
		var result: [Item] = []
		for recordType in types {
			result.append(contentsOf: items(ofType: recordType))
		}
		return result
	}

	/// Select items matching a typed `Expression`.
	public func select(_ expression: Expression) throws -> [Item] {
		var matches: [Item] = []
		for item in queryableItems {
			if try expression.matches(item) {
				matches.append(item)
			}
		}
		return matches
	}

	/// Select items matching a parsed query string (e.g. `"class:generic account:alice"`).
	public func select(query: String) throws -> [Item] {
		try select(try Expression.parse(query))
	}

	public func itemRef(for item: Item) throws -> ItemRef {
		guard let url else {
			throw KeychainError.other("item references require a keychain opened from a path")
		}
		return ItemRef(
			keychainURL: url,
			commitVersion: keychain.commitVersion ?? 0,
			recordType: item.recordType,
			recordNumber: item.number
		)
	}

	public func resolveRef(_ reference: ItemRef) throws -> Item {
		guard let url else {
			throw KeychainError.other("item references require a keychain opened from a path")
		}
		guard url.standardizedFileURL == reference.keychainURL.standardizedFileURL else {
			throw KeychainError.other("item reference names \(reference.keychainURL.path), not \(url.path)")
		}
		let currentVersion: UInt32 = keychain.commitVersion ?? 0
		guard currentVersion == reference.commitVersion else {
			throw KeychainError.other(
				"stale item reference: keychain revision is \(currentVersion), reference is \(reference.commitVersion)"
			)
		}
		guard let item = items(ofType: reference.recordType).first(where: { $0.number == reference.recordNumber }) else {
			throw KeychainError.noSuchItem
		}
		return item
	}

	public func records(ofType recordType: RecordType) -> [Record] {
		keychain.table(for: recordType)?.records ?? []
	}

	/// Decrypt an item's secret. Requires an unlocked keychain.
	public func secret(for item: Item) throws -> SecretBytes {
		guard keys != nil else { throw KeychainError.locked }
		let ssgp: SSGP = try .parse(item.record.keyData)
		guard let key = itemKeys[ssgp.label] else {
			throw KeychainError.missingItemKey(label: ssgp.labelHex)
		}
		return try ssgp.open(itemKey: key.data)
	}

	public func find(_ query: Query) -> [Item] {
		let candidates: [Item] = if let recordType = query.recordType {
			items(ofType: recordType)
		} else {
			items
		}
		return candidates.filter { query.matches($0) }
	}

	public func findOne(_ query: Query) throws -> Item {
		let matches: [Item] = find(query)
		if matches.isEmpty {
			throw KeychainError.noSuchItem
		}
		if matches.count == 1 {
			return matches[0]
		}
		let accounts: String = matches.map { $0.account ?? "?" }.joined(separator: ", ")
		throw KeychainError.other("\(matches.count) items match; narrow the query (accounts: \(accounts))")
	}

	public func info() throws -> KeychainInfo {
		let blob: DbBlob = try dbBlob()
		return KeychainInfo(
			version: keychain.version,
			tables: keychain.tables.map { ($0.recordType, $0.recordCount) },
			blobVersion: blob.version,
			sequence: blob.sequence,
			idleTimeout: blob.idleTimeout,
			lockOnSleep: blob.lockOnSleep,
			salt: hexEncode(blob.salt),
			iv: hexEncode(blob.iv),
			pbkdf2Iterations: KeychainCrypto.pbkdf2Iterations
		)
	}

	/// Verify database signature, all key blob signatures, item readability, and index parsing.
	public func verify() throws -> KeychainVerification {
		guard let keys else { throw KeychainError.locked }
		let db: DbBlob = try dbBlob()
		let dbValid: Bool = db.verify(signingKey: keys.signingKey.data)

		let keyRecords: [Record] = records(ofType: .symmetricKey) + records(ofType: .privateKey)
		var verifiedKeys: Int = 0
		for record in keyRecords {
			if let blob = try? KeyBlob.parse(record.keyData), blob.verify(signingKey: keys.signingKey.data) {
				verifiedKeys += 1
			}
		}

		let passwordItems: [Item] = items
		var readableItems: Int = 0
		for item in passwordItems {
			if (try? secret(for: item)) != nil {
				readableItems += 1
			}
		}

		let parsedIndexes: Int = keychain.tables.reduce(0) { total, table in
			total + (table.indexes.blob == nil ? 0 : 1)
		}

		return KeychainVerification(
			databaseSignatureValid: dbValid,
			verifiedKeyCount: verifiedKeys,
			totalKeyCount: keyRecords.count,
			readableItemCount: readableItems,
			totalItemCount: passwordItems.count,
			parsedIndexTableCount: parsedIndexes,
			totalTableCount: keychain.tables.count
		)
	}

	/// Atomically serialize and save to `destinationURL`, preserving existing permissions or defaulting to `0600`.
	public func save(to destinationURL: URL) throws {
		let data: Data = keychain.toData()
		try Self.writeAtomically(to: destinationURL, data: data)
	}

	public func saveInPlace() throws {
		guard let url else {
			throw KeychainError.other("this keychain was not opened from a file")
		}
		try save(to: url)
	}

	internal mutating func reloadSchema() throws {
		schema = try keychain.schema()
	}

	internal mutating func rememberItemKey(label: Data, key: SecretBytes) {
		itemKeys[label] = key
	}

	internal func itemKey(forLabel label: Data) -> SecretBytes? {
		itemKeys[label]
	}

	internal mutating func forgetItemKey(label: Data) {
		itemKeys.removeValue(forKey: label)
	}

	private func unwrapItemKeys(with unlockedKeys: DbKeys) -> [Data: SecretBytes] {
		var result: [Data: SecretBytes] = [:]
		guard let table = keychain.table(for: .symmetricKey) else { return result }
		for record in table.records {
			guard let label = keyLabel(for: record) else { continue }
			guard let blob = try? KeyBlob.parse(record.keyData) else { continue }
			if let key = try? blob.unwrapKey(encryptionKey: unlockedKeys.encryptionKey.data) {
				result[label] = key
			}
		}
		return result
	}

	private func keyLabel(for record: Record) -> Data? {
		guard
			let value = schema.attribute(for: .symmetricKey, in: record, named: "Label"),
			let bytes = value.bytesValue,
			bytes.count == 20,
			bytes.prefix(4) == KeychainCrypto.ssgpMagic
		else {
			return nil
		}
		return bytes
	}

	private static func writeAtomically(to url: URL, data: Data) throws {
		let mode: mode_t
		if
			let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
			let perms = attrs[.posixPermissions] as? NSNumber
		{
			mode = mode_t(perms.intValue & 0o777)
		} else {
			mode = 0o600
		}

		let parent: URL = url.deletingLastPathComponent()
		let tempURL: URL = parent.appendingPathComponent(".\(url.lastPathComponent).kc-tmp.\(getpid()).\(UUID().uuidString)")
		let fd: Int32 = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_TRUNC, mode)
		guard fd >= 0 else {
			throw KeychainError.io(
				context: "could not create \(tempURL.path)",
				reason: String(cString: strerror(errno))
			)
		}

		do {
			try data.withUnsafeBytes { raw in
				guard let base = raw.baseAddress else { return }
				var written: Int = 0
				while written < data.count {
					let count: Int = Darwin.write(fd, base.advanced(by: written), data.count - written)
					if count < 0 {
						let err: Int32 = errno
						if err == EINTR {
							continue
						}
						throw KeychainError.io(
							context: "could not write \(tempURL.path)",
							reason: String(cString: strerror(err))
						)
					}
					written += count
				}
			}
			if Darwin.fsync(fd) != 0 {
				let err: Int32 = errno
				throw KeychainError.io(
					context: "could not sync \(tempURL.path)",
					reason: String(cString: strerror(err))
				)
			}
			Darwin.close(fd)
		} catch {
			Darwin.close(fd)
			_ = Darwin.unlink(tempURL.path)
			throw error
		}

		if Darwin.rename(tempURL.path, url.path) != 0 {
			let err: Int32 = errno
			_ = Darwin.unlink(tempURL.path)
			throw KeychainError.io(
				context: "could not replace \(url.path)",
				reason: String(cString: strerror(err))
			)
		}
	}
}
