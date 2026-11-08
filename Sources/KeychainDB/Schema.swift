import Foundation

// MARK: - RecordType

/// CSSM relation identifier (`CSSM_DB_RECORDTYPE`).
public struct RecordType: Sendable, Hashable, Comparable {
	public static func < (lhs: Self, rhs: Self) -> Bool {
		lhs.rawValue < rhs.rawValue
	}

	public let rawValue: UInt32

	public init(_ rawValue: UInt32) {
		self.rawValue = rawValue
	}

	public static let schemaInfo: Self = .init(0x0000_0000)
	public static let schemaIndexes: Self = .init(0x0000_0001)
	public static let schemaAttributes: Self = .init(0x0000_0002)
	public static let schemaParsingModule: Self = .init(0x0000_0003)

	public static let cert: Self = .init(0x0000_000b)
	public static let crl: Self = .init(0x0000_000c)
	public static let policy: Self = .init(0x0000_000d)
	public static let generic: Self = .init(0x0000_000e)
	public static let publicKey: Self = .init(0x0000_000f)
	public static let privateKey: Self = .init(0x0000_0010)
	public static let symmetricKey: Self = .init(0x0000_0011)

	public static let genericPassword: Self = .init(0x8000_0000)
	public static let internetPassword: Self = .init(0x8000_0001)
	public static let appleSharePassword: Self = .init(0x8000_0002)
	public static let userTrust: Self = .init(0x8000_0003)
	public static let x509CRL: Self = .init(0x8000_0004)
	public static let unlockReferral: Self = .init(0x8000_0005)
	public static let extendedAttribute: Self = .init(0x8000_0006)
	public static let x509Certificate: Self = .init(0x8000_1000)
	public static let metadata: Self = .init(0x8000_8000)

	public var isApplicationSpecific: Bool {
		(rawValue & 0x8000_0000) != 0
	}

	public var name: String {
		switch self {
		case .schemaInfo: "CSSM_DL_DB_SCHEMA_INFO"
		case .schemaIndexes: "CSSM_DL_DB_SCHEMA_INDEXES"
		case .schemaAttributes: "CSSM_DL_DB_SCHEMA_ATTRIBUTES"
		case .schemaParsingModule: "CSSM_DL_DB_SCHEMA_PARSING_MODULE"
		case .cert: "CSSM_DL_DB_RECORD_CERT"
		case .crl: "CSSM_DL_DB_RECORD_CRL"
		case .policy: "CSSM_DL_DB_RECORD_POLICY"
		case .generic: "CSSM_DL_DB_RECORD_GENERIC"
		case .publicKey: "CSSM_DL_DB_RECORD_PUBLIC_KEY"
		case .privateKey: "CSSM_DL_DB_RECORD_PRIVATE_KEY"
		case .symmetricKey: "CSSM_DL_DB_RECORD_SYMMETRIC_KEY"
		case .genericPassword: "CSSM_DL_DB_RECORD_GENERIC_PASSWORD"
		case .internetPassword: "CSSM_DL_DB_RECORD_INTERNET_PASSWORD"
		case .appleSharePassword: "CSSM_DL_DB_RECORD_APPLESHARE_PASSWORD"
		case .userTrust: "CSSM_DL_DB_RECORD_USER_TRUST"
		case .x509CRL: "CSSM_DL_DB_RECORD_X509_CRL"
		case .unlockReferral: "CSSM_DL_DB_RECORD_UNLOCK_REFERRAL"
		case .extendedAttribute: "CSSM_DL_DB_RECORD_EXTENDED_ATTRIBUTE"
		case .x509Certificate: "CSSM_DL_DB_RECORD_X509_CERTIFICATE"
		case .metadata: "CSSM_DL_DB_RECORD_METADATA"
		default: "unknown"
		}
	}

	public var shortName: String? {
		switch self {
		case .genericPassword: "generic"
		case .internetPassword: "internet"
		case .appleSharePassword: "appleshare"
		default: nil
		}
	}
}

// MARK: - AttributeFormat

/// `CSSM_DB_ATTRIBUTE_FORMAT`: how an attribute value is encoded on disk.
public enum AttributeFormat: Sendable, Hashable {
	case string
	case sint32
	case uint32
	case bigNum
	case real
	case timeDate
	case blob
	case multiUint32
	case complex
	case unknown(UInt32)

	public init(rawValue: UInt32) {
		switch rawValue {
		case 0: self = .string
		case 1: self = .sint32
		case 2: self = .uint32
		case 3: self = .bigNum
		case 4: self = .real
		case 5: self = .timeDate
		case 6: self = .blob
		case 7: self = .multiUint32
		case 8: self = .complex
		default: self = .unknown(rawValue)
		}
	}

	public var rawValue: UInt32 {
		switch self {
		case .string: 0
		case .sint32: 1
		case .uint32: 2
		case .bigNum: 3
		case .real: 4
		case .timeDate: 5
		case .blob: 6
		case .multiUint32: 7
		case .complex: 8
		case let .unknown(value): value
		}
	}
}

// MARK: - AttributeDef

public struct AttributeDef: Sendable, Hashable {
	public let id: UInt32
	public let name: String
	public let format: AttributeFormat

	public init(
		id: UInt32,
		name: String,
		format: AttributeFormat
	) {
		self.id = id
		self.name = name
		self.format = format
	}
}

// MARK: - Relation

public struct Relation: Sendable, Hashable {
	public let recordType: RecordType
	public let name: String?
	/// Attributes in schema order, which determines the record's attribute-offset order.
	public var attributes: [AttributeDef]

	public init(
		recordType: RecordType,
		name: String?,
		attributes: [AttributeDef]
	) {
		self.recordType = recordType
		self.name = name
		self.attributes = attributes
	}

	/// Position of an attribute by name or four-char code (ASCII case-insensitive).
	public func index(of name: String) -> Int? {
		attributes.firstIndex { $0.name.caseInsensitiveCompare(name) == .orderedSame }
	}
}

// MARK: - Schema

/// Self-describing schema extracted from a keychain's four schema tables.
public struct Schema: Sendable, Equatable {
	private var relationsByType: [RecordType: Relation]

	public init(relations: [RecordType: Relation] = [:]) {
		self.relationsByType = relations
	}

	/// Built-in definitions for the four schema tables needed to bootstrap parsing.
	public static func bootstrap() -> Self {
		var map: [RecordType: Relation] = [:]

		func add(_ recordType: RecordType, _ attrs: [(String, AttributeFormat)]) {
			map[recordType] = Relation(
				recordType: recordType,
				name: recordType.name,
				attributes: attrs.enumerated().map { index, pair in
					AttributeDef(id: UInt32(index), name: pair.0, format: pair.1)
				}
			)
		}

		add(.schemaInfo, [
			("RelationID", .uint32),
			("RelationName", .string),
		])
		add(.schemaIndexes, [
			("RelationID", .uint32),
			("IndexID", .uint32),
			("AttributeID", .uint32),
			("IndexType", .uint32),
			("IndexedDataLocation", .uint32),
		])
		add(.schemaAttributes, [
			("RelationID", .uint32),
			("AttributeID", .uint32),
			("AttributeNameFormat", .uint32),
			("AttributeName", .string),
			("AttributeNameID", .blob),
			("AttributeFormat", .uint32),
		])
		add(.schemaParsingModule, [
			("RelationID", .uint32),
			("AttributeID", .uint32),
			("ModuleID", .blob),
			("AddinVersion", .string),
			("SSID", .uint32),
			("SubserviceType", .uint32),
		])

		return Self(relations: map)
	}

	/// Parse the schema from a keychain's tables.
	public static func fromTables(_ tables: [Table]) throws -> Self {
		let bootstrapSchema: Self = bootstrap()
		func find(_ recordType: RecordType) -> Table? {
			tables.first { $0.recordType == recordType }
		}

		var names: [RecordType: String] = [:]
		if let infoTable = find(.schemaInfo) {
			for record in infoTable.records {
				guard let id = record.attribute(at: 0)?.uint32Value else { continue }
				if let rawName = record.attribute(at: 1)?.bytesValue {
					let text: String = String(decoding: trimNUL(rawName), as: UTF8.self)
					if !text.isEmpty {
						names[RecordType(id)] = text
					}
				}
			}
		}

		guard let attributesTable = find(.schemaAttributes) else {
			throw KeychainError.missingTable("CSSM_DL_DB_SCHEMA_ATTRIBUTES")
		}

		var relations: [RecordType: Relation] = [:]
		for record in attributesTable.records {
			guard let relationID = record.attribute(at: 0)?.uint32Value else {
				throw KeychainError.format("schema attribute record has no RelationID")
			}
			guard let attributeID = record.attribute(at: 1)?.uint32Value else {
				throw KeychainError.format("schema attribute record has no AttributeID")
			}
			let format: AttributeFormat = .init(rawValue: record.attribute(at: 5)?.uint32Value ?? 6)

			let named: String? = record.attribute(at: 3)?.bytesValue
				.map { String(decoding: trimNUL($0), as: UTF8.self) }
				.flatMap { $0.isEmpty ? nil : $0 }
			let nameID: String? = record.attribute(at: 4)?.bytesValue
				.map { String(decoding: trimNUL($0), as: UTF8.self) }
				.flatMap { $0.isEmpty ? nil : $0 }
			let resolvedName: String = named ?? nameID ?? Self.attributeName(fromID: attributeID)

			let recordType: RecordType = .init(relationID)
			var relation: Relation = relations[recordType] ?? Relation(
				recordType: recordType,
				name: names[recordType],
				attributes: []
			)
			relation.attributes.append(
				AttributeDef(id: attributeID, name: resolvedName, format: format)
			)
			relations[recordType] = relation
		}

		for (recordType, relation) in bootstrapSchema.relationsByType {
			relations[recordType] = relation
		}

		for table in tables where relations[table.recordType] == nil {
			relations[table.recordType] = Relation(
				recordType: table.recordType,
				name: names[table.recordType],
				attributes: []
			)
		}

		return Self(relations: relations)
	}

	public func relation(for recordType: RecordType) -> Relation? {
		relationsByType[recordType]
	}

	public var relations: [Relation] {
		relationsByType.values.sorted { $0.recordType < $1.recordType }
	}

	public func attributeFormats(for recordType: RecordType) -> [AttributeFormat] {
		relationsByType[recordType]?.attributes.map(\.format) ?? []
	}

	public func attribute(
		for recordType: RecordType,
		in record: Record,
		named name: String
	) -> Value? {
		guard let index = relation(for: recordType)?.index(of: name) else { return nil }
		return record.attribute(at: index)
	}

	public func namedAttributes(
		for recordType: RecordType,
		in record: Record
	) -> [(String, Value)] {
		guard let relation = relation(for: recordType) else { return [] }
		var result: [(String, Value)] = []
		for (index, attr) in relation.attributes.enumerated() {
			if let value = record.attribute(at: index) {
				result.append((attr.name, value))
			}
		}
		return result
	}

	internal static func attributeName(fromID id: UInt32) -> String {
		let bytes: [UInt8] = [
			UInt8((id >> 24) & 0xff),
			UInt8((id >> 16) & 0xff),
			UInt8((id >> 8) & 0xff),
			UInt8(id & 0xff),
		]
		if bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7f }) {
			return String(decoding: bytes, as: UTF8.self)
		}
		return "attr\(id)"
	}
}

/// Convert a four-character ASCII string into its big-endian `UInt32` code.
public func fourCharCode(_ code: String) -> UInt32 {
	let bytes: [UInt8] = Array(code.utf8)
	precondition(bytes.count == 4, "fourCharCode requires exactly 4 UTF-8 bytes")
	return readBE32(bytes, at: 0)
}
