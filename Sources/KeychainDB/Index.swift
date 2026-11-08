import Foundation

// MARK: - IndexValue

/// One key value inside an index entry.
public enum IndexValue: Sendable, Hashable, Comparable {
	/// An integer attribute: four raw big-endian bytes, no length prefix.
	case integer(UInt32)
	/// Anything else: 4-byte length prefix and bytes padded to a 4-byte boundary.
	case bytes(Data)

	public static func < (lhs: Self, rhs: Self) -> Bool {
		switch (lhs, rhs) {
		case let (.integer(left), .integer(right)):
			return left < right
		case let (.bytes(left), .bytes(right)):
			return left.lexicographicallyPrecedes(right)
		case (.integer, .bytes):
			return true
		case (.bytes, .integer):
			return false
		}
	}

	public static func fromValue(_ value: Value?, format: AttributeFormat) -> Self {
		switch (value, format) {
		case (nil, .sint32), (nil, .uint32):
			return .integer(0)
		case (nil, _):
			return .bytes(Data())
		case let (.uint32(number)?, _):
			return .integer(number)
		case let (.sint32(number)?, _):
			return .integer(UInt32(bitPattern: number))
		case let (.date(data)?, _), let (.string(data)?, _), let (.blob(data)?, _):
			return .bytes(data)
		}
	}

	internal var encodedLength: Int {
		switch self {
		case .integer: 4
		case let .bytes(data): pad4(4 + data.count)
		}
	}

	internal func write(to output: inout Data) {
		switch self {
		case let .integer(number):
			appendBE32(number, to: &output)
		case let .bytes(data):
			appendBE32(UInt32(data.count), to: &output)
			output.append(data)
			let padded: Int = pad4(output.count)
			if padded > output.count {
				output.append(contentsOf: repeatElement(0, count: padded - output.count))
			}
		}
	}
}

// MARK: - IndexEntry

public struct IndexEntry: Sendable, Hashable {
	public let recordNumber: UInt32
	public let key: [IndexValue]

	public init(recordNumber: UInt32, key: [IndexValue]) {
		self.recordNumber = recordNumber
		self.key = key
	}

	internal var payloadLength: Int {
		key.reduce(0) { $0 + $1.encodedLength }
	}

	internal var encodedLength: Int {
		4 + payloadLength
	}
}

// MARK: - TableIndex

/// One sorted index over one or more attributes of a relation.
public struct TableIndex: Sendable, Hashable {
	/// Matches `IndexID` in the schema's index table.
	public let id: UInt32
	/// `1` for the relation's unique index, `0` otherwise.
	public let kind: UInt32
	public var attributeIDs: [UInt32]
	/// Entries sorted by `key`.
	public var entries: [IndexEntry]

	public init(
		id: UInt32,
		kind: UInt32,
		attributeIDs: [UInt32],
		entries: [IndexEntry]
	) {
		self.id = id
		self.kind = kind
		self.attributeIDs = attributeIDs
		self.entries = entries
	}

	internal var headerLength: Int {
		4 * (4 + attributeIDs.count)
	}

	internal var encodedLength: Int {
		headerLength
			+ 4
			+ 8 * entries.count
			+ entries.reduce(0) { $0 + $1.encodedLength }
	}

	internal mutating func insert(_ entry: IndexEntry) {
		let position: Int = entries.firstIndex { existing in
			entry.key.lexicographicallyPrecedes(existing.key)
		} ?? entries.count
		entries.insert(entry, at: position)
	}
}

// MARK: - IndexBlob

/// The index region at the end of a keychain table.
public struct IndexBlob: Sendable, Hashable {
	public var indexes: [TableIndex]

	public init(indexes: [TableIndex]) {
		self.indexes = indexes
	}

	public var encodedLength: Int {
		8 + 4 * indexes.count + indexes.reduce(0) { $0 + $1.encodedLength }
	}

	public var entryCount: Int {
		indexes.reduce(0) { $0 + $1.entries.count }
	}

	public static func parse(
		_ data: Data,
		tableOffset: Int,
		relation: Relation?
	) throws -> Self {
		let bytes: [UInt8] = Array(data)
		var reader: IndexReader = .init(bytes: bytes, offset: 0)
		let size: Int = Int(try reader.readU32())
		guard size == bytes.count else {
			throw KeychainError.format("index region claims \(size) bytes but has \(bytes.count)")
		}
		let count: Int = Int(try reader.readU32())
		guard count <= 64 else {
			throw KeychainError.format("index region claims \(count) indexes")
		}

		var offsets: [Int] = []
		offsets.reserveCapacity(count)
		for _ in 0..<count {
			offsets.append(Int(try reader.readU32()))
		}

		var indexes: [TableIndex] = []
		indexes.reserveCapacity(count)
		for offset in offsets {
			guard offset >= tableOffset else {
				throw KeychainError.format("index offset points before its table")
			}
			let start: Int = offset - tableOffset
			indexes.append(
				try parseIndex(
					bytes: bytes,
					start: start,
					tableOffset: tableOffset,
					relation: relation
				)
			)
		}
		return Self(indexes: indexes)
	}

	public func toData(tableOffset: Int) -> Data {
		let headerLen: Int = 8 + 4 * indexes.count
		var output: Data = .init(capacity: encodedLength)

		appendBE32(UInt32(encodedLength), to: &output)
		appendBE32(UInt32(indexes.count), to: &output)

		var position: Int = headerLen
		for index in indexes {
			appendBE32(UInt32(tableOffset + position), to: &output)
			position += index.encodedLength
		}

		position = headerLen
		for index in indexes {
			Self.writeIndex(index, to: &output, tableOffset: tableOffset, position: position)
			position += index.encodedLength
		}
		return output
	}

	public mutating func insertRecord(
		_ recordNumber: UInt32,
		key: (UInt32) -> IndexValue
	) {
		insertRecord(recordNumber, key: key, where: { _ in true })
	}

	public mutating func insertRecord(
		_ recordNumber: UInt32,
		key: (UInt32) -> IndexValue,
		where indexable: ([UInt32]) -> Bool
	) {
		for index in indexes.indices where indexable(indexes[index].attributeIDs) {
			let values: [IndexValue] = indexes[index].attributeIDs.map(key)
			indexes[index].insert(IndexEntry(recordNumber: recordNumber, key: values))
		}
	}

	public mutating func removeRecord(_ recordNumber: UInt32) {
		for index in indexes.indices {
			indexes[index].entries.removeAll { $0.recordNumber == recordNumber }
		}
	}

	public func recordNumbers(forIndexID indexID: UInt32) -> [UInt32]? {
		indexes.first { $0.id == indexID }?.entries.map(\.recordNumber)
	}

	private static func parseIndex(
		bytes: [UInt8],
		start: Int,
		tableOffset: Int,
		relation: Relation?
	) throws -> TableIndex {
		var reader: IndexReader = .init(bytes: bytes, offset: start)
		let size: Int = Int(try reader.readU32())
		let id: UInt32 = try reader.readU32()
		let kind: UInt32 = try reader.readU32()
		let attributeCount: Int = Int(try reader.readU32())
		guard attributeCount <= 32 else {
			throw KeychainError.format("index claims \(attributeCount) attributes")
		}

		var attributeIDs: [UInt32] = []
		attributeIDs.reserveCapacity(attributeCount)
		for _ in 0..<attributeCount {
			attributeIDs.append(try reader.readU32())
		}

		let formats: [AttributeFormat] = attributeIDs.map { attributeID in
			relation?.attributes.first { $0.id == attributeID }?.format ?? .blob
		}

		let entryCount: Int = Int(try reader.readU32())
		var entryOffsets: [Int] = []
		entryOffsets.reserveCapacity(entryCount)
		for _ in 0..<entryCount {
			entryOffsets.append(Int(try reader.readU32()))
		}
		var recordNumbers: [UInt32] = []
		recordNumbers.reserveCapacity(entryCount)
		for _ in 0..<entryCount {
			recordNumbers.append(try reader.readU32())
		}

		var entries: [IndexEntry] = []
		entries.reserveCapacity(entryCount)
		for (offset, recordNumber) in zip(entryOffsets, recordNumbers) {
			guard offset >= tableOffset else {
				throw KeychainError.format("index entry offset points before its table")
			}
			entries.append(
				try parseEntry(
					bytes: bytes,
					at: offset - tableOffset,
					recordNumber: recordNumber,
					formats: formats
				)
			)
		}

		let index: TableIndex = .init(
			id: id,
			kind: kind,
			attributeIDs: attributeIDs,
			entries: entries
		)
		guard index.encodedLength == size else {
			throw KeychainError.format("index \(id) claims \(size) bytes but parses as \(index.encodedLength)")
		}
		return index
	}

	private static func parseEntry(
		bytes: [UInt8],
		at offset: Int,
		recordNumber: UInt32,
		formats: [AttributeFormat]
	) throws -> IndexEntry {
		var reader: IndexReader = .init(bytes: bytes, offset: offset)
		let payload: Int = Int(try reader.readU32())
		var key: [IndexValue] = []
		key.reserveCapacity(formats.count)
		for format in formats {
			switch format {
			case .sint32, .uint32:
				key.append(.integer(try reader.readU32()))
			default:
				key.append(.bytes(try reader.readValue()))
			}
		}
		let entry: IndexEntry = .init(recordNumber: recordNumber, key: key)
		guard entry.payloadLength == payload else {
			throw KeychainError.format("index entry claims \(payload) bytes but parses as \(entry.payloadLength)")
		}
		return entry
	}

	private static func writeIndex(
		_ index: TableIndex,
		to output: inout Data,
		tableOffset: Int,
		position: Int
	) {
		appendBE32(UInt32(index.encodedLength), to: &output)
		appendBE32(index.id, to: &output)
		appendBE32(index.kind, to: &output)
		appendBE32(UInt32(index.attributeIDs.count), to: &output)
		for id in index.attributeIDs {
			appendBE32(id, to: &output)
		}

		appendBE32(UInt32(index.entries.count), to: &output)
		var entryPosition: Int = position + index.headerLength + 4 + 8 * index.entries.count
		for entry in index.entries {
			appendBE32(UInt32(tableOffset + entryPosition), to: &output)
			entryPosition += entry.encodedLength
		}
		for entry in index.entries {
			appendBE32(entry.recordNumber, to: &output)
		}
		for entry in index.entries {
			appendBE32(UInt32(entry.payloadLength), to: &output)
			for value in entry.key {
				value.write(to: &output)
			}
		}
	}
}

// MARK: - IndexReader

private struct IndexReader {
	private let bytes: [UInt8]
	private var offset: Int

	internal init(bytes: [UInt8], offset: Int) {
		self.bytes = bytes
		self.offset = offset
	}

	internal mutating func readU32() throws -> UInt32 {
		guard offset + 4 <= bytes.count else {
			throw KeychainError.format("index region ends mid-word")
		}
		let value: UInt32 = readBE32(bytes, at: offset)
		offset += 4
		return value
	}

	internal mutating func readValue() throws -> Data {
		let length: Int = Int(try readU32())
		guard offset + length <= bytes.count else {
			throw KeychainError.format("index value runs past the region")
		}
		let slice: Data = Data(bytes[offset..<(offset + length)])
		offset += pad4(4 + length) - 4
		return slice
	}
}

internal func pad4(_ length: Int) -> Int {
	(length + 3) & ~3
}
