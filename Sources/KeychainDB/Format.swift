import Foundation

// MARK: - Container constants

public enum KeychainFormat {
	public static let signature: [UInt8] = Array("kych".utf8)
	public static let version: UInt32 = 0x0001_0000
	public static let headerSizeField: UInt32 = 16
	public static let headerLength: Int = 20
	public static let tableHeaderLength: Int = 28
	public static let recordHeaderLength: Int = 24

	internal static let attributeOffsetFlag: UInt32 = 1
	internal static let slotFreeFlag: UInt32 = 1
}

// MARK: - Value

/// An attribute value in the format declared by the keychain schema.
public enum Value: Sendable, Hashable {
	case string(Data)
	case sint32(Int32)
	case uint32(UInt32)
	/// Fixed 16 bytes: `YYYYMMDDhhmmssZ` plus NUL. Not length-prefixed.
	case date(Data)
	case blob(Data)

	public var bytesValue: Data? {
		switch self {
		case let .string(data), let .blob(data), let .date(data): data
		default: nil
		}
	}

	public var uint32Value: UInt32? {
		switch self {
		case let .uint32(value): value
		case let .sint32(value): UInt32(bitPattern: value)
		default: nil
		}
	}

	/// Printable rendering: UTF-8 text when valid and control-free, else `0x...` hex.
	public var displayString: String {
		switch self {
		case let .sint32(value):
			return String(value)
		case let .uint32(value):
			return String(value)
		case let .date(data), let .string(data), let .blob(data):
			let trimmed: Data = trimNUL(data)
			if
				let text = String(bytes: trimmed, encoding: .utf8),
				trimmed.allSatisfy({ $0 >= 0x20 && $0 != 0x7f })
			{
				return text
			}
			return "0x\(hexEncode(trimmed))"
		}
	}

	internal var encodedLength: Int {
		switch self {
		case .sint32, .uint32: 4
		case .date: 16
		case let .string(data), let .blob(data): pad4(4 + data.count)
		}
	}

	internal func write(to output: inout Data) {
		switch self {
		case let .sint32(value):
			appendBE32(UInt32(bitPattern: value), to: &output)
		case let .uint32(value):
			appendBE32(value, to: &output)
		case let .date(data):
			var field: [UInt8] = Array(repeating: 0, count: 16)
			let count: Int = min(data.count, 16)
			data.withUnsafeBytes { raw in
				for index in 0..<count {
					field[index] = raw[index]
				}
			}
			output.append(contentsOf: field)
		case let .string(data), let .blob(data):
			appendBE32(UInt32(data.count), to: &output)
			output.append(data)
			let padded: Int = pad4(output.count)
			if padded > output.count {
				output.append(contentsOf: repeatElement(0, count: padded - output.count))
			}
		}
	}
}

public func trimNUL(_ data: Data) -> Data {
	guard let end = data.firstIndex(of: 0) else { return data }
	return Data(data[..<end])
}

// MARK: - Record

public struct Record: Sendable, Hashable {
	public var number: UInt32
	public var version: UInt32
	/// `0` for most records, `4` for symmetric-key records, `5` for private-key records.
	public var unknown3: UInt32
	public var unknown5: UInt32
	public var keyData: Data
	public var attributes: [Value?]

	public init(
		number: UInt32,
		version: UInt32,
		unknown3: UInt32,
		unknown5: UInt32,
		keyData: Data,
		attributes: [Value?]
	) {
		self.number = number
		self.version = version
		self.unknown3 = unknown3
		self.unknown5 = unknown5
		self.keyData = keyData
		self.attributes = attributes
	}

	public func attribute(at index: Int) -> Value? {
		guard index >= 0, index < attributes.count else { return nil }
		return attributes[index]
	}

	public mutating func setAttribute(at index: Int, to value: Value?) {
		guard index >= 0, index < attributes.count else { return }
		attributes[index] = value
	}

	internal static func parse(
		cursor: ByteCursor,
		at offset: Int,
		recordType: RecordType,
		schema: Schema
	) throws -> Self {
		let size: Int = Int(try cursor.readU32(at: offset))
		let number: UInt32 = try cursor.readU32(at: offset + 4)
		let version: UInt32 = try cursor.readU32(at: offset + 8)
		let unknown3: UInt32 = try cursor.readU32(at: offset + 12)
		let keyDataSize: Int = Int(try cursor.readU32(at: offset + 16))
		let unknown5: UInt32 = try cursor.readU32(at: offset + 20)

		let formats: [AttributeFormat] = schema.attributeFormats(for: recordType)
		var offsets: [UInt32] = []
		offsets.reserveCapacity(formats.count)
		for index in 0..<formats.count {
			offsets.append(try cursor.readU32(at: offset + KeychainFormat.recordHeaderLength + index * 4))
		}

		let keyDataAt: Int = offset + KeychainFormat.recordHeaderLength + 4 * formats.count
		let keyData: Data = try cursor.readData(at: keyDataAt, length: keyDataSize)

		var attributes: [Value?] = []
		attributes.reserveCapacity(formats.count)
		for (attrOffset, format) in zip(offsets, formats) {
			if attrOffset == 0 {
				attributes.append(nil)
				continue
			}
			let valueAt: Int = offset + Int(attrOffset & ~KeychainFormat.attributeOffsetFlag)
			guard valueAt < offset + size else {
				throw KeychainError.format(
					String(
						format: "record %u in table 0x%08x points an attribute past its extent",
						number,
						recordType.rawValue
					)
				)
			}
			attributes.append(try readValue(cursor: cursor, at: valueAt, format: format))
		}

		return Self(
			number: number,
			version: version,
			unknown3: unknown3,
			unknown5: unknown5,
			keyData: keyData,
			attributes: attributes
		)
	}

	internal func toData() -> Data {
		let count: Int = attributes.count
		let headerAndOffsets: Int = KeychainFormat.recordHeaderLength + 4 * count
		let keyDataLen: Int = pad4(keyData.count)

		var offsets: [UInt32] = []
		offsets.reserveCapacity(count)
		var running: Int = headerAndOffsets + keyDataLen
		for attribute in attributes {
			if let value = attribute {
				offsets.append(UInt32(running) | KeychainFormat.attributeOffsetFlag)
				running += value.encodedLength
			} else {
				offsets.append(0)
			}
		}

		let size: Int = running
		var output: Data = .init(capacity: size)
		appendBE32(UInt32(size), to: &output)
		appendBE32(number, to: &output)
		appendBE32(version, to: &output)
		appendBE32(unknown3, to: &output)
		appendBE32(UInt32(keyData.count), to: &output)
		appendBE32(unknown5, to: &output)
		for offset in offsets {
			appendBE32(offset, to: &output)
		}
		output.append(keyData)
		if headerAndOffsets + keyDataLen > output.count {
			output.append(contentsOf: repeatElement(0, count: headerAndOffsets + keyDataLen - output.count))
		}
		for case let value? in attributes {
			value.write(to: &output)
		}
		return output
	}

	private static func readValue(
		cursor: ByteCursor,
		at offset: Int,
		format: AttributeFormat
	) throws -> Value {
		switch format {
		case .sint32:
			return .sint32(Int32(bitPattern: try cursor.readU32(at: offset)))
		case .uint32:
			return .uint32(try cursor.readU32(at: offset))
		case .timeDate:
			return .date(try cursor.readData(at: offset, length: 16))
		case .string:
			let length: Int = Int(try cursor.readU32(at: offset))
			return .string(try cursor.readData(at: offset + 4, length: length))
		default:
			let length: Int = Int(try cursor.readU32(at: offset))
			return .blob(try cursor.readData(at: offset + 4, length: length))
		}
	}
}

// MARK: - Slot & TableIndexes

public enum Slot: Sendable, Hashable {
	case record(Record)
	case free(UInt32)
	case empty

	public var record: Record? {
		guard case let .record(value) = self else { return nil }
		return value
	}

	public var isEmpty: Bool {
		if case .empty = self {
			return true
		}
		return false
	}
}

public enum TableIndexes: Sendable, Hashable {
	case parsed(IndexBlob)
	case raw(Data)

	public func toData(tableOffset: Int) -> Data {
		switch self {
		case let .parsed(blob): blob.toData(tableOffset: tableOffset)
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

	public var blob: IndexBlob? {
		guard case let .parsed(blob) = self else { return nil }
		return blob
	}
}

// MARK: - Table

public struct Table: Sendable, Equatable {
	public let recordType: RecordType
	public var freeListHead: UInt32
	public var slots: [Slot]
	/// Slot indices in file layout order (may diverge from slot order after deletes + inserts).
	internal var layout: [Int]
	public var indexes: TableIndexes

	public init(
		recordType: RecordType,
		freeListHead: UInt32,
		slots: [Slot],
		layout: [Int],
		indexes: TableIndexes
	) {
		self.recordType = recordType
		self.freeListHead = freeListHead
		self.slots = slots
		self.layout = layout
		self.indexes = indexes
	}

	public var records: [Record] {
		slots.compactMap(\.record)
	}

	public var recordCount: Int {
		slots.reduce(0) { $0 + ($1.record == nil ? 0 : 1) }
	}

	public var nextRecordNumber: UInt32 {
		records.map(\.number).max().map { $0 + 1 } ?? 0
	}

	public var uniqueIndexAttributeIDs: [UInt32]? {
		indexes.blob?.indexes.first { $0.kind == 1 }?.attributeIDs
	}

	/// Insert a record, reusing the highest free slot if one exists and appending bytes in layout order.
	@discardableResult
	public mutating func insert(_ record: Record) -> UInt32 {
		let index: Int
		if let head = freeHead {
			index = head
		} else {
			slots.append(.empty)
			index = slots.count - 1
		}
		var assigned: Record = record
		assigned.number = UInt32(index)
		slots[index] = .record(assigned)
		layout.append(index)
		rebuildFreeList()
		return UInt32(index)
	}

	/// Delete a record, preserving slot numbering and macOS's free-list semantics.
	@discardableResult
	public mutating func delete(recordNumber: UInt32) -> Bool {
		guard let position = slots.firstIndex(where: { $0.record?.number == recordNumber }) else {
			return false
		}
		slots[position] = .empty
		layout.removeAll { $0 == position }
		if position + 1 == slots.count, slots.count > 1 {
			slots.removeLast()
		}
		rebuildFreeList()

		if case var .parsed(blob) = indexes {
			blob.removeRecord(recordNumber)
			indexes = .parsed(blob)
		}
		return true
	}

	public func hasRecordWithUniqueKey(
		relation: Relation,
		attributes: [Value?]
	) -> Bool {
		guard let unique = indexes.blob?.indexes.first(where: { $0.kind == 1 }) else {
			return false
		}
		let positions: [Int] = unique.attributeIDs.compactMap { id in
			relation.attributes.firstIndex { $0.id == id }
		}
		guard positions.count == unique.attributeIDs.count else {
			return false
		}

		func key(of values: [Value?]) -> [Value?] {
			positions.map { position in
				position < values.count ? values[position] : nil
			}
		}

		let wanted: [Value?] = key(of: attributes)
		return records.contains { key(of: $0.attributes) == wanted }
	}

	public mutating func rebuildIndexes(relation: Relation) throws {
		guard case var .parsed(blob) = indexes else {
			throw KeychainError.format(
				String(
					format: "table 0x%08x has an index region this build cannot rewrite",
					recordType.rawValue
				)
			)
		}

		let positions: [(UInt32, Int, AttributeFormat)] = relation.attributes.enumerated().map {
			($0.element.id, $0.offset, $0.element.format)
		}

		for index in blob.indexes.indices {
			blob.indexes[index].entries.removeAll()
		}

		for record in records {
			func position(of attributeID: UInt32) -> Int? {
				positions.first { $0.0 == attributeID }?.1
			}
			func key(for attributeID: UInt32) -> IndexValue {
				if let entry = positions.first(where: { $0.0 == attributeID }) {
					return IndexValue.fromValue(record.attribute(at: entry.1), format: entry.2)
				}
				return .bytes(Data())
			}

			blob.insertRecord(
				record.number,
				key: key,
				where: { attributeIDs in
					attributeIDs.allSatisfy { id in
						guard let pos = position(of: id) else { return false }
						return record.attribute(at: pos) != nil
					}
				}
			)
		}

		indexes = .parsed(blob)
	}

	public mutating func mutateRecord(
		number: UInt32,
		_ body: (inout Record) throws -> Void
	) throws -> Bool {
		guard let index = slots.firstIndex(where: { $0.record?.number == number }) else {
			return false
		}
		guard case var .record(record) = slots[index] else { return false }
		try body(&record)
		slots[index] = .record(record)
		return true
	}

	public mutating func mutateFirstRecord(_ body: (inout Record) throws -> Void) throws -> Bool {
		guard let index = slots.firstIndex(where: { $0.record != nil }) else {
			return false
		}
		guard case var .record(record) = slots[index] else { return false }
		try body(&record)
		slots[index] = .record(record)
		return true
	}

	internal static func parse(
		cursor: ByteCursor,
		at offset: Int,
		schema: Schema
	) throws -> Self {
		let size: Int = Int(try cursor.readU32(at: offset))
		let recordType: RecordType = .init(try cursor.readU32(at: offset + 4))
		_ = try cursor.readU32(at: offset + 8)
		_ = try cursor.readU32(at: offset + 12)
		let indexesOffset: Int = Int(try cursor.readU32(at: offset + 16))
		let freeListHead: UInt32 = try cursor.readU32(at: offset + 20)
		let slotCount: Int = Int(try cursor.readU32(at: offset + 24))
		guard slotCount <= (1 << 20) else {
			throw KeychainError.format(
				String(format: "table 0x%08x claims %d record slots", recordType.rawValue, slotCount)
			)
		}

		var slots: [Slot] = []
		slots.reserveCapacity(slotCount)
		var layoutPairs: [(Int, Int)] = []
		for index in 0..<slotCount {
			let slotOffset: UInt32 = try cursor.readU32(at: offset + KeychainFormat.tableHeaderLength + index * 4)
			if slotOffset == 0 {
				slots.append(.empty)
				continue
			}
			if (slotOffset & KeychainFormat.slotFreeFlag) != 0 {
				slots.append(.free(slotOffset))
				continue
			}
			let recordOffset: Int = Int(slotOffset)
			layoutPairs.append((recordOffset, index))
			guard recordOffset >= KeychainFormat.tableHeaderLength, recordOffset < indexesOffset else {
				throw KeychainError.format(
					String(
						format: "table 0x%08x slot %d points to %d, outside its records",
						recordType.rawValue,
						index,
						recordOffset
					)
				)
			}
			slots.append(
				.record(
					try Record.parse(
						cursor: cursor,
						at: offset + recordOffset,
						recordType: recordType,
						schema: schema
					)
				)
			)
		}

		guard indexesOffset <= size else {
			throw KeychainError.format(
				String(
					format: "table 0x%08x index offset %d is past its %d-byte extent",
					recordType.rawValue,
					indexesOffset,
					size
				)
			)
		}
		let indexData: Data = try cursor.readData(at: offset + indexesOffset, length: size - indexesOffset)
		let relation: Relation? = schema.relation(for: recordType)
		let indexes: TableIndexes
		if
			let blob = try? IndexBlob.parse(indexData, tableOffset: indexesOffset, relation: relation),
			blob.toData(tableOffset: indexesOffset) == indexData
		{
			indexes = .parsed(blob)
		} else {
			indexes = .raw(indexData)
		}

		layoutPairs.sort { $0.0 < $1.0 }
		return Self(
			recordType: recordType,
			freeListHead: freeListHead,
			slots: slots,
			layout: layoutPairs.map(\.1),
			indexes: indexes
		)
	}

	internal func toData() -> Data {
		let recordsOffset: Int = KeychainFormat.tableHeaderLength + 4 * slots.count
		var slotOffsets: [UInt32] = Array(repeating: 0, count: slots.count)
		for (index, slot) in slots.enumerated() {
			if case let .free(link) = slot {
				slotOffsets[index] = link
			}
		}

		var order: [Int] = layout.filter { index in
			index >= 0 && index < slots.count && slots[index].record != nil
		}
		for (index, slot) in slots.enumerated() where slot.record != nil && !order.contains(index) {
			order.append(index)
		}

		var bodies: [Data] = []
		bodies.reserveCapacity(order.count)
		var running: Int = recordsOffset
		for index in order {
			guard case let .record(record) = slots[index] else { continue }
			let bytes: Data = record.toData()
			slotOffsets[index] = UInt32(running)
			running += bytes.count
			bodies.append(bytes)
		}

		let indexesOffset: Int = running
		let indexData: Data = indexes.toData(tableOffset: indexesOffset)
		let size: Int = indexesOffset + indexData.count

		var output: Data = .init(capacity: size)
		appendBE32(UInt32(size), to: &output)
		appendBE32(recordType.rawValue, to: &output)
		appendBE32(UInt32(recordCount), to: &output)
		appendBE32(UInt32(recordsOffset), to: &output)
		appendBE32(UInt32(indexesOffset), to: &output)
		appendBE32(freeListHead, to: &output)
		appendBE32(UInt32(slots.count), to: &output)
		for offset in slotOffsets {
			appendBE32(offset, to: &output)
		}
		for body in bodies {
			output.append(body)
		}
		output.append(indexData)
		return output
	}

	private var freeHead: Int? {
		for index in stride(from: slots.count - 1, through: 0, by: -1) {
			if slots[index].record == nil {
				return index
			}
		}
		return nil
	}

	private mutating func rebuildFreeList() {
		var head: UInt32 = 0
		for index in 0..<slots.count {
			if slots[index].record != nil {
				continue
			}
			slots[index] = head == 0 ? .empty : .free(head)
			head = Self.freeLink(for: index)
		}
		freeListHead = head
	}

	private static func freeLink(for index: Int) -> UInt32 {
		UInt32(KeychainFormat.tableHeaderLength + 4 * index) | KeychainFormat.slotFreeFlag
	}
}

// MARK: - KeychainContainer

/// A parsed `kych` keychain database container.
public struct KeychainContainer: Sendable, Equatable {
	public var version: UInt32
	public var headerSize: UInt32
	public var authOffset: UInt32
	public var tables: [Table]
	public var commitVersion: UInt32?

	public init(
		version: UInt32,
		headerSize: UInt32,
		authOffset: UInt32,
		tables: [Table],
		commitVersion: UInt32?
	) {
		self.version = version
		self.headerSize = headerSize
		self.authOffset = authOffset
		self.tables = tables
		self.commitVersion = commitVersion
	}

	public static func parse(_ data: Data) throws -> Self {
		let bytes: [UInt8] = Array(data)
		let cursor: ByteCursor = .init(bytes: bytes)

		guard bytes.count >= KeychainFormat.headerLength else {
			throw KeychainError.truncated(offset: 0, length: KeychainFormat.headerLength)
		}
		guard Array(bytes[0..<4]) == KeychainFormat.signature else {
			throw KeychainError.notAKeychain
		}

		let version: UInt32 = try cursor.readU32(at: 4)
		let headerSize: UInt32 = try cursor.readU32(at: 8)
		let tablesOffset: Int = Int(try cursor.readU32(at: 12))
		let authOffset: UInt32 = try cursor.readU32(at: 16)

		let tablesSize: Int = Int(try cursor.readU32(at: tablesOffset))
		let commitVersion: UInt32? = try? cursor.readU32(at: tablesOffset + tablesSize)

		let tableCount: Int = Int(try cursor.readU32(at: tablesOffset + 4))
		var tableOffsets: [Int] = []
		tableOffsets.reserveCapacity(tableCount)
		for index in 0..<tableCount {
			tableOffsets.append(Int(try cursor.readU32(at: tablesOffset + 8 + index * 4)))
		}

		let bootstrap: Schema = .bootstrap()
		var schemaTables: [Table] = []
		for tableOffset in tableOffsets {
			let at: Int = tablesOffset + tableOffset
			let recordType: RecordType = .init(try cursor.readU32(at: at + 4))
			if bootstrap.relation(for: recordType) != nil {
				schemaTables.append(try Table.parse(cursor: cursor, at: at, schema: bootstrap))
			}
		}
		let schema: Schema = try .fromTables(schemaTables)

		var tables: [Table] = []
		tables.reserveCapacity(tableCount)
		for tableOffset in tableOffsets {
			tables.append(try Table.parse(cursor: cursor, at: tablesOffset + tableOffset, schema: schema))
		}

		return Self(
			version: version,
			headerSize: headerSize,
			authOffset: authOffset,
			tables: tables,
			commitVersion: commitVersion
		)
	}

	public func schema() throws -> Schema {
		try Schema.fromTables(tables)
	}

	public mutating func bumpCommitVersion() {
		commitVersion = (commitVersion ?? 0) + 1
	}

	public func table(for recordType: RecordType) -> Table? {
		tables.first { $0.recordType == recordType }
	}

	public func tableIndex(for recordType: RecordType) -> Int? {
		tables.firstIndex { $0.recordType == recordType }
	}

	public func toData() -> Data {
		let serializedTables: [Data] = tables.map { $0.toData() }
		let arrayHeader: Int = 8 + 4 * serializedTables.count

		var offsets: [UInt32] = []
		offsets.reserveCapacity(serializedTables.count)
		var running: Int = arrayHeader
		for tableData in serializedTables {
			offsets.append(UInt32(running))
			running += tableData.count
		}

		var output: Data = .init(capacity: KeychainFormat.headerLength + running + 4)
		output.append(contentsOf: KeychainFormat.signature)
		appendBE32(version, to: &output)
		appendBE32(headerSize, to: &output)
		appendBE32(UInt32(KeychainFormat.headerLength), to: &output)
		appendBE32(authOffset, to: &output)

		appendBE32(UInt32(running), to: &output)
		appendBE32(UInt32(serializedTables.count), to: &output)
		for offset in offsets {
			appendBE32(offset, to: &output)
		}
		for tableData in serializedTables {
			output.append(tableData)
		}
		if let commitVersion {
			appendBE32(commitVersion, to: &output)
		}
		return output
	}
}

// MARK: - ByteCursor

internal struct ByteCursor {
	private let bytes: [UInt8]

	internal init(bytes: [UInt8]) {
		self.bytes = bytes
	}

	internal func readU32(at offset: Int) throws -> UInt32 {
		guard offset >= 0, offset + 4 <= bytes.count else {
			throw KeychainError.truncated(offset: offset, length: 4)
		}
		return readBE32(bytes, at: offset)
	}

	internal func readData(at offset: Int, length: Int) throws -> Data {
		guard offset >= 0, length >= 0, offset + length <= bytes.count else {
			throw KeychainError.truncated(offset: offset, length: length)
		}
		return Data(bytes[offset..<(offset + length)])
	}
}
