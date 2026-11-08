import Foundation

// MARK: - ACL constants

private enum ACLConstants {
	internal static let entryLead: UInt32 = 0x0000_0000
	internal static let subjectTag: UInt32 = 0x0000_007b
	internal static let subjectLead: UInt32 = 0x0000_0001
	internal static let subjectTrailer: [UInt32] = [0x0101_0000, 0x0101_0000]
	internal static let subjectAny: UInt32 = 0x0000_0001
	internal static let subjectTrustedApplication: UInt32 = 0x0000_0074
	internal static let trustedApplicationLead: UInt32 = 0x0000_0001
	internal static let legacyHashLength: Int = 20

	internal static let databasePublicACL: [UInt8] = [
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
	]
}

// MARK: - EntryKind

public enum EntryKind: Sendable, Hashable {
	case owner
	case authorization
}

// MARK: - Authorization

/// `CSSM_ACL_AUTHORIZATION_TAG` sets observed in macOS keychain item ACLs.
public enum Authorization: Sendable, Hashable {
	/// Tag `35` alone; left open to any application even on restricted items.
	case tag35
	/// Tags `24, 28, 37, 38, 59, 115`: the set macOS restricts to trusted applications.
	case itemAccess
	/// Any other tag set, preserved verbatim.
	case tags([UInt32])

	private static let tag35Values: [UInt32] = [35]
	private static let itemAccessValues: [UInt32] = [24, 28, 37, 38, 59, 115]

	public init(tags: [UInt32]) {
		if tags == Self.tag35Values {
			self = .tag35
		} else if tags == Self.itemAccessValues {
			self = .itemAccess
		} else {
			self = .tags(tags)
		}
	}

	public var tags: [UInt32] {
		switch self {
		case .tag35: Self.tag35Values
		case .itemAccess: Self.itemAccessValues
		case let .tags(values): values
		}
	}
}

// MARK: - TrustedApplication

/// One application trusted by a keychain item ACL entry.
public struct TrustedApplication: Sendable, Hashable {
	public let path: String
	/// 20-byte legacy CDSA code hash (zeroed for newly generated entries).
	public let legacyHash: Data
	/// Designated requirement blob starting with `0xfade0c00`.
	public let requirement: Data

	public init(
		path: String,
		legacyHash: Data = Data(repeating: 0, count: 20),
		requirement: Data
	) {
		self.path = path
		self.legacyHash = legacyHash
		self.requirement = requirement
	}

	internal var commentLength: Int {
		nameFieldLength(path) + requirement.count
	}

	internal var encodedLength: Int {
		4 * 3 + ACLConstants.legacyHashLength + 4 + commentLength
	}

	internal func write(to output: inout Data) {
		pushWords([ACLConstants.subjectTrustedApplication, ACLConstants.trustedApplicationLead], to: &output)
		pushWords([UInt32(ACLConstants.legacyHashLength)], to: &output)
		output.append(legacyHash.prefix(ACLConstants.legacyHashLength))
		if legacyHash.count < ACLConstants.legacyHashLength {
			output.append(contentsOf: repeatElement(0, count: ACLConstants.legacyHashLength - legacyHash.count))
		}
		pushWords([UInt32(commentLength)], to: &output)
		output.append(nameField(path))
		output.append(requirement)
	}
}

// MARK: - ApplicationAccess

/// The three distinct native ACL shapes macOS writes for item secrets and private keys.
public enum ApplicationAccess: Sendable, Hashable {
	/// Let every application use the item without prompting (`security -A`).
	case allowAny
	/// Pre-authorize no application (`security -T ""`), so `securityd` prompts.
	case prompt
	/// Pre-authorize these signed applications and prompt for other callers.
	case trustedApplications([TrustedApplication])
}

// MARK: - ACLSubject

public enum ACLSubject: Sendable, Hashable {
	case any
	case trustedApplications([TrustedApplication])
	case unknown([UInt32])

	internal var elementCount: Int {
		switch self {
		case .any: 1
		case let .trustedApplications(apps): apps.count
		case .unknown: 1
		}
	}

	internal var encodedLength: Int {
		switch self {
		case .any: 4
		case let .trustedApplications(apps): apps.reduce(0) { $0 + $1.encodedLength }
		case let .unknown(words): 4 * words.count
		}
	}

	internal func write(to output: inout Data) {
		switch self {
		case .any:
			pushWords([ACLConstants.subjectAny], to: &output)
		case let .trustedApplications(apps):
			for app in apps {
				app.write(to: &output)
			}
		case let .unknown(words):
			pushWords(words, to: &output)
		}
	}

	public var trustedPaths: [String] {
		guard case let .trustedApplications(apps) = self else { return [] }
		return apps.map(\.path)
	}
}

// MARK: - ACLEntry

public struct ACLEntry: Sendable, Hashable {
	public let kind: EntryKind
	public let subject: ACLSubject?
	public let name: String
	public let authorization: Authorization?
	public let authorizationPrefix: [UInt32]

	public init(
		kind: EntryKind,
		subject: ACLSubject?,
		name: String,
		authorization: Authorization?,
		authorizationPrefix: [UInt32] = [0, 0]
	) {
		self.kind = kind
		self.subject = subject
		self.name = name
		self.authorization = authorization
		self.authorizationPrefix = authorizationPrefix
	}

	internal var elementWord: UInt32 {
		UInt32(1 + (subject?.elementCount ?? 0))
	}

	internal var encodedLength: Int {
		var length: Int = 4 * 4 + 4 * ACLConstants.subjectTrailer.count + nameFieldLength(name)
		if let subject {
			length += subject.encodedLength
		}
		if let authorization {
			length += 4 * (2 + 1 + authorization.tags.count)
		}
		return length
	}
}

// MARK: - ACLBlob

/// Public ACL blob attached to a keychain `KeyBlob`.
public struct ACLBlob: Sendable, Hashable {
	public let owner: ACLEntry
	public let entries: [ACLEntry]

	public init(owner: ACLEntry, entries: [ACLEntry]) {
		self.owner = owner
		self.entries = entries
	}

	public static func forItem(named name: String) -> Self {
		forItem(named: name, access: .allowAny)
	}

	public static func forItem(
		named name: String,
		trusting applications: [TrustedApplication]
	) -> Self {
		forItem(named: name, access: .trustedApplications(applications))
	}

	public static func forItemPrompting(named name: String) -> Self {
		forItem(named: name, access: .prompt)
	}

	public static func forItem(
		named name: String,
		access: ApplicationAccess
	) -> Self {
		let subject: ACLSubject = switch access {
		case .allowAny: .any
		case .prompt: .trustedApplications([])
		case let .trustedApplications(apps): .trustedApplications(apps)
		}
		return forItem(named: name, subject: subject)
	}

	public static func forItem(
		named name: String,
		subject: ACLSubject
	) -> Self {
		Self(
			owner: ACLEntry(
				kind: .owner,
				subject: nil,
				name: name,
				authorization: nil,
				authorizationPrefix: [0, 0]
			),
			entries: [
				ACLEntry(
					kind: .authorization,
					subject: .any,
					name: name,
					authorization: .tag35,
					authorizationPrefix: [0, 0]
				),
				ACLEntry(
					kind: .authorization,
					subject: subject,
					name: name,
					authorization: .itemAccess,
					authorizationPrefix: [0, 0]
				),
			]
		)
	}

	public var encodedLength: Int {
		owner.encodedLength + 4 + entries.reduce(0) { $0 + $1.encodedLength }
	}

	public var itemName: String? {
		let candidate: String = owner.name
		return entries.allSatisfy { $0.name == candidate } ? candidate : nil
	}

	public var trustedPaths: [String] {
		entries.flatMap { $0.subject?.trustedPaths ?? [] }
	}

	public var trustedApplications: [TrustedApplication]? {
		for entry in entries where entry.authorization == .itemAccess {
			guard let subject = entry.subject else { return nil }
			switch subject {
			case .any: return []
			case let .trustedApplications(apps): return apps
			case .unknown: return nil
			}
		}
		return nil
	}

	public var applicationAccess: ApplicationAccess? {
		for entry in entries where entry.authorization == .itemAccess {
			guard let subject = entry.subject else { return nil }
			switch subject {
			case .any:
				return .allowAny
			case let .trustedApplications(apps) where apps.isEmpty:
				return .prompt
			case let .trustedApplications(apps):
				return .trustedApplications(apps)
			case .unknown:
				return nil
			}
		}
		return nil
	}

	public static func parse(_ data: Data) throws -> Self {
		var reader: ACLWordReader = .init(bytes: Array(data))
		let owner: ACLEntry = try reader.readEntry(kind: .owner)
		let count: Int = Int(try reader.readU32())
		guard count <= 64 else {
			throw KeychainError.format("ACL claims \(count) entries")
		}
		var entries: [ACLEntry] = []
		entries.reserveCapacity(count)
		for _ in 0..<count {
			entries.append(try reader.readEntry(kind: .authorization))
		}
		guard reader.offset == data.count else {
			throw KeychainError.format("ACL has \(data.count - reader.offset) trailing bytes")
		}
		return Self(owner: owner, entries: entries)
	}

	public func toData() -> Data {
		var output: Data = .init(capacity: encodedLength)
		Self.writeEntry(owner, to: &output)
		appendBE32(UInt32(entries.count), to: &output)
		for entry in entries {
			Self.writeEntry(entry, to: &output)
		}
		return output
	}

	public static func itemPublicACL(itemName: String) -> Data {
		forItem(named: itemName).toData()
	}

	public static func databasePublicACL() -> Data {
		Data(ACLConstants.databasePublicACL)
	}

	private static func writeEntry(_ entry: ACLEntry, to output: inout Data) {
		pushWords(
			[
				ACLConstants.entryLead,
				ACLConstants.subjectTag,
				entry.elementWord,
				ACLConstants.subjectLead,
			],
			to: &output
		)
		entry.subject?.write(to: &output)
		pushWords(ACLConstants.subjectTrailer, to: &output)
		output.append(nameField(entry.name))
		if let authorization = entry.authorization {
			pushWords(entry.authorizationPrefix, to: &output)
			appendBE32(UInt32(authorization.tags.count), to: &output)
			pushWords(authorization.tags, to: &output)
		}
	}
}

// MARK: - ACLWordReader

private struct ACLWordReader {
	private let bytes: [UInt8]
	internal var offset: Int

	internal init(bytes: [UInt8]) {
		self.bytes = bytes
		self.offset = 0
	}

	internal mutating func readU32() throws -> UInt32 {
		guard offset + 4 <= bytes.count else {
			throw KeychainError.format("ACL ends mid-word")
		}
		let value: UInt32 = readBE32(bytes, at: offset)
		offset += 4
		return value
	}

	internal func peekU32() throws -> UInt32 {
		guard offset + 4 <= bytes.count else {
			throw KeychainError.format("ACL ends mid-word")
		}
		return readBE32(bytes, at: offset)
	}

	internal mutating func readBytes(_ count: Int) throws -> Data {
		guard offset + count <= bytes.count else {
			throw KeychainError.format("ACL field runs past the blob")
		}
		let slice: Data = Data(bytes[offset..<(offset + count)])
		offset += count
		return slice
	}

	internal mutating func readEntry(kind: EntryKind) throws -> ACLEntry {
		let lead: UInt32 = try readU32()
		guard lead == ACLConstants.entryLead else {
			throw KeychainError.format(String(format: "ACL entry starts with 0x%08x", lead))
		}
		let tag: UInt32 = try readU32()
		guard tag == ACLConstants.subjectTag else {
			throw KeychainError.format(String(format: "ACL subject tag is 0x%08x", tag))
		}

		let elementWord: Int = Int(try readU32())
		guard elementWord >= 1 else {
			throw KeychainError.format("ACL entry claims zero elements")
		}
		let elements: Int = elementWord - 1
		guard elements <= 64 else {
			throw KeychainError.format("ACL entry claims \(elements) subject elements")
		}
		if kind == .owner, elements != 0 {
			throw KeychainError.format("the owner entry carries \(elements) subject elements")
		}

		let subjectLead: UInt32 = try readU32()
		guard subjectLead == ACLConstants.subjectLead else {
			throw KeychainError.format(String(format: "ACL subject lead is 0x%08x", subjectLead))
		}

		let subject: ACLSubject?
		switch kind {
		case .owner:
			subject = nil
		case .authorization where elements == 0:
			subject = .trustedApplications([])
		case .authorization:
			subject = try readSubject(elements: elements)
		}

		for expectedWord in ACLConstants.subjectTrailer {
			let found: UInt32 = try readU32()
			guard found == expectedWord else {
				throw KeychainError.format(
					String(format: "ACL subject trailer is 0x%08x, expected 0x%08x", found, expectedWord)
				)
			}
		}

		let name: String = try readName()
		let authorization: Authorization?
		let authorizationPrefix: [UInt32]
		switch kind {
		case .owner:
			authorization = nil
			authorizationPrefix = [0, 0]
		case .authorization:
			authorizationPrefix = [try readU32(), try readU32()]
			let tagCount: Int = Int(try readU32())
			guard tagCount <= 64 else {
				throw KeychainError.format("ACL entry claims \(tagCount) tags")
			}
			var tags: [UInt32] = []
			tags.reserveCapacity(tagCount)
			for _ in 0..<tagCount {
				tags.append(try readU32())
			}
			authorization = Authorization(tags: tags)
		}

		return ACLEntry(
			kind: kind,
			subject: subject,
			name: name,
			authorization: authorization,
			authorizationPrefix: authorizationPrefix
		)
	}

	private mutating func readSubject(elements: Int) throws -> ACLSubject {
		let nextWord: UInt32 = try peekU32()
		if nextWord == ACLConstants.subjectAny, elements == 1 {
			_ = try readU32()
			return .any
		}
		if nextWord == ACLConstants.subjectTrustedApplication {
			var applications: [TrustedApplication] = []
			applications.reserveCapacity(elements)
			for _ in 0..<elements {
				applications.append(try readTrustedApplication())
			}
			return .trustedApplications(applications)
		}
		throw KeychainError.format(
			String(format: "unknown ACL subject type 0x%08x with %d elements", nextWord, elements)
		)
	}

	private mutating func readTrustedApplication() throws -> TrustedApplication {
		_ = try readU32()
		let lead: UInt32 = try readU32()
		guard lead == ACLConstants.trustedApplicationLead else {
			throw KeychainError.format(String(format: "trusted-application lead is 0x%08x", lead))
		}
		let hashLength: Int = Int(try readU32())
		guard hashLength == ACLConstants.legacyHashLength else {
			throw KeychainError.format(
				"trusted-application hash is \(hashLength) bytes, expected \(ACLConstants.legacyHashLength)"
			)
		}
		let hash: Data = try readBytes(ACLConstants.legacyHashLength)
		let commentLength: Int = Int(try readU32())
		let comment: Data = try readBytes(commentLength)
		guard let nulIndex = comment.firstIndex(of: 0) else {
			throw KeychainError.format("trusted-application path is not terminated")
		}
		let path: String = String(decoding: comment[..<nulIndex], as: UTF8.self)
		let requirementStart: Int = nameFieldLength(path)
		guard requirementStart <= comment.count else {
			throw KeychainError.format("trusted-application requirement offset past comment")
		}
		let requirement: Data = Data(comment[requirementStart...])
		return TrustedApplication(path: path, legacyHash: hash, requirement: requirement)
	}

	private mutating func readName() throws -> String {
		guard offset < bytes.count else {
			throw KeychainError.format("ACL ends at a name")
		}
		guard let nulIndex = bytes[offset...].firstIndex(of: 0) else {
			throw KeychainError.format("ACL name is not terminated")
		}
		let name: String = String(decoding: bytes[offset..<nulIndex], as: UTF8.self)
		let fieldLength: Int = nameFieldLength(name)
		guard offset + fieldLength <= bytes.count else {
			throw KeychainError.format("ACL name runs past the blob")
		}
		offset += fieldLength
		return name
	}
}

private func nameFieldLength(_ name: String) -> Int {
	(name.utf8.count + 1 + 3) & ~3
}

private func nameField(_ name: String) -> Data {
	let utf8: [UInt8] = Array(name.utf8)
	var field: [UInt8] = Array(repeating: 0, count: nameFieldLength(name))
	for index in 0..<utf8.count {
		field[index] = utf8[index]
	}
	return Data(field)
}

private func pushWords(_ words: [UInt32], to output: inout Data) {
	for word in words {
		appendBE32(word, to: &output)
	}
}
