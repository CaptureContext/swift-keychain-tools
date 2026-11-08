import Foundation

// MARK: - Comparison & MatchOptions

/// Comparison operator applied by a query `Predicate`.
public enum Comparison: Sendable, Hashable {
	case equal
	case notEqual
	case less
	case lessEqual
	case greater
	case greaterEqual
	case like

	internal var isOrdering: Bool {
		switch self {
		case .less, .lessEqual, .greater, .greaterEqual: true
		default: false
		}
	}
}

/// Unicode text matching modifiers (`[c]` case-insensitive, `[d]` diacritic-insensitive).
public struct MatchOptions: Sendable, Hashable {
	public var caseInsensitive: Bool
	public var diacriticInsensitive: Bool

	public init(
		caseInsensitive: Bool = false,
		diacriticInsensitive: Bool = false
	) {
		self.caseInsensitive = caseInsensitive
		self.diacriticInsensitive = diacriticInsensitive
	}
}

// MARK: - Predicate

/// One typed comparison against a keychain item field.
public struct Predicate: Sendable, Hashable {
	public let field: String
	public let comparison: Comparison
	public let value: String
	public let options: MatchOptions

	public init(
		field: String,
		comparison: Comparison,
		value: String,
		options: MatchOptions = MatchOptions()
	) {
		self.field = field
		self.comparison = comparison
		self.value = value
		self.options = options
	}

	public static func parse(_ input: String) throws -> Self {
		guard let colonIndex = input.firstIndex(of: ":") else {
			throw KeychainError.other("expected FIELD:VALUE predicate, got \(input)")
		}
		let fieldAndOptions: String = String(input[..<colonIndex])
		let rawValue: String = String(input[input.index(after: colonIndex)...])
		let (field, options): (String, MatchOptions) = try QueryHelpers.parseField(fieldAndOptions)
		let (comparison, value): (Comparison, String) = QueryHelpers.parseComparison(rawValue)

		guard !field.isEmpty else {
			throw KeychainError.other("a query field cannot be empty")
		}
		if options != MatchOptions(), comparison.isOrdering {
			throw KeychainError.other("[c] and [d] cannot modify an ordering comparison in \(input)")
		}

		let canonical: String = QueryHelpers.canonicalField(field)
		if
			canonical == "class",
			comparison == .equal,
			options == MatchOptions(),
			QueryHelpers.recordType(named: value) == nil
		{
			throw KeychainError.other(
				"unknown item class \(value); expected generic, internet, appleshare, certificate, private-key, public-key, or item-key"
			)
		}

		return Self(
			field: canonical,
			comparison: comparison,
			value: value,
			options: options
		)
	}

	public func matches(_ item: Item) throws -> Bool {
		guard let actual = QueryHelpers.fieldValue(for: item, field: field) else {
			return false
		}
		switch actual {
		case let .text(text):
			return compareText(text)
		case let .date(date):
			return try compareDate(date)
		case let .number(number):
			return try compareNumber(number)
		case let .boolean(flag):
			return try compareBoolean(flag)
		}
	}

	private func compareText(_ actual: String) -> Bool {
		let lhs: String = QueryHelpers.normalize(actual, options: options)
		let rhs: String = QueryHelpers.normalize(value, options: options)
		switch comparison {
		case .equal: return lhs == rhs
		case .notEqual: return lhs != rhs
		case .less: return lhs < rhs
		case .lessEqual: return lhs <= rhs
		case .greater: return lhs > rhs
		case .greaterEqual: return lhs >= rhs
		case .like: return QueryHelpers.like(lhs, pattern: rhs)
		}
	}

	private func compareDate(_ actual: String) throws -> Bool {
		guard comparison != .like else {
			throw KeychainError.other("\(field) is a date field and cannot use wildcards")
		}
		let lhs: String = try QueryHelpers.normalizeTimestamp(actual)
		let rhs: String = try QueryHelpers.normalizeTimestamp(value)
		return QueryHelpers.compareOrdered(lhs, rhs, comparison: comparison)
	}

	private func compareNumber(_ actual: Int64) throws -> Bool {
		guard comparison != .like else {
			throw KeychainError.other("\(field) is a number field and cannot use wildcards")
		}
		guard let wanted = Int64(value) else {
			throw KeychainError.other("\(field) is a number field; \(value) is not a number")
		}
		return QueryHelpers.compareOrdered(actual, wanted, comparison: comparison)
	}

	private func compareBoolean(_ actual: Bool) throws -> Bool {
		let wanted: Bool
		switch value {
		case "true", "yes", "1": wanted = true
		case "false", "no", "0": wanted = false
		default:
			throw KeychainError.other("\(field) is a boolean field; expected true or false")
		}
		switch comparison {
		case .equal: return actual == wanted
		case .notEqual: return actual != wanted
		default:
			throw KeychainError.other("\(field) is a boolean field and only supports = and !=")
		}
	}
}

// MARK: - Expression

/// Conjunction (AND) of typed item predicates.
public struct Expression: Sendable, Hashable {
	public let predicates: [Predicate]

	public init(predicates: [Predicate] = []) {
		self.predicates = predicates
	}

	public var isEmpty: Bool { predicates.isEmpty }

	public static func parsePredicates(_ inputs: [String]) throws -> Self {
		Self(predicates: try inputs.map(Predicate.parse))
	}

	public static func parse(_ expression: String) throws -> Self {
		try parsePredicates(try QueryHelpers.tokenize(expression))
	}

	public func matches(_ item: Item) throws -> Bool {
		for predicate in predicates {
			if try !predicate.matches(item) {
				return false
			}
		}
		return true
	}
}

// MARK: - QueryHelpers

public enum QueryHelpers {
	internal enum FieldValue {
		case text(String)
		case date(String)
		case number(Int64)
		case boolean(Bool)
	}

	public static func className(for recordType: RecordType) -> String? {
		switch recordType {
		case .genericPassword: "generic"
		case .internetPassword: "internet"
		case .appleSharePassword: "appleshare"
		case .x509Certificate, .cert: "certificate"
		case .privateKey: "private-key"
		case .publicKey: "public-key"
		case .symmetricKey: "item-key"
		default: nil
		}
	}

	public static func recordType(named name: String) -> RecordType? {
		switch name.lowercased() {
		case "generic": .genericPassword
		case "internet": .internetPassword
		case "appleshare": .appleSharePassword
		case "certificate", "cert": .x509Certificate
		case "private-key": .privateKey
		case "public-key": .publicKey
		case "item-key", "symmetric-key": .symmetricKey
		default: nil
		}
	}

	public static func canonicalField(_ field: String) -> String {
		switch field.lowercased() {
		case "class": "class"
		case "record": "record"
		case "label", "printname": "PrintName"
		case "kind", "description", "desc": "desc"
		case "account", "acct": "acct"
		case "service", "svce": "svce"
		case "server", "srvr": "srvr"
		case "security-domain", "domain", "sdmn": "sdmn"
		case "path": "path"
		case "port": "port"
		case "protocol", "ptcl": "ptcl"
		case "auth-type", "atyp": "atyp"
		case "volume", "vlme": "vlme"
		case "address", "addr": "addr"
		case "signature", "ssig": "ssig"
		case "comment", "icmt": "icmt"
		case "generic", "gena": "gena"
		case "created", "cdat": "cdat"
		case "modified", "mdat": "mdat"
		case "has-secret": "has-secret"
		default: field
		}
	}

	internal static func fieldValue(for item: Item, field: String) -> FieldValue? {
		switch field {
		case "class":
			return className(for: item.recordType).map { .text($0) }
		case "record":
			return .number(Int64(item.number))
		case "has-secret":
			return .boolean(item.hasSecret)
		default:
			guard let value = item.attribute(named: field) else { return nil }
			if KeychainFile.fourCharCodeAttributes.contains(field) {
				return item.displayAttribute(named: field).map { .text($0) }
			}
			switch value {
			case let .uint32(number):
				return .number(Int64(number))
			case let .sint32(number):
				return .number(Int64(number))
			case let .date(bytes):
				return .date(String(decoding: trimNUL(bytes), as: UTF8.self))
			default:
				return item.displayAttribute(named: field).map { .text($0) }
			}
		}
	}

	internal static func parseField(_ input: String) throws -> (String, MatchOptions) {
		guard let openIndex = input.lastIndex(of: "[") else {
			return (input, MatchOptions())
		}
		guard input.hasSuffix("]") else {
			throw KeychainError.other("query modifiers must end with ], got \(input)")
		}
		var options: MatchOptions = .init()
		let modifiersStart: String.Index = input.index(after: openIndex)
		let modifiersEnd: String.Index = input.index(before: input.endIndex)
		for modifier in input[modifiersStart..<modifiersEnd] {
			switch modifier {
			case "c": options.caseInsensitive = true
			case "d": options.diacriticInsensitive = true
			default:
				throw KeychainError.other("unknown query modifier \(modifier); expected c or d")
			}
		}
		return (String(input[..<openIndex]), options)
	}

	internal static func parseComparison(_ input: String) -> (Comparison, String) {
		let prefixes: [(String, Comparison)] = [
			(">=", .greaterEqual),
			("<=", .lessEqual),
			("!=", .notEqual),
			(">", .greater),
			("<", .less),
			("=", .equal),
		]
		for (prefix, comparison) in prefixes where input.hasPrefix(prefix) {
			return (comparison, String(input.dropFirst(prefix.count)))
		}
		if hasWildcards(input) {
			return (.like, input)
		}
		return (.equal, input)
	}

	private static func hasWildcards(_ input: String) -> Bool {
		var escaped: Bool = false
		for character in input {
			if escaped {
				escaped = false
			} else if character == "\\" {
				escaped = true
			} else if character == "%" || character == "_" {
				return true
			}
		}
		return false
	}

	internal static func normalize(_ input: String, options: MatchOptions) -> String {
		let decomposed: String = input.decomposedStringWithCompatibilityMapping
		var scalars: String.UnicodeScalarView = .init()
		for scalar in decomposed.unicodeScalars {
			if options.diacriticInsensitive, scalar.properties.generalCategory.isCombiningMark {
				continue
			}
			scalars.append(scalar)
		}
		let folded: String = String(scalars)
		return options.caseInsensitive ? folded.lowercased() : folded
	}

	internal static func normalizeTimestamp(_ input: String) throws -> String {
		let trimmed: String = input.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
		let compact: String
		let bytes: [UInt8] = Array(trimmed.utf8)
		if bytes.count == 15, trimmed.hasSuffix("Z") {
			compact = trimmed
		} else if
			bytes.count == 20,
			bytes[4] == UInt8(ascii: "-"),
			bytes[7] == UInt8(ascii: "-"),
			bytes[10] == UInt8(ascii: "T"),
			bytes[13] == UInt8(ascii: ":"),
			bytes[16] == UInt8(ascii: ":"),
			trimmed.hasSuffix("Z")
		{
			let chars: [Character] = Array(trimmed)
			compact = String(chars[0..<4])
				+ String(chars[5..<7])
				+ String(chars[8..<10])
				+ String(chars[11..<13])
				+ String(chars[14..<16])
				+ String(chars[17..<19])
				+ "Z"
		} else {
			throw KeychainError.other("expected YYYYMMDDhhmmssZ or RFC 3339 UTC timestamp, got \(input)")
		}

		let prefixBytes: ArraySlice<UInt8> = Array(compact.utf8).prefix(14)
		guard prefixBytes.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }) else {
			throw KeychainError.other("invalid timestamp \(input)")
		}
		return compact
	}

	internal static func compareOrdered<T: Comparable>(
		_ lhs: T,
		_ rhs: T,
		comparison: Comparison
	) -> Bool {
		switch comparison {
		case .equal: lhs == rhs
		case .notEqual: lhs != rhs
		case .less: lhs < rhs
		case .lessEqual: lhs <= rhs
		case .greater: lhs > rhs
		case .greaterEqual: lhs >= rhs
		case .like: false
		}
	}

	internal static func like(_ actual: String, pattern: String) -> Bool {
		let actualChars: [Character] = Array(actual)
		let tokens: [LikeToken] = likeTokens(pattern)
		var previous: [Bool] = Array(repeating: false, count: actualChars.count + 1)
		previous[0] = true

		for token in tokens {
			var current: [Bool] = Array(repeating: false, count: actualChars.count + 1)
			switch token {
			case .many:
				current[0] = previous[0]
				if actualChars.count >= 1 {
					for index in 1...actualChars.count {
						current[index] = previous[index] || current[index - 1]
					}
				}
			case .one:
				if actualChars.count >= 1 {
					for index in 1...actualChars.count {
						current[index] = previous[index - 1]
					}
				}
			case let .literal(wanted):
				if actualChars.count >= 1 {
					for index in 1...actualChars.count {
						current[index] = previous[index - 1] && actualChars[index - 1] == wanted
					}
				}
			}
			previous = current
		}
		return previous[actualChars.count]
	}

	private enum LikeToken {
		case many
		case one
		case literal(Character)
	}

	private static func likeTokens(_ pattern: String) -> [LikeToken] {
		var tokens: [LikeToken] = []
		var escaped: Bool = false
		for character in pattern {
			if escaped {
				tokens.append(.literal(character))
				escaped = false
			} else if character == "\\" {
				escaped = true
			} else if character == "%" {
				tokens.append(.many)
			} else if character == "_" {
				tokens.append(.one)
			} else {
				tokens.append(.literal(character))
			}
		}
		if escaped {
			tokens.append(.literal("\\"))
		}
		return tokens
	}

	internal static func tokenize(_ input: String) throws -> [String] {
		var tokens: [String] = []
		var current: String = ""
		var quote: Character?
		var escaped: Bool = false

		for character in input {
			if escaped {
				current.append(character)
				escaped = false
				continue
			}
			if let activeQuote = quote {
				if activeQuote == "'", character == "'" {
					quote = nil
				} else if activeQuote == "\"", character == "\"" {
					quote = nil
				} else if activeQuote == "\"", character == "\\" {
					escaped = true
				} else {
					current.append(character)
				}
			} else if character == "'" || character == "\"" {
				quote = character
			} else if character == "\\" {
				escaped = true
			} else if character.isWhitespace {
				if !current.isEmpty {
					tokens.append(current)
					current = ""
				}
			} else {
				current.append(character)
			}
		}

		guard quote == nil else {
			throw KeychainError.other("unterminated quote in query expression")
		}
		if escaped {
			current.append("\\")
		}
		if !current.isEmpty {
			tokens.append(current)
		}
		return tokens
	}
}

private extension Unicode.GeneralCategory {
	var isCombiningMark: Bool {
		self == .nonspacingMark || self == .spacingMark || self == .enclosingMark
	}
}
