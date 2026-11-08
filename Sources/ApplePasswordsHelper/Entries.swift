import Foundation

// MARK: - JSONValue

/// Dynamic `Sendable` JSON value preserving arbitrary helper payloads verbatim.
public enum JSONValue: Sendable, Hashable, Codable {
	case null
	case bool(Bool)
	case int(Int64)
	case double(Double)
	case string(String)
	case array([JSONValue])
	case object([String: JSONValue])

	public init(from decoder: any Decoder) throws {
		let container = try decoder.singleValueContainer()
		if container.decodeNil() {
			self = .null
		} else if let boolValue = try? container.decode(Bool.self) {
			self = .bool(boolValue)
		} else if let intValue = try? container.decode(Int64.self) {
			self = .int(intValue)
		} else if let doubleValue = try? container.decode(Double.self) {
			self = .double(doubleValue)
		} else if let stringValue = try? container.decode(String.self) {
			self = .string(stringValue)
		} else if let arrayValue = try? container.decode([JSONValue].self) {
			self = .array(arrayValue)
		} else if let objectValue = try? container.decode([String: JSONValue].self) {
			self = .object(objectValue)
		} else {
			throw DecodingError.dataCorruptedError(
				in: container,
				debugDescription: "Unsupported JSON value"
			)
		}
	}

	public func encode(to encoder: any Encoder) throws {
		var container = encoder.singleValueContainer()
		switch self {
		case .null:
			try container.encodeNil()
		case let .bool(value):
			try container.encode(value)
		case let .int(value):
			try container.encode(value)
		case let .double(value):
			try container.encode(value)
		case let .string(value):
			try container.encode(value)
		case let .array(value):
			try container.encode(value)
		case let .object(value):
			try container.encode(value)
		}
	}

	public subscript(_ key: String) -> JSONValue? {
		guard case let .object(map) = self else { return nil }
		return map[key]
	}

	public var stringValue: String? {
		guard case let .string(value) = self else { return nil }
		return value
	}

	public var int64Value: Int64? {
		switch self {
		case let .int(value): value
		case let .double(value): Int64(exactly: value)
		default: nil
		}
	}

	public var boolValue: Bool? {
		guard case let .bool(value) = self else { return nil }
		return value
	}

	public var arrayValue: [JSONValue]? {
		guard case let .array(value) = self else { return nil }
		return value
	}

	public var objectValue: [String: JSONValue]? {
		guard case let .object(value) = self else { return nil }
		return value
	}
}

// MARK: - DecryptedPayload

/// Decrypted reply body returned by `PasswordManagerBrowserExtensionHelper`.
public struct DecryptedPayload: Sendable, Equatable {
	public let status: HelperStatus
	/// `true` when the item requires local authentication (e.g. Touch ID) to fill.
	public let requiresLocalAuthentication: Bool
	public let entries: [JSONValue]
	/// The decrypted JSON document, preserved verbatim.
	public let raw: JSONValue

	public init(
		status: HelperStatus,
		requiresLocalAuthentication: Bool,
		entries: [JSONValue],
		raw: JSONValue
	) {
		self.status = status
		self.requiresLocalAuthentication = requiresLocalAuthentication
		self.entries = entries
		self.raw = raw
	}

	public static func parse(_ json: Data) throws -> Self {
		let raw: JSONValue
		do {
			raw = try JSONDecoder().decode(JSONValue.self, from: json)
		} catch {
			throw PasswordsError.protocol("malformed JSON: \(error)")
		}

		guard let statusCode = raw["STATUS"]?.int64Value else {
			throw PasswordsError.protocol("decrypted payload has no STATUS field")
		}

		let entries: [JSONValue] = raw["Entries"]?.arrayValue ?? []
		let requiresLocalAuth: Bool = raw["RequiresUserAuthenticationToFill"]?.boolValue ?? false

		return Self(
			status: HelperStatus(code: statusCode),
			requiresLocalAuthentication: requiresLocalAuth,
			entries: entries,
			raw: raw
		)
	}

	/// Throw `PasswordsError.status` when `status` is not `.success`.
	public func ensureSuccess() throws {
		guard status.isSuccess else {
			throw PasswordsError.status(status)
		}
	}

	public var passwords: [PasswordRecord] {
		entries.map(PasswordRecord.init(entry:))
	}

	public var oneTimeCodes: [OTPRecord] {
		entries.map(OTPRecord.init(entry:))
	}
}

// MARK: - PasswordRecord

/// A login item returned by the helper: username, sites, and optional secret.
public struct PasswordRecord: Sendable, Equatable, Codable {
	public let username: String
	public let sites: [String]
	/// `nil` for metadata-only queries (`ACT: GHOST_SEARCH`).
	public let password: String?

	public init(
		username: String,
		sites: [String],
		password: String? = nil
	) {
		self.username = username
		self.sites = sites
		self.password = password
	}

	internal init(entry: JSONValue) {
		let username: String = Self.firstString(in: entry, keys: ["USR", "username", "user"]) ?? ""
		var sites: [String] = entry["sites"]?.arrayValue?.compactMap(\.stringValue) ?? []
		if sites.isEmpty, let fallback = Self.firstString(in: entry, keys: ["URL", "url", "domain", "site"]) {
			sites.append(fallback)
		}
		self.username = username
		self.sites = sites
		self.password = Self.firstString(in: entry, keys: ["PWD", "password"])
	}

	/// Primary site for single-line display.
	public var site: String { sites.first ?? "" }

	private static func firstString(in entry: JSONValue, keys: [String]) -> String? {
		for key in keys {
			if let text = entry[key]?.stringValue, !text.isEmpty {
				return text
			}
		}
		return nil
	}
}

// MARK: - OTPRecord

/// A one-time-code item returned by the helper.
public struct OTPRecord: Sendable, Equatable, Codable {
	public let username: String
	public let domain: String
	public let source: String?
	/// `nil` when the reply only listed items without revealing the code.
	public let code: String?

	public init(
		username: String,
		domain: String,
		source: String? = nil,
		code: String? = nil
	) {
		self.username = username
		self.domain = domain
		self.source = source
		self.code = code
	}

	internal init(entry: JSONValue) {
		self.username = Self.firstString(in: entry, keys: ["username", "USR", "user"]) ?? ""
		self.domain = Self.firstString(in: entry, keys: ["domain", "URL", "url", "site"]) ?? ""
		self.source = Self.firstString(in: entry, keys: ["source"])
		self.code = Self.firstString(in: entry, keys: ["code", "OTP", "otp"])
	}

	private static func firstString(in entry: JSONValue, keys: [String]) -> String? {
		for key in keys {
			if let text = entry[key]?.stringValue, !text.isEmpty {
				return text
			}
		}
		return nil
	}
}
