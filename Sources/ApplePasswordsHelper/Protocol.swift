import Foundation

// MARK: - Protocol constants

public enum HelperProtocol {
	/// Protocol version advertised in the client key exchange.
	public static let version: String = "1.0"

	/// Default browser name sent as `HSTBRSR` during handshake.
	public static let defaultBrowserName: String = "Arc"
}

// MARK: - HelperCommand

/// Command codes understood by `PasswordManagerBrowserExtensionHelper`.
public enum HelperCommand: UInt16, Sendable, Hashable {
	case end = 0
	case unused = 1
	case handshake = 2
	case setIconAndTitle = 3
	case getLoginNamesForURL = 4
	case getPasswordForLoginName = 5
	case setPasswordForLoginNameAndURL = 6
	case newAccountForURL = 7
	case tabEvent = 8
	case passwordsDisabled = 9
	case reloginNeeded = 10
	case launchICloudPasswords = 11
	case iCloudPasswordsStateChange = 12
	case launchPasswordsApp = 13
	case getCapabilities = 14
	case oneTimeCodeAvailable = 15
	case getOneTimeCodes = 16
	case didFillOneTimeCode = 17
	case openURLInSafari = 1984

	/// `true` for helper-initiated push messages rather than request replies.
	public static func isUnsolicited(_ code: Int64) -> Bool {
		switch code {
		case Int64(Self.tabEvent.rawValue),
			Int64(Self.passwordsDisabled.rawValue),
			Int64(Self.reloginNeeded.rawValue),
			Int64(Self.iCloudPasswordsStateChange.rawValue),
			Int64(Self.oneTimeCodeAvailable.rawValue),
			Int64(Self.setIconAndTitle.rawValue),
			Int64(Self.launchICloudPasswords.rawValue),
			Int64(Self.launchPasswordsApp.rawValue),
			Int64(Self.openURLInSafari.rawValue):
			return true
		default:
			return false
		}
	}

	public static func describe(_ code: Int64) -> String {
		let name: String? = switch code {
		case 0: "END"
		case 1: "UNUSED"
		case 2: "HANDSHAKE"
		case 3: "SET_ICON_AND_TITLE"
		case 4: "GET_LOGIN_NAMES_FOR_URL"
		case 5: "GET_PASSWORD_FOR_LOGIN_NAME"
		case 6: "SET_PASSWORD_FOR_LOGIN_NAME_AND_URL"
		case 7: "NEW_ACCOUNT_FOR_URL"
		case 8: "TAB_EVENT"
		case 9: "PASSWORDS_DISABLED"
		case 10: "RELOGIN_NEEDED"
		case 11: "LAUNCH_ICLOUD_PASSWORDS"
		case 12: "ICLOUD_PASSWORDS_STATE_CHANGE"
		case 13: "LAUNCH_PASSWORDS_APP"
		case 14: "GET_CAPABILITIES"
		case 15: "ONE_TIME_CODE_AVAILABLE"
		case 16: "GET_ONE_TIME_CODES"
		case 17: "DID_FILL_ONE_TIME_CODE"
		case 1984: "OPEN_URL_IN_SAFARI"
		default: nil
		}
		if let name {
			return "\(name) (\(code))"
		}
		return "cmd \(code)"
	}
}

// MARK: - HandshakeMessageType

/// SRP handshake stage carried in the `MSG` field of a PAKE message.
public enum HandshakeMessageType: UInt8, Sendable, Hashable {
	case clientKeyExchange = 0
	case serverKeyExchange = 1
	case clientVerification = 2
	case serverVerification = 3
}

// MARK: - SecretSessionVersion

/// Secret-session protocol variant.
public enum SecretSessionVersion: UInt8, Sendable, Hashable {
	case srpWithOldVerification = 0
	case srpWithRFCVerification = 1
}

// MARK: - HelperAction

/// Encrypted payload `ACT` code.
public enum HelperAction: Int8, Sendable, Hashable {
	case unknown = -1
	case delete = 0
	case update = 1
	/// Returns secrets; may prompt for local authentication.
	case search = 2
	case addNew = 3
	case maybeAdd = 4
	/// Metadata only: usernames and sites, never secrets.
	case ghostSearch = 5
}

// MARK: - Requests

public struct HandshakeBody: Sendable, Equatable, Codable {
	public let qid: String
	public let pake: String
	public let browser: String

	public init(
		qid: String,
		pake: String,
		browser: String
	) {
		self.qid = qid
		self.pake = pake
		self.browser = browser
	}

	private enum CodingKeys: String, CodingKey {
		case qid = "QID"
		case pake = "PAKE"
		case browser = "HSTBRSR"
	}
}

public struct HelperRequest: Sendable, Equatable, Codable {
	public let cmd: UInt16
	public let tabID: UInt32?
	public let frameID: UInt32?
	public let url: String?
	public let msg: HandshakeBody?
	/// JSON document embedded as a string, as required by the helper.
	public let payload: String?

	public init(
		cmd: UInt16,
		tabID: UInt32? = nil,
		frameID: UInt32? = nil,
		url: String? = nil,
		msg: HandshakeBody? = nil,
		payload: String? = nil
	) {
		self.cmd = cmd
		self.tabID = tabID
		self.frameID = frameID
		self.url = url
		self.msg = msg
		self.payload = payload
	}

	private enum CodingKeys: String, CodingKey {
		case cmd
		case tabID = "tabId"
		case frameID = "frameId"
		case url
		case msg
		case payload
	}
}

// MARK: - Wire payload bodies

private struct ClientKeyExchangeBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case tid = "TID"
		case msg = "MSG"
		case a = "A"
		case ver = "VER"
		case proto = "PROTO"
	}

	internal let tid: String
	internal let msg: UInt8
	internal let a: String
	internal let ver: String
	internal let proto: [UInt8]
}

private struct ClientVerificationBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case tid = "TID"
		case msg = "MSG"
		case m = "M"
	}

	internal let tid: String
	internal let msg: UInt8
	internal let m: String
}

private struct SecureEnvelopeBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case qid = "QID"
		case smsg = "SMSG"
	}

	internal let qid: String
	internal let smsg: SecureMessagePayload
}

private struct SecureMessagePayload: Encodable {
	private enum CodingKeys: String, CodingKey {
		case tid = "TID"
		case sdata = "SDATA"
	}

	internal let tid: String
	internal let sdata: String
}

private struct GhostSearchURLBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case act = "ACT"
		case url = "URL"
	}

	internal let act: Int8
	internal let url: String
}

private struct SearchLoginBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case act = "ACT"
		case url = "URL"
		case usr = "USR"
	}

	internal let act: Int8
	internal let url: String
	internal let usr: String
}

private struct OneTimeCodesBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case act = "ACT"
		case kind = "TYPE"
		case frameURLs = "frameURLs"
	}

	internal let act: Int8
	internal let kind: String
	internal let frameURLs: [String]
}

private struct MaybeAddAccountBody: Encodable {
	private enum CodingKeys: String, CodingKey {
		case act = "ACT"
		case url = "URL"
		case usr = "USR"
		case pwd = "PWD"
		case newURL = "NURL"
		case newUSR = "NUSR"
		case newPWD = "NPWD"
	}

	internal let act: Int8
	internal let url: String
	internal let usr: String
	internal let pwd: String
	internal let newURL: String
	internal let newUSR: String
	internal let newPWD: String
}

// MARK: - HelperMessages

/// Builders for every request understood by `PasswordManagerBrowserExtensionHelper`.
public enum HelperMessages {
	public static func getCapabilities() -> HelperRequest {
		HelperRequest(cmd: HelperCommand.getCapabilities.rawValue)
	}

	/// Handshake `m0`: send client public key `A` and request the server hello.
	public static func requestChallenge(
		session: SRPSession,
		browser: String
	) throws -> HelperRequest {
		let pake: ClientKeyExchangeBody = .init(
			tid: session.username,
			msg: HandshakeMessageType.clientKeyExchange.rawValue,
			a: session.encode(PasswordsCrypto.toBytesBE(session.clientPublic), prefix: true),
			ver: HelperProtocol.version,
			proto: [SecretSessionVersion.srpWithRFCVerification.rawValue]
		)
		return HelperRequest(
			cmd: HelperCommand.handshake.rawValue,
			msg: HandshakeBody(
				qid: "m0",
				pake: try base64JSON(pake),
				browser: browser
			)
		)
	}

	/// Handshake `m2`: prove knowledge of the PIN.
	public static func verifyChallenge(
		session: SRPSession,
		m: Data,
		browser: String
	) throws -> HelperRequest {
		let pake: ClientVerificationBody = .init(
			tid: session.username,
			msg: HandshakeMessageType.clientVerification.rawValue,
			m: session.encode(m, prefix: false)
		)
		return HelperRequest(
			cmd: HelperCommand.handshake.rawValue,
			msg: HandshakeBody(
				qid: "m2",
				pake: try base64JSON(pake),
				browser: browser
			)
		)
	}

	public static func loginNames(
		session: SRPSession,
		url: String
	) throws -> HelperRequest {
		let body: GhostSearchURLBody = .init(
			act: HelperAction.ghostSearch.rawValue,
			url: url
		)
		return HelperRequest(
			cmd: HelperCommand.getLoginNamesForURL.rawValue,
			tabID: 1,
			frameID: 1,
			url: url,
			payload: try securePayload(session: session, qid: "CmdGetLoginNames4URL", body: body)
		)
	}

	public static func password(
		session: SRPSession,
		url: String,
		loginName: String
	) throws -> HelperRequest {
		let body: SearchLoginBody = .init(
			act: HelperAction.search.rawValue,
			url: url,
			usr: loginName
		)
		return HelperRequest(
			cmd: HelperCommand.getPasswordForLoginName.rawValue,
			tabID: 0,
			frameID: 0,
			url: url,
			payload: try securePayload(session: session, qid: "CmdGetPassword4LoginName", body: body)
		)
	}

	public static func listOneTimeCodes(
		session: SRPSession,
		url: String
	) throws -> HelperRequest {
		let body: OneTimeCodesBody = .init(
			act: HelperAction.ghostSearch.rawValue,
			kind: "oneTimeCodes",
			frameURLs: [url]
		)
		return HelperRequest(
			cmd: HelperCommand.getOneTimeCodes.rawValue,
			tabID: 0,
			frameID: 0,
			payload: try securePayload(session: session, qid: "CmdDidFillOneTimeCode", body: body)
		)
	}

	public static func getOneTimeCode(
		session: SRPSession,
		url: String
	) throws -> HelperRequest {
		let body: OneTimeCodesBody = .init(
			act: HelperAction.search.rawValue,
			kind: "oneTimeCodes",
			frameURLs: [url]
		)
		return HelperRequest(
			cmd: HelperCommand.didFillOneTimeCode.rawValue,
			tabID: 0,
			frameID: 0,
			payload: try securePayload(session: session, qid: "CmdDidFillOneTimeCode", body: body)
		)
	}

	public static func newAccount(
		session: SRPSession,
		url: String,
		loginName: String,
		password: String
	) throws -> HelperRequest {
		let body: MaybeAddAccountBody = .init(
			act: HelperAction.maybeAdd.rawValue,
			url: "",
			usr: "",
			pwd: "",
			newURL: url,
			newUSR: loginName,
			newPWD: password
		)
		return HelperRequest(
			cmd: HelperCommand.newAccountForURL.rawValue,
			tabID: 0,
			frameID: 0,
			payload: try securePayload(session: session, qid: "CmdNewAccount4URL", body: body)
		)
	}

	private static func base64JSON<T: Encodable>(_ value: T) throws -> String {
		let data: Data = try JSONEncoder().encode(value)
		return data.base64EncodedString()
	}

	private static func securePayload<T: Encodable>(
		session: SRPSession,
		qid: String,
		body: T
	) throws -> String {
		let sealed: Data = try session.seal(body)
		let envelope: SecureEnvelopeBody = .init(
			qid: qid,
			smsg: SecureMessagePayload(
				tid: session.username,
				sdata: session.encode(sealed, prefix: true)
			)
		)
		let data: Data = try JSONEncoder().encode(envelope)
		guard let text = String(data: data, encoding: .utf8) else {
			throw PasswordsError.protocol("failed to encode secure envelope as UTF-8")
		}
		return text
	}
}

// MARK: - Responses

public struct HelperOperatingSystem: Sendable, Equatable, Codable {
	public let name: String?
	public let majorVersion: Int64?
	public let minorVersion: Int64?

	public init(
		name: String? = nil,
		majorVersion: Int64? = nil,
		minorVersion: Int64? = nil
	) {
		self.name = name
		self.majorVersion = majorVersion
		self.minorVersion = minorVersion
	}
}

public struct HelperCapabilities: Sendable, Equatable, Codable {
	public let canFillOneTimeCodes: Bool?
	public let scanForOTPURI: Bool?
	public let shouldUseBase64: Bool?
	public let operatingSystem: HelperOperatingSystem?

	public init(
		canFillOneTimeCodes: Bool? = nil,
		scanForOTPURI: Bool? = nil,
		shouldUseBase64: Bool? = nil,
		operatingSystem: HelperOperatingSystem? = nil
	) {
		self.canFillOneTimeCodes = canFillOneTimeCodes
		self.scanForOTPURI = scanForOTPURI
		self.shouldUseBase64 = shouldUseBase64
		self.operatingSystem = operatingSystem
	}
}

public struct SecureMessageBody: Sendable, Equatable {
	public let tid: String
	public let sdata: String

	public init(tid: String, sdata: String) {
		self.tid = tid
		self.sdata = sdata
	}
}

public struct ServerPAKE: Sendable, Equatable, Decodable {
	public let tid: String
	/// macOS sends a number; iCloud for Windows sends a string.
	public let msg: JSONValue
	public let errCode: Int64?
	public let proto: Int64?
	public let version: String?
	public let serverPublic: String?
	public let salt: String?
	public let hamk: String?

	public init(
		tid: String,
		msg: JSONValue,
		errCode: Int64? = nil,
		proto: Int64? = nil,
		version: String? = nil,
		serverPublic: String? = nil,
		salt: String? = nil,
		hamk: String? = nil
	) {
		self.tid = tid
		self.msg = msg
		self.errCode = errCode
		self.proto = proto
		self.version = version
		self.serverPublic = serverPublic
		self.salt = salt
		self.hamk = hamk
	}

	private enum CodingKeys: String, CodingKey {
		case tid = "TID"
		case msg = "MSG"
		case errCode = "ErrCode"
		case proto = "PROTO"
		case version = "VER"
		case serverPublic = "B"
		case salt = "s"
		case hamk = "HAMK"
	}

	public func isStage(_ expected: HandshakeMessageType) -> Bool {
		let target: Int64 = Int64(expected.rawValue)
		switch msg {
		case let .int(number):
			return number == target
		case let .double(number):
			return Int64(exactly: number) == target
		case let .string(text):
			return Int64(text.trimmingCharacters(in: .whitespacesAndNewlines)) == target
		default:
			return false
		}
	}
}

public struct HelperResponse: Sendable, Equatable, Decodable {
	public let cmd: Int64?
	public let payload: JSONValue?
	public let msg: JSONValue?
	public let error: String?
	public let capabilities: HelperCapabilities?

	public init(
		cmd: Int64? = nil,
		payload: JSONValue? = nil,
		msg: JSONValue? = nil,
		error: String? = nil,
		capabilities: HelperCapabilities? = nil
	) {
		self.cmd = cmd
		self.payload = payload
		self.msg = msg
		self.error = error
		self.capabilities = capabilities
	}

	/// Parse the handshake PAKE body from `payload` or `msg`.
	public func handshake() throws -> ServerPAKE {
		guard let container = payload ?? msg else {
			throw PasswordsError.protocol("handshake reply has no payload")
		}
		let object: [String: JSONValue] = try Self.asObject(container)
		guard let pakeText = object["PAKE"]?.stringValue else {
			throw PasswordsError.protocol("handshake reply has no PAKE field")
		}
		guard let decoded = Data(base64Encoded: pakeText) else {
			throw PasswordsError.protocol("PAKE field is not valid base64")
		}
		do {
			return try JSONDecoder().decode(ServerPAKE.self, from: decoded)
		} catch {
			throw PasswordsError.protocol("malformed PAKE body: \(error)")
		}
	}

	/// Parse the `SMSG` block carrying an encrypted payload.
	public func secureMessage() throws -> SecureMessageBody {
		guard let payload else {
			throw PasswordsError.protocol("reply has no payload")
		}
		let payloadObject: [String: JSONValue] = try Self.asObject(payload)
		guard let smsgValue = payloadObject["SMSG"] else {
			throw PasswordsError.protocol("reply has no SMSG field")
		}
		let smsgObject: [String: JSONValue] = try Self.asObject(smsgValue)

		guard let tid = smsgObject["TID"]?.stringValue else {
			throw PasswordsError.protocol("SMSG has no TID field")
		}
		guard let sdata = smsgObject["SDATA"]?.stringValue else {
			throw PasswordsError.protocol("SMSG has no SDATA field")
		}
		return SecureMessageBody(tid: tid, sdata: sdata)
	}

	private static func asObject(_ value: JSONValue) throws -> [String: JSONValue] {
		switch value {
		case let .object(map):
			return map

		case let .string(text):
			let parsed: JSONValue
			do {
				parsed = try JSONDecoder().decode(JSONValue.self, from: Data(text.utf8))
			} catch {
				throw PasswordsError.protocol("malformed JSON: \(error)")
			}
			guard case let .object(map) = parsed else {
				throw PasswordsError.protocol("embedded JSON is not an object")
			}
			return map

		default:
			throw PasswordsError.protocol("expected a JSON object")
		}
	}
}
