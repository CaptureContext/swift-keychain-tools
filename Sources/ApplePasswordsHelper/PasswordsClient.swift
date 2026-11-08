import Darwin
import Foundation

// MARK: - PasswordsTransport

/// Request/response transport over the relay service's Unix domain socket.
public struct PasswordsTransport: Sendable, Equatable {
	/// Default client timeout (40s), slightly longer than the relay service's 30s helper timeout.
	public static let defaultTimeout: Duration = .seconds(40)

	public let socketURL: URL
	public let timeout: Duration

	public init(
		socketURL: URL,
		timeout: Duration = defaultTimeout
	) {
		self.socketURL = socketURL
		self.timeout = timeout
	}

	/// `true` if a listener is accepting connections on `socketURL`.
	public var isListening: Bool {
		guard let fd = try? Self.connectUnixSocket(path: socketURL.path, timeout: .milliseconds(250)) else {
			return false
		}
		Darwin.close(fd)
		return true
	}

	public func send(_ request: HelperRequest) throws -> HelperResponse {
		try PasswordsPaths.validateSocketPath(socketURL)

		let fd: Int32 = try Self.connectUnixSocket(path: socketURL.path, timeout: timeout)
		defer { Darwin.close(fd) }

		let body: Data = try JSONEncoder().encode(request)
		do {
			try NativeMessagingFrame.write(to: fd, body: body)
		} catch let error as PasswordsError {
			if case .io(_, "timed out") = error {
				throw PasswordsError.timeout(timeout)
			}
			throw error
		}

		let replyData: Data?
		do {
			replyData = try NativeMessagingFrame.read(from: fd)
		} catch let error as PasswordsError {
			if case .io(_, "timed out") = error {
				throw PasswordsError.timeout(timeout)
			}
			throw error
		}

		guard let replyData else {
			throw PasswordsError.protocol("the service closed the connection without replying")
		}

		let response: HelperResponse
		do {
			response = try JSONDecoder().decode(HelperResponse.self, from: replyData)
		} catch {
			throw PasswordsError.protocol("malformed JSON: \(error)")
		}

		if let errorMessage = response.error {
			switch errorMessage {
			case "timeout":
				throw PasswordsError.timeout(timeout)
			case "helper-exited":
				throw PasswordsError.helperExited
			default:
				throw PasswordsError.protocol(errorMessage)
			}
		}
		return response
	}

	internal static func connectUnixSocket(path: String, timeout: Duration) throws -> Int32 {
		let fd: Int32 = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
		guard fd >= 0 else {
			throw PasswordsError.io(
				context: "could not create Unix socket",
				reason: String(cString: strerror(errno))
			)
		}

		var noSigPipe: Int32 = 1
		_ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

		var address: sockaddr_un = .init()
		address.sun_family = sa_family_t(AF_UNIX)
		let pathBytes: [CChar] = path.utf8CString.map { $0 }
		let maxBytes: Int = MemoryLayout.size(ofValue: address.sun_path)
		guard pathBytes.count <= maxBytes else {
			Darwin.close(fd)
			throw PasswordsError.socketPathTooLong(
				path: path,
				length: path.utf8.count,
				limit: PasswordsPaths.maxSocketPathLength
			)
		}
		withUnsafeMutablePointer(to: &address.sun_path) { sunPathPointer in
			sunPathPointer.withMemoryRebound(to: CChar.self, capacity: maxBytes) { dest in
				for index in 0..<pathBytes.count {
					dest[index] = pathBytes[index]
				}
			}
		}

		let connectResult: Int32 = withUnsafePointer(to: &address) { pointer in
			pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockAddrPointer in
				Darwin.connect(fd, sockAddrPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
			}
		}
		guard connectResult == 0 else {
			let reason: String = String(cString: strerror(errno))
			Darwin.close(fd)
			throw PasswordsError.serviceUnavailable(path: path, reason: reason)
		}

		var timeval: timeval = Self.makeTimeval(from: timeout)
		_ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeval, socklen_t(MemoryLayout<Darwin.timeval>.size))
		_ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeval, socklen_t(MemoryLayout<Darwin.timeval>.size))
		return fd
	}

	private static func makeTimeval(from duration: Duration) -> timeval {
		let components = duration.components
		let seconds: Int64 = max(0, components.seconds)
		let microseconds: Int32 = Int32(max(0, components.attoseconds / 1_000_000_000_000))
		return Darwin.timeval(tv_sec: __darwin_time_t(seconds), tv_usec: microseconds)
	}
}

// MARK: - CapabilitiesReply

public struct CapabilitiesReply: Sendable, Equatable {
	public let capabilities: HelperCapabilities
	public let raw: JSONValue

	public init(
		capabilities: HelperCapabilities,
		raw: JSONValue
	) {
		self.capabilities = capabilities
		self.raw = raw
	}
}

// MARK: - PasswordsClient

/// High-level client for Apple Passwords over the relay service socket.
public struct PasswordsClient: Sendable {
	public let transport: PasswordsTransport
	public let paths: PasswordsPaths
	public private(set) var config: PasswordsConfig
	public private(set) var session: SRPSession?

	public init(
		transport: PasswordsTransport,
		paths: PasswordsPaths,
		config: PasswordsConfig,
		session: SRPSession?
	) {
		self.transport = transport
		self.paths = paths
		self.config = config
		self.session = session
	}

	/// Load stored state and prepare to communicate with the relay service.
	public static func open(
		paths: PasswordsPaths,
		timeout: Duration = PasswordsTransport.defaultTimeout
	) throws -> Self {
		let config: PasswordsConfig = try PasswordsConfig.load(from: paths.configURL)
		let session: SRPSession? = try config.restoreSession()
		let transport: PasswordsTransport = .init(
			socketURL: paths.socket,
			timeout: timeout
		)
		return Self(
			transport: transport,
			paths: paths,
			config: config,
			session: session
		)
	}

	public var isAuthenticated: Bool {
		session?.hasSharedKey ?? false
	}

	/// Query helper capabilities. Works without an authenticated session.
	public func capabilities() throws -> CapabilitiesReply {
		let response: HelperResponse = try transport.send(HelperMessages.getCapabilities())

		let raw: JSONValue
		if let payload = response.payload {
			raw = payload
		} else if let caps = response.capabilities,
			let data = try? JSONEncoder().encode(caps),
			let decoded = try? JSONDecoder().decode(JSONValue.self, from: data)
		{
			raw = decoded
		} else {
			raw = .null
		}

		let capabilities: HelperCapabilities
		if let direct = response.capabilities {
			capabilities = direct
		} else if let payload = response.payload {
			let source: JSONValue = payload["capabilities"] ?? payload
			if
				let data = try? JSONEncoder().encode(source),
				let parsed = try? JSONDecoder().decode(HelperCapabilities.self, from: data)
			{
				capabilities = parsed
			} else {
				capabilities = HelperCapabilities()
			}
		} else {
			capabilities = HelperCapabilities()
		}

		return CapabilitiesReply(capabilities: capabilities, raw: raw)
	}

	/// Start an SRP-6a handshake: send `A`, receive `B` and `s`. macOS displays the six-digit PIN.
	public mutating func beginAuth() throws {
		let encoding: SRPEncoding = session?.encoding ?? .base64
		var newSession: SRPSession = .init(encoding: encoding)
		let request: HelperRequest = try HelperMessages.requestChallenge(
			session: newSession,
			browser: config.effectiveBrowser
		)
		let response: HelperResponse = try transport.send(request)
		let hello: ServerPAKE = try response.handshake()

		try checkIdentity(hello, session: newSession, stage: "hello")
		if let code = hello.errCode, code != 0 {
			throw PasswordsError.protocol("server hello reported error code \(code)")
		}
		guard hello.isStage(.serverKeyExchange) else {
			throw PasswordsError.protocol("server hello is not a key exchange message")
		}
		guard hello.proto == 1 else {
			throw PasswordsError.protocol("server hello requested unsupported secret-session protocol \(String(describing: hello.proto))")
		}
		if let version = hello.version, version != HelperProtocol.version {
			throw PasswordsError.protocol("server hello requested unsupported protocol version \(version)")
		}

		guard let serverPublicText = hello.serverPublic else {
			throw PasswordsError.protocol("server hello has no public key")
		}
		guard let saltText = hello.salt else {
			throw PasswordsError.protocol("server hello has no salt")
		}

		let serverPublic: BigUInt = PasswordsCrypto.fromBytesBE(try newSession.decode(serverPublicText))
		let salt: BigUInt = PasswordsCrypto.fromBytesBE(try newSession.decode(saltText))
		try newSession.setServerHello(serverPublic: serverPublic, salt: salt)
		session = newSession
	}

	/// Snapshot the in-progress handshake so another process can complete it.
	public func pendingAuth() throws -> PendingAuth {
		guard let session else { throw PasswordsError.noSession }
		return try PendingAuth.capture(from: session)
	}

	/// Adopt a handshake previously restored from `PendingAuth`.
	public mutating func adoptSession(_ session: SRPSession) {
		self.session = session
	}

	/// Complete the handshake with the PIN macOS displayed and persist the session key.
	public mutating func completeAuth(pin: String) throws {
		guard var activeSession = session else {
			throw PasswordsError.other("no handshake in progress; call beginAuth() first")
		}

		_ = try activeSession.deriveSharedKey(pin: pin)
		let m: Data = try activeSession.computeM()
		let request: HelperRequest = try HelperMessages.verifyChallenge(
			session: activeSession,
			m: m,
			browser: config.effectiveBrowser
		)
		let response: HelperResponse = try transport.send(request)
		let verification: ServerPAKE = try response.handshake()

		try checkIdentity(verification, session: activeSession, stage: "verification")
		switch verification.errCode {
		case nil, 0:
			break
		case 1:
			throw PasswordsError.incorrectPin
		case let .some(code):
			throw PasswordsError.protocol("server verification reported error code \(code)")
		}
		guard verification.isStage(.serverVerification) else {
			throw PasswordsError.protocol("server reply is not a verification message")
		}

		guard let hamkText = verification.hamk else {
			throw PasswordsError.protocol("server verification has no HAMK")
		}
		let hamk: Data = try activeSession.decode(hamkText)
		let expected: Data = try activeSession.computeHAMK(m: m)
		let matches: Bool = PasswordsCrypto.constantTimeEqual(
			PasswordsCrypto.trimLeadingZeros(hamk),
			PasswordsCrypto.trimLeadingZeros(expected)
		)
		guard matches else {
			throw PasswordsError.protocol("server proof (HAMK) did not match; the session may be under attack")
		}

		session = activeSession
		try config.setSession(activeSession)
		try config.save(to: paths.configURL)
	}

	/// Forget the stored session key and delete any pending handshake file.
	public mutating func logout() throws {
		session = nil
		config.clearSession()
		try config.save(to: paths.configURL)
		try PrivateFileIO.removeIfPresent(at: paths.pendingAuthURL)
	}

	/// Usernames and sites known for `url`. Never returns secrets.
	public func loginNames(for url: String) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		return try secureRequest(HelperMessages.loginNames(session: activeSession, url: url))
	}

	/// Fetch password for `url` and optional `loginName`.
	public func password(for url: String, loginName: String? = nil) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		return try secureRequest(
			HelperMessages.password(
				session: activeSession,
				url: url,
				loginName: loginName ?? ""
			)
		)
	}

	/// List one-time-code items for `url` without revealing codes.
	public func listOneTimeCodes(for url: String) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		return try secureRequest(
			HelperMessages.listOneTimeCodes(
				session: activeSession,
				url: Self.otpURL(for: url)
			)
		)
	}

	/// Fetch the current one-time code for `url`.
	public func oneTimeCode(for url: String) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		return try secureRequest(
			HelperMessages.getOneTimeCode(
				session: activeSession,
				url: Self.otpURL(for: url)
			)
		)
	}

	/// Save a new login account.
	public func saveAccount(
		url: String,
		loginName: String,
		password: String
	) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		let payload: DecryptedPayload = try secureRequest(
			HelperMessages.newAccount(
				session: activeSession,
				url: url,
				loginName: loginName,
				password: password
			)
		)
		try payload.ensureSuccess()
		return payload
	}

	internal static func otpURL(for url: String) -> String {
		url.contains("://") ? url : "http://\(url)"
	}

	private func authenticatedSession() throws -> SRPSession {
		guard let session, session.hasSharedKey else {
			throw PasswordsError.noSession
		}
		return session
	}

	private func secureRequest(_ request: HelperRequest) throws -> DecryptedPayload {
		let activeSession: SRPSession = try authenticatedSession()
		let response: HelperResponse = try transport.send(request)
		let smsg: SecureMessageBody = try response.secureMessage()
		guard smsg.tid == activeSession.username else {
			throw PasswordsError.protocol("reply was addressed to a different session")
		}
		let sealed: Data = try activeSession.decode(smsg.sdata)
		let plaintext: Data = try activeSession.open(sealed)
		return try DecryptedPayload.parse(plaintext)
	}

	private func checkIdentity(
		_ pake: ServerPAKE,
		session: SRPSession,
		stage: String
	) throws {
		guard pake.tid == session.username else {
			throw PasswordsError.protocol("server \(stage) was addressed to a different session")
		}
	}
}
