import Darwin
import Foundation

// MARK: - PasswordsPaths

/// Filesystem layout for `ApplePasswordsHelper` persisted state and relay socket.
public struct PasswordsPaths: Sendable, Equatable {
	public static let homeEnv: String = "APWH_HOME"
	public static let socketEnv: String = "APWH_SOCKET"
	/// Maximum byte length of `sockaddr_un.sun_path` on macOS excluding the NUL terminator.
	public static let maxSocketPathLength: Int = 103

	public var home: URL
	public var socket: URL

	public init(home: URL, socket: URL) {
		self.home = home
		self.socket = socket
	}

	public init(home: URL) {
		self.init(
			home: home,
			socket: home.appendingPathComponent("service.sock")
		)
	}

	/// Resolve from `APWH_HOME` (or `~/.apwh`) and `APWH_SOCKET` (or `<home>/service.sock`).
	public static func fromEnvironment(
		environment: [String: String] = ProcessInfo.processInfo.environment
	) throws -> Self {
		let home: URL
		if let customHome = environment[homeEnv], !customHome.isEmpty {
			home = URL(fileURLWithPath: customHome)
		} else if let userHome = environment["HOME"], !userHome.isEmpty {
			home = URL(fileURLWithPath: userHome).appendingPathComponent(".apwh")
		} else {
			throw PasswordsError.other("neither $APWH_HOME nor $HOME is set")
		}

		let socket: URL
		if let customSocket = environment[socketEnv], !customSocket.isEmpty {
			socket = URL(fileURLWithPath: customSocket)
		} else {
			socket = home.appendingPathComponent("service.sock")
		}
		return Self(home: home, socket: socket)
	}

	public var configURL: URL { home.appendingPathComponent("config.json") }
	public var pendingAuthURL: URL { home.appendingPathComponent("pending-auth.json") }
	public var logDirectoryURL: URL { home.appendingPathComponent("logs") }
	public var serviceLogURL: URL { logDirectoryURL.appendingPathComponent("service.log") }

	public func withSocket(_ socket: URL) -> Self {
		Self(home: home, socket: socket)
	}

	/// Create the state directory with `0700` owner-only permissions.
	public func ensureHome() throws {
		try PrivateFileIO.ensurePrivateDirectory(home)
	}

	/// Validate that a Unix socket path fits in `sockaddr_un.sun_path`.
	public static func validateSocketPath(_ url: URL) throws {
		let length: Int = url.path.utf8.count
		guard length <= maxSocketPathLength else {
			throw PasswordsError.socketPathTooLong(
				path: url.path,
				length: length,
				limit: maxSocketPathLength
			)
		}
	}
}

// MARK: - StoredSession

public struct StoredSession: Sendable, Equatable, Codable {
	public let username: String
	public let sharedKey: String
	public let encoding: SRPEncoding

	public init(
		username: String,
		sharedKey: String,
		encoding: SRPEncoding = .base64
	) {
		self.username = username
		self.sharedKey = sharedKey
		self.encoding = encoding
	}

	private enum CodingKeys: String, CodingKey {
		case username
		case sharedKey = "shared_key"
		case encoding
	}

	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		self.username = try container.decode(String.self, forKey: .username)
		self.sharedKey = try container.decode(String.self, forKey: .sharedKey)
		self.encoding = try container.decodeIfPresent(SRPEncoding.self, forKey: .encoding) ?? .base64
	}
}

// MARK: - PasswordsConfig

/// Persisted configuration and optional authenticated session.
public struct PasswordsConfig: Sendable, Equatable, Codable {
	public var browser: String?
	public var session: StoredSession?

	public init(
		browser: String? = nil,
		session: StoredSession? = nil
	) {
		self.browser = browser
		self.session = session
	}

	public var effectiveBrowser: String {
		browser ?? HelperProtocol.defaultBrowserName
	}

	/// Load config from `url`, returning defaults if the file does not exist.
	public static func load(from url: URL) throws -> Self {
		guard FileManager.default.fileExists(atPath: url.path) else {
			return Self()
		}
		let data: Data
		do {
			data = try Data(contentsOf: url)
		} catch {
			throw PasswordsError.io(context: "could not read \(url.path)", reason: error.localizedDescription)
		}
		do {
			return try JSONDecoder().decode(Self.self, from: data)
		} catch {
			throw PasswordsError.other("\(url.path) is not valid config: \(error)")
		}
	}

	public func save(to url: URL) throws {
		let encoder: JSONEncoder = .init()
		encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
		var data: Data = try encoder.encode(self)
		data.append(0x0a)
		try PrivateFileIO.writePrivate(to: url, data: data)
	}

	/// Rebuild an authenticated `SRPSession` from stored credentials.
	public func restoreSession() throws -> SRPSession? {
		guard let stored = session else { return nil }
		guard let keyData = Data(base64Encoded: stored.sharedKey) else {
			throw PasswordsError.other("stored session shared key is not valid base64")
		}
		return SRPSession(
			encoding: stored.encoding,
			username: stored.username,
			sharedKey: PasswordsCrypto.fromBytesBE(keyData)
		)
	}

	public mutating func setSession(_ session: SRPSession) throws {
		guard let key = session.sharedKey else {
			throw PasswordsError.noSession
		}
		self.session = StoredSession(
			username: session.username,
			sharedKey: PasswordsCrypto.toBytesBE(key).base64EncodedString(),
			encoding: session.encoding
		)
	}

	public mutating func clearSession() {
		self.session = nil
	}
}

// MARK: - PendingAuth

/// A handshake started but not yet confirmed with a PIN, persisted with `0600` permissions.
public struct PendingAuth: Sendable, Equatable, Codable {
	public let username: String
	public let clientPrivate: String
	public let serverPublic: String
	public let salt: String
	public let encoding: SRPEncoding

	public init(
		username: String,
		clientPrivate: String,
		serverPublic: String,
		salt: String,
		encoding: SRPEncoding = .base64
	) {
		self.username = username
		self.clientPrivate = clientPrivate
		self.serverPublic = serverPublic
		self.salt = salt
		self.encoding = encoding
	}

	private enum CodingKeys: String, CodingKey {
		case username
		case clientPrivate = "client_private"
		case serverPublic = "server_public"
		case salt
		case encoding
	}

	public init(from decoder: any Decoder) throws {
		let container = try decoder.container(keyedBy: CodingKeys.self)
		self.username = try container.decode(String.self, forKey: .username)
		self.clientPrivate = try container.decode(String.self, forKey: .clientPrivate)
		self.serverPublic = try container.decode(String.self, forKey: .serverPublic)
		self.salt = try container.decode(String.self, forKey: .salt)
		self.encoding = try container.decodeIfPresent(SRPEncoding.self, forKey: .encoding) ?? .base64
	}

	public static func capture(from session: SRPSession) throws -> Self {
		guard let serverPublic = session.serverPublic else {
			throw PasswordsError.crypto("handshake state is missing the server public key")
		}
		guard let salt = session.salt else {
			throw PasswordsError.crypto("handshake state is missing the salt")
		}
		return Self(
			username: session.username,
			clientPrivate: PasswordsCrypto.toBytesBE(session.clientPrivate).base64EncodedString(),
			serverPublic: PasswordsCrypto.toBytesBE(serverPublic).base64EncodedString(),
			salt: PasswordsCrypto.toBytesBE(salt).base64EncodedString(),
			encoding: session.encoding
		)
	}

	public func restore() throws -> SRPSession {
		guard let privData = Data(base64Encoded: clientPrivate) else {
			throw PasswordsError.other("stored client private key is not valid base64")
		}
		guard let pubData = Data(base64Encoded: serverPublic) else {
			throw PasswordsError.other("stored server public key is not valid base64")
		}
		guard let saltData = Data(base64Encoded: salt) else {
			throw PasswordsError.other("stored salt is not valid base64")
		}
		return SRPSession(
			encoding: encoding,
			username: username,
			clientPrivate: PasswordsCrypto.fromBytesBE(privData),
			serverPublic: PasswordsCrypto.fromBytesBE(pubData),
			salt: PasswordsCrypto.fromBytesBE(saltData)
		)
	}

	public static func load(from url: URL) throws -> Self {
		guard FileManager.default.fileExists(atPath: url.path) else {
			throw PasswordsError.other("no pending handshake at \(url.path)")
		}
		let data: Data
		do {
			data = try Data(contentsOf: url)
		} catch {
			throw PasswordsError.io(context: "could not read \(url.path)", reason: error.localizedDescription)
		}
		do {
			return try JSONDecoder().decode(Self.self, from: data)
		} catch {
			throw PasswordsError.other("\(url.path) is not a valid pending handshake: \(error)")
		}
	}

	public func save(to url: URL) throws {
		let encoder: JSONEncoder = .init()
		encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
		var data: Data = try encoder.encode(self)
		data.append(0x0a)
		try PrivateFileIO.writePrivate(to: url, data: data)
	}
}

// MARK: - PrivateFileIO

public enum PrivateFileIO {
	public static let directoryMode: mode_t = 0o700
	public static let fileMode: mode_t = 0o600

	public static func removeIfPresent(at url: URL) throws {
		guard FileManager.default.fileExists(atPath: url.path) else { return }
		do {
			try FileManager.default.removeItem(at: url)
		} catch {
			throw PasswordsError.io(context: "could not remove \(url.path)", reason: error.localizedDescription)
		}
	}

	public static func ensurePrivateDirectory(_ url: URL) throws {
		do {
			try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
			try FileManager.default.setAttributes(
				[.posixPermissions: Int(directoryMode)],
				ofItemAtPath: url.path
			)
		} catch {
			throw PasswordsError.io(context: "could not create \(url.path)", reason: error.localizedDescription)
		}
	}

	/// Atomically write `data` to `url` with `0600` owner-only permissions.
	public static func writePrivate(to url: URL, data: Data) throws {
		let parent: URL = url.deletingLastPathComponent()
		try ensurePrivateDirectory(parent)

		let tempURL: URL = parent.appendingPathComponent(".\(url.lastPathComponent).tmp.\(getpid()).\(UUID().uuidString)")
		let fd: Int32 = Darwin.open(
			tempURL.path,
			O_WRONLY | O_CREAT | O_TRUNC,
			fileMode
		)
		guard fd >= 0 else {
			throw PasswordsError.io(
				context: "could not create \(tempURL.path)",
				reason: String(cString: strerror(errno))
			)
		}

		do {
			try NativeMessagingFrame.writeAll(to: fd, data: data)
			if Darwin.fsync(fd) != 0 {
				let err: Int32 = errno
				Darwin.close(fd)
				_ = Darwin.unlink(tempURL.path)
				throw PasswordsError.io(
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
			throw PasswordsError.io(
				context: "could not update \(url.path)",
				reason: String(cString: strerror(err))
			)
		}
	}
}
