import Darwin
import Foundation

// MARK: - ServiceConfig

public struct ServiceConfig: Sendable, Equatable {
	public static let defaultHelperTimeout: Duration = .seconds(30)

	public var paths: PasswordsPaths
	/// Optional override for the helper binary path; defaults to the native-messaging manifest's `path`.
	public var helperURL: URL?
	public var helperTimeout: Duration

	public init(
		paths: PasswordsPaths,
		helperURL: URL? = nil,
		helperTimeout: Duration = defaultHelperTimeout
	) {
		self.paths = paths
		self.helperURL = helperURL
		self.helperTimeout = helperTimeout
	}
}

// MARK: - HelperDiscovery

/// Helper manifest discovery, launch-constraint diagnostics, and startup probing.
public enum HelperDiscovery {
	public static let manifestPaths: [String] = [
		"/Library/Application Support/Mozilla/NativeMessagingHosts/com.apple.passwordmanager.json",
		"/Library/Google/Chrome/NativeMessagingHosts/com.apple.passwordmanager.json",
	]

	private static let startupGraceSeconds: TimeInterval = 0.4

	/// The first native-messaging manifest path present on this system.
	public static func manifestPath() -> String? {
		manifestPaths.first { FileManager.default.fileExists(atPath: $0) }
	}

	/// Read the helper executable path from a native-messaging manifest.
	public static func discoverHelper() throws -> URL {
		for path in manifestPaths {
			guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
				continue
			}
			let manifest: JSONValue
			do {
				manifest = try JSONDecoder().decode(JSONValue.self, from: data)
			} catch {
				throw PasswordsError.other("\(path) is not valid JSON: \(error)")
			}
			guard let helperPath = manifest["path"]?.stringValue else {
				throw PasswordsError.other("\(path) has no `path` field")
			}
			return URL(fileURLWithPath: helperPath)
		}
		throw PasswordsError.helperMissing
	}

	/// Inspect the helper's code signature via `codesign` for parent launch constraints.
	///
	/// Returns `nil` when `codesign` output cannot be classified.
	public static func hasParentLaunchConstraint(at helperURL: URL) -> Bool? {
		let process: Process = .init()
		process.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
		process.arguments = ["--display", "--verbose=4", helperURL.path]

		let stdoutPipe: Pipe = .init()
		let stderrPipe: Pipe = .init()
		process.standardOutput = stdoutPipe
		process.standardError = stderrPipe

		do {
			try process.run()
			process.waitUntilExit()
		} catch {
			return nil
		}

		let stderrText: String = String(decoding: stderrPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
		let stdoutText: String = String(decoding: stdoutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
		return parseParentConstraint(stderrText + stdoutText)
	}

	internal static func parseParentConstraint(_ codesignOutput: String) -> Bool? {
		if codesignOutput.contains("Has Parent Launch Constraints") {
			return true
		}
		if codesignOutput.contains("CodeDirectory") {
			return false
		}
		return nil
	}

	/// Probe whether the helper survives launch from the current process.
	public static func probeHelper(at helperURL: URL) throws {
		guard FileManager.default.fileExists(atPath: helperURL.path) else {
			throw PasswordsError.helperMissing
		}

		let process: Process = .init()
		process.executableURL = helperURL
		process.arguments = ["."]
		process.standardInput = Pipe()
		process.standardOutput = Pipe()
		process.standardError = FileHandle.nullDevice

		do {
			try process.run()
		} catch {
			throw PasswordsError.io(context: "could not launch \(helperURL.path)", reason: error.localizedDescription)
		}

		let deadline: Date = Date().addingTimeInterval(startupGraceSeconds)
		while Date() < deadline {
			if !process.isRunning {
				throw classifyEarlyExit(process: process)
			}
			Thread.sleep(forTimeInterval: 0.02)
		}

		if process.isRunning {
			process.terminate()
			process.waitUntilExit()
			return
		}
		throw classifyEarlyExit(process: process)
	}

	private static func classifyEarlyExit(process: Process) -> PasswordsError {
		if process.terminationReason == .uncaughtSignal {
			if process.terminationStatus == SIGKILL {
				return .helperBlockedByLaunchConstraint
			}
			return .helperDiedAtStartup("killed by signal \(process.terminationStatus)")
		}
		return .helperDiedAtStartup("exit status \(process.terminationStatus)")
	}
}

// MARK: - HelperBridge

/// Manages one live helper process and serializes native-messaging request/response pairs.
///
/// Unsolicited helper push messages are skipped so request/response pairs remain synchronized.
public final class HelperBridge: @unchecked Sendable {
	private final class FrameQueue: @unchecked Sendable {
		private let condition: NSCondition
		private var frames: [Data]
		private var closed: Bool

		internal init() {
			self.condition = .init()
			self.frames = []
			self.closed = false
		}

		internal func push(_ frame: Data) {
			condition.lock()
			frames.append(frame)
			condition.signal()
			condition.unlock()
		}

		internal func close() {
			condition.lock()
			closed = true
			condition.broadcast()
			condition.unlock()
		}

		internal func drainPending() -> [Data] {
			condition.lock()
			let drained: [Data] = frames
			frames.removeAll()
			condition.unlock()
			return drained
		}

		internal func pop(timeout: Duration) -> PopResult {
			let components = timeout.components
			let seconds: Double = Double(components.seconds) + Double(components.attoseconds) / 1e18
			let deadline: Date = Date().addingTimeInterval(max(0, seconds))

			condition.lock()
			defer { condition.unlock() }

			while frames.isEmpty {
				if closed {
					return .disconnected
				}
				if !condition.wait(until: deadline) {
					return frames.isEmpty ? .timeout : .frame(frames.removeFirst())
				}
			}
			return .frame(frames.removeFirst())
		}

		internal enum PopResult {
			case frame(Data)
			case timeout
			case disconnected
		}
	}

	private let process: Process
	private let stdinPipe: Pipe
	private let queue: FrameQueue
	private let ioLock: NSLock
	public let timeout: Duration

	public var processIdentifier: Int32 { process.processIdentifier }

	public init(helperURL: URL, timeout: Duration) throws {
		guard FileManager.default.fileExists(atPath: helperURL.path) else {
			throw PasswordsError.helperMissing
		}

		let process: Process = .init()
		process.executableURL = helperURL
		process.arguments = ["."]
		let stdinPipe: Pipe = .init()
		let stdoutPipe: Pipe = .init()
		process.standardInput = stdinPipe
		process.standardOutput = stdoutPipe

		do {
			try process.run()
		} catch {
			throw PasswordsError.io(context: "could not launch \(helperURL.path)", reason: error.localizedDescription)
		}

		let queue: FrameQueue = .init()
		let stdoutFD: Int32 = stdoutPipe.fileHandleForReading.fileDescriptor
		let readerThread: Thread = .init {
			while true {
				do {
					guard let frame = try NativeMessagingFrame.read(from: stdoutFD) else {
						queue.close()
						return
					}
					queue.push(frame)
				} catch {
					queue.close()
					return
				}
			}
		}
		readerThread.start()

		self.process = process
		self.stdinPipe = stdinPipe
		self.queue = queue
		self.ioLock = NSLock()
		self.timeout = timeout
	}

	deinit {
		stop()
	}

	public func stop() {
		if process.isRunning {
			process.terminate()
			process.waitUntilExit()
		}
		queue.close()
	}

	/// Send one framed JSON request and wait for the corresponding non-unsolicited reply.
	public func sendRaw(_ body: Data) throws -> Data {
		ioLock.lock()
		defer { ioLock.unlock() }

		// Discard anything queued while idle (pushes or late responses to timed-out requests).
		_ = queue.drainPending()

		let stdinFD: Int32 = stdinPipe.fileHandleForWriting.fileDescriptor
		try NativeMessagingFrame.write(to: stdinFD, body: body)

		while true {
			switch queue.pop(timeout: timeout) {
			case let .frame(frame):
				if Self.isUnsolicitedFrame(frame) {
					continue
				}
				return frame
			case .timeout:
				throw PasswordsError.timeout(timeout)
			case .disconnected:
				throw PasswordsError.helperExited
			}
		}
	}

	public static func isUnsolicitedFrame(_ frame: Data) -> Bool {
		guard
			let decoded = try? JSONDecoder().decode(JSONValue.self, from: frame),
			let code = decoded["cmd"]?.int64Value
		else {
			return false
		}
		return HelperCommand.isUnsolicited(code)
	}

	public static func describeFrame(_ frame: Data) -> String {
		if
			let decoded = try? JSONDecoder().decode(JSONValue.self, from: frame),
			let code = decoded["cmd"]?.int64Value
		{
			return "\(HelperCommand.describe(code)) (\(frame.count) bytes)"
		}
		return "unparseable frame (\(frame.count) bytes)"
	}
}

// MARK: - PasswordsRelayService

/// Unix-domain-socket relay that owns a single helper process and multiplexes clients onto it.
public final class PasswordsRelayService: @unchecked Sendable {
	public let config: ServiceConfig
	private let stateLock: NSLock
	private var listenerFD: Int32
	private var bridge: HelperBridge?
	private var stopped: Bool

	public init(config: ServiceConfig) {
		self.config = config
		self.stateLock = .init()
		self.listenerFD = -1
		self.bridge = nil
		self.stopped = false
	}

	deinit {
		stop()
	}

	/// Bind the socket, clear any stale session, probe and spawn the helper, and accept client frames.
	public func start() throws {
		let paths: PasswordsPaths = config.paths
		try PasswordsPaths.validateSocketPath(paths.socket)
		try paths.ensureHome()
		try Self.claimSocketPath(paths.socket)

		// Any previously stored SRP session died with the prior helper process.
		var stored: PasswordsConfig = try PasswordsConfig.load(from: paths.configURL)
		if stored.session != nil {
			stored.clearSession()
			try stored.save(to: paths.configURL)
		}
		try PrivateFileIO.removeIfPresent(at: paths.pendingAuthURL)

		let helperURL: URL
		if let explicit = config.helperURL {
			helperURL = explicit
		} else {
			helperURL = try HelperDiscovery.discoverHelper()
		}

		try HelperDiscovery.probeHelper(at: helperURL)
		let helperBridge: HelperBridge = try .init(
			helperURL: helperURL,
			timeout: config.helperTimeout
		)

		let fd: Int32 = try Self.bindUnixListener(at: paths.socket.path)
		stateLock.lock()
		self.bridge = helperBridge
		self.listenerFD = fd
		self.stopped = false
		stateLock.unlock()

		let acceptThread: Thread = .init { [weak self] in
			self?.acceptLoop(listenerFD: fd, helper: helperBridge)
		}
		acceptThread.start()
	}

	/// Stop accepting connections, terminate the helper process, and unlink the socket.
	public func stop() {
		stateLock.lock()
		if stopped {
			stateLock.unlock()
			return
		}
		stopped = true
		let fd: Int32 = listenerFD
		listenerFD = -1
		let activeBridge: HelperBridge? = bridge
		bridge = nil
		stateLock.unlock()

		if fd >= 0 {
			Darwin.shutdown(fd, SHUT_RDWR)
			Darwin.close(fd)
		}
		activeBridge?.stop()
		_ = Darwin.unlink(config.paths.socket.path)
	}

	internal static func claimSocketPath(_ socketURL: URL) throws {
		guard FileManager.default.fileExists(atPath: socketURL.path) else {
			return
		}
		if let fd = try? PasswordsTransport.connectUnixSocket(path: socketURL.path, timeout: .milliseconds(250)) {
			Darwin.close(fd)
			throw PasswordsError.serviceAlreadyRunning(path: socketURL.path)
		}
		try PrivateFileIO.removeIfPresent(at: socketURL)
	}

	private static func bindUnixListener(at path: String) throws -> Int32 {
		let fd: Int32 = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
		guard fd >= 0 else {
			throw PasswordsError.io(context: "could not create Unix socket", reason: String(cString: strerror(errno)))
		}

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

		let bindResult: Int32 = withUnsafePointer(to: &address) { pointer in
			pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockAddrPointer in
				Darwin.bind(fd, sockAddrPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
			}
		}
		guard bindResult == 0 else {
			let reason: String = String(cString: strerror(errno))
			Darwin.close(fd)
			throw PasswordsError.io(context: "could not bind \(path)", reason: reason)
		}

		if Darwin.chmod(path, PrivateFileIO.fileMode) != 0 {
			let reason: String = String(cString: strerror(errno))
			Darwin.close(fd)
			_ = Darwin.unlink(path)
			throw PasswordsError.io(context: "could not restrict permissions on \(path)", reason: reason)
		}

		guard Darwin.listen(fd, 16) == 0 else {
			let reason: String = String(cString: strerror(errno))
			Darwin.close(fd)
			_ = Darwin.unlink(path)
			throw PasswordsError.io(context: "could not listen on \(path)", reason: reason)
		}
		return fd
	}

	private func acceptLoop(listenerFD: Int32, helper: HelperBridge) {
		while true {
			var clientAddress: sockaddr_un = .init()
			var addressLength: socklen_t = socklen_t(MemoryLayout<sockaddr_un>.size)
			let clientFD: Int32 = withUnsafeMutablePointer(to: &clientAddress) { pointer in
				pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockAddrPointer in
					Darwin.accept(listenerFD, sockAddrPointer, &addressLength)
				}
			}
			if clientFD < 0 {
				stateLock.lock()
				let isStopped: Bool = stopped
				stateLock.unlock()
				if isStopped {
					return
				}
				continue
			}

			let clientThread: Thread = .init { [weak self] in
				self?.serveConnection(clientFD: clientFD, helper: helper)
			}
			clientThread.start()
		}
	}

	private func serveConnection(clientFD: Int32, helper: HelperBridge) {
		defer { Darwin.close(clientFD) }
		var noSigPipe: Int32 = 1
		_ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

		while true {
			let request: Data?
			do {
				request = try NativeMessagingFrame.read(from: clientFD)
			} catch {
				return
			}
			guard let request else { return }

			let reply: Data
			let fatal: Bool
			do {
				reply = try helper.sendRaw(request)
				fatal = false
			} catch PasswordsError.timeout {
				reply = Data(#"{"error":"timeout"}"#.utf8)
				fatal = false
			} catch PasswordsError.helperExited {
				reply = Data(#"{"error":"helper-exited"}"#.utf8)
				fatal = true
			} catch {
				let payload: [String: String] = ["error": error.localizedDescription]
				reply = (try? JSONEncoder().encode(payload)) ?? Data(#"{"error":"helper error"}"#.utf8)
				fatal = false
			}

			do {
				try NativeMessagingFrame.write(to: clientFD, body: reply)
			} catch {
				return
			}
			if fatal {
				stop()
				return
			}
		}
	}
}
