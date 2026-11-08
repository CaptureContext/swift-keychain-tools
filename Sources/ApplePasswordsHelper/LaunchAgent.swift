import Darwin
import Foundation

// MARK: - AgentStatus

/// State of the installed LaunchAgent as reported by `launchctl`.
public struct AgentStatus: Sendable, Equatable {
	public let plistURL: URL
	public let installed: Bool
	public let loaded: Bool
	public let pid: Int32?
	public let lastExitStatus: Int32?

	public init(
		plistURL: URL,
		installed: Bool,
		loaded: Bool,
		pid: Int32?,
		lastExitStatus: Int32?
	) {
		self.plistURL = plistURL
		self.installed = installed
		self.loaded = loaded
		self.pid = pid
		self.lastExitStatus = lastExitStatus
	}
}

// MARK: - LaunchAgent

/// Optional launchd integration for running a passwords relay service at login.
public enum LaunchAgent {
	public static let defaultLabel: String = "dev.matteson.apwh"

	public static func plistURL(
		label: String = defaultLabel,
		environment: [String: String] = ProcessInfo.processInfo.environment
	) throws -> URL {
		guard let home = environment["HOME"], !home.isEmpty else {
			throw PasswordsError.other("$HOME is not set")
		}
		return URL(fileURLWithPath: home)
			.appendingPathComponent("Library/LaunchAgents")
			.appendingPathComponent("\(label).plist")
	}

	/// Render the LaunchAgent XML property list.
	public static func plistContents(
		executableURL: URL,
		paths: PasswordsPaths,
		label: String = defaultLabel,
		arguments: [String] = ["serve"],
		environment: [String: String] = ProcessInfo.processInfo.environment
	) -> String {
		var environmentBlock: String = ""
		if let defaultHome = defaultHomeURL(environment: environment), defaultHome != paths.home {
			environmentBlock = """
				<key>EnvironmentVariables</key>
				<dict>
					<key>\(PasswordsPaths.homeEnv)</key>
					<string>\(escapeXML(paths.home.path))</string>
				</dict>\n
			"""
		}

		let renderedArguments: String = ([executableURL.path] + arguments)
			.map { "        <string>\(escapeXML($0))</string>" }
			.joined(separator: "\n")

		return """
		<?xml version="1.0" encoding="UTF-8"?>
		<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
		<plist version="1.0">
		<dict>
		    <key>Label</key>
		    <string>\(escapeXML(label))</string>
		    <key>ProgramArguments</key>
		    <array>
		\(renderedArguments)
		    </array>
		    <key>RunAtLoad</key>
		    <true/>
		    <key>KeepAlive</key>
		    <true/>
		\(environmentBlock)    <key>StandardOutPath</key>
		    <string>\(escapeXML(paths.serviceLogURL.path))</string>
		    <key>StandardErrorPath</key>
		    <string>\(escapeXML(paths.serviceLogURL.path))</string>
		</dict>
		</plist>
		"""
	}

	/// Write the plist and load it via `launchctl bootstrap`.
	public static func install(
		paths: PasswordsPaths,
		executableURL: URL,
		label: String = defaultLabel,
		arguments: [String] = ["serve"]
	) throws -> URL {
		guard executableURL.path.hasPrefix("/") else {
			throw PasswordsError.other("launchd needs an absolute path to the executable, got \(executableURL.path)")
		}

		let plist: URL = try plistURL(label: label)
		try PrivateFileIO.ensurePrivateDirectory(paths.logDirectoryURL)
		let parent: URL = plist.deletingLastPathComponent()
		do {
			try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
		} catch {
			throw PasswordsError.io(context: "could not create \(parent.path)", reason: error.localizedDescription)
		}

		let xml: String = plistContents(
			executableURL: executableURL,
			paths: paths,
			label: label,
			arguments: arguments
		)
		try PrivateFileIO.writePrivate(to: plist, data: Data(xml.utf8))
		do {
			try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: plist.path)
		} catch {
			throw PasswordsError.io(context: "could not set permissions on \(plist.path)", reason: error.localizedDescription)
		}

		_ = try? runLaunchctl(["bootout", serviceTarget(label: label)])
		try runLaunchctl(["bootstrap", domainTarget(), plist.path])
		return plist
	}

	/// Unload the agent and delete its plist. Returns `false` if no plist existed.
	public static func uninstall(label: String = defaultLabel) throws -> Bool {
		let plist: URL = try plistURL(label: label)
		_ = try? runLaunchctl(["bootout", serviceTarget(label: label)])
		guard FileManager.default.fileExists(atPath: plist.path) else {
			return false
		}
		try PrivateFileIO.removeIfPresent(at: plist)
		return true
	}

	public static func status(label: String = defaultLabel) throws -> AgentStatus {
		let plist: URL = try plistURL(label: label)
		let installed: Bool = FileManager.default.fileExists(atPath: plist.path)

		let process: Process = .init()
		process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
		process.arguments = ["list", label]
		let stdoutPipe: Pipe = .init()
		process.standardOutput = stdoutPipe
		process.standardError = FileHandle.nullDevice

		do {
			try process.run()
			process.waitUntilExit()
		} catch {
			throw PasswordsError.io(context: "could not run launchctl", reason: error.localizedDescription)
		}

		guard process.terminationStatus == 0 else {
			return AgentStatus(
				plistURL: plist,
				installed: installed,
				loaded: false,
				pid: nil,
				lastExitStatus: nil
			)
		}

		let text: String = String(decoding: stdoutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
		return AgentStatus(
			plistURL: plist,
			installed: installed,
			loaded: true,
			pid: parsePlistInteger(text, key: "PID"),
			lastExitStatus: parsePlistInteger(text, key: "LastExitStatus")
		)
	}

	public static func domainTarget() -> String {
		"gui/\(getuid())"
	}

	public static func serviceTarget(label: String = defaultLabel) -> String {
		"\(domainTarget())/\(label)"
	}

	internal static func parsePlistInteger(_ text: String, key: String) -> Int32? {
		let prefix: String = "\"\(key)\""
		for rawLine in text.split(whereSeparator: \.isNewline) {
			let line: Substring = rawLine.trimmingCharacters(in: .whitespaces)[...]
			guard line.hasPrefix(prefix) else { continue }
			let afterKey: Substring = line.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces)[...]
			guard afterKey.hasPrefix("=") else { continue }
			let value: String = afterKey
				.dropFirst()
				.trimmingCharacters(in: .whitespaces)
				.trimmingCharacters(in: CharacterSet(charactersIn: ";"))
				.trimmingCharacters(in: .whitespaces)
			return Int32(value)
		}
		return nil
	}

	internal static func escapeXML(_ text: String) -> String {
		var result: String = ""
		result.reserveCapacity(text.count)
		for character in text {
			switch character {
			case "&": result.append("&amp;")
			case "<": result.append("&lt;")
			case ">": result.append("&gt;")
			case "\"": result.append("&quot;")
			case "'": result.append("&apos;")
			default: result.append(character)
			}
		}
		return result
	}

	private static func defaultHomeURL(environment: [String: String]) -> URL? {
		guard let home = environment["HOME"], !home.isEmpty else { return nil }
		return URL(fileURLWithPath: home).appendingPathComponent(".apwh")
	}

	private static func runLaunchctl(_ arguments: [String]) throws {
		let process: Process = .init()
		process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
		process.arguments = arguments
		let stdoutPipe: Pipe = .init()
		let stderrPipe: Pipe = .init()
		process.standardOutput = stdoutPipe
		process.standardError = stderrPipe

		do {
			try process.run()
			process.waitUntilExit()
		} catch {
			throw PasswordsError.io(context: "could not run launchctl", reason: error.localizedDescription)
		}

		guard process.terminationStatus == 0 else {
			let stderrText: String = String(decoding: stderrPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
				.trimmingCharacters(in: .whitespacesAndNewlines)
			let stdoutText: String = String(decoding: stdoutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
				.trimmingCharacters(in: .whitespacesAndNewlines)
			let detail: String = stderrText.isEmpty ? stdoutText : stderrText
			throw PasswordsError.other("launchctl \(arguments.joined(separator: " ")) failed: \(detail)")
		}
	}
}
