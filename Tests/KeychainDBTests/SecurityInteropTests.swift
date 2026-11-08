import CustomDump
import Foundation
import KeychainDB
import Testing

extension KeychainDBBaseSuite {
	@Suite
	struct SecurityInteropTests {
		private static var isSecurityAvailable: Bool {
			FileManager.default.isExecutableFile(atPath: "/usr/bin/security")
		}

		@discardableResult
		private func runSecurity(_ arguments: [String]) throws -> String {
			let process: Process = .init()
			process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
			process.arguments = arguments
			let stdoutPipe: Pipe = .init()
			let stderrPipe: Pipe = .init()
			process.standardOutput = stdoutPipe
			process.standardError = stderrPipe
			try process.run()
			process.waitUntilExit()
			let stdout: String = String(decoding: stdoutPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
			let stderr: String = String(decoding: stderrPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
			guard process.terminationStatus == 0 else {
				throw KeychainError.other("security \(arguments.joined(separator: " ")) failed: \(stderr)")
			}
			return stdout.trimmingCharacters(in: .whitespacesAndNewlines)
		}

		@Test
		func reserializingMacOSKeychainIsByteIdenticalAndDecryptsSecrets() async throws {
			guard Self.isSecurityAvailable else { return }

			let tempDir: URL = FileManager.default.temporaryDirectory
				.appendingPathComponent("swift-kc-interop-\(UUID().uuidString)")
			try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
			defer { try? FileManager.default.removeItem(at: tempDir) }

			let path: URL = tempDir.appendingPathComponent("apple.keychain-db")
			_ = try runSecurity(["create-keychain", "-p", "hunter2", path.path])
			_ = try runSecurity([
				"add-generic-password",
				"-a", "alice",
				"-s", "github.com",
				"-l", "deploy-token",
				"-w", "ghp_realsecret123",
				"-A",
				path.path,
			])
			_ = try runSecurity([
				"add-internet-password",
				"-a", "bob",
				"-s", "example.com",
				"-p", "/login",
				"-P", "8080",
				"-r", "http",
				"-w", "web-secret-456",
				"-A",
				path.path,
			])

			let originalBytes: Data = try Data(contentsOf: path)
			let parsedContainer: KeychainContainer = try .parse(originalBytes)
			let rewrittenBytes: Data = parsedContainer.toData()
			expectNoDifference(rewrittenBytes.count, originalBytes.count)
			expectNoDifference(rewrittenBytes, originalBytes)

			var file: KeychainFile = try .open(at: path)
			try file.unlock(password: "hunter2")
			let verification: KeychainVerification = try file.verify()
			#expect(verification.isHealthy)

			let genericItem: Item = try file.findOne(Query(recordType: .genericPassword, account: "alice", service: "github.com"))
			expectNoDifference(try file.secret(for: genericItem).data, Data("ghp_realsecret123".utf8))

			let internetItem: Item = try file.findOne(Query(recordType: .internetPassword, account: "bob", server: "example.com"))
			expectNoDifference(internetItem.port, 8080)
			expectNoDifference(internetItem.path, "/login")
			expectNoDifference(try file.secret(for: internetItem).data, Data("web-secret-456".utf8))
		}

		@Test
		func keychainCreatedBySwiftIsReadableByMacOSSecurityTool() async throws {
			guard Self.isSecurityAvailable else { return }

			let tempDir: URL = FileManager.default.temporaryDirectory
				.appendingPathComponent("swift-kc-write-interop-\(UUID().uuidString)")
			try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
			defer { try? FileManager.default.removeItem(at: tempDir) }

			let path: URL = tempDir.appendingPathComponent("swift.keychain-db")
			var file: KeychainFile = try .create(password: "hunter2")
			try file.addPassword(
				recordType: .genericPassword,
				item: NewItem(
					label: "deploy-token",
					account: "ci",
					service: "github.com",
					description: "api key"
				),
				secret: Data("ghp_fromswift999".utf8),
				timestamp: "20260731091537Z",
				access: .allowAny
			)
			try file.save(to: path)

			_ = try runSecurity(["unlock-keychain", "-p", "hunter2", path.path])
			let retrieved: String = try runSecurity([
				"find-generic-password",
				"-a", "ci",
				"-s", "github.com",
				"-w",
				path.path,
			])
			expectNoDifference(retrieved, "ghp_fromswift999")
		}
	}
}
