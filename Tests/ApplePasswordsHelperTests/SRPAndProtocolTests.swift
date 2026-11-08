import ApplePasswordsHelper
import CustomDump
import Dependencies
import DependenciesTestSupport
import Foundation
import Testing

extension ApplePasswordsHelperBaseSuite {
	@Suite
	struct SRPAndProtocolTests {
		@Test
		func groupPrimeIs384BytesAndOdd() async throws {
			let bytes: Data = PasswordsCrypto.toBytesBE(SRPGroup.prime)
			expectNoDifference(bytes.count, SRPGroup.primeLength)
			expectNoDifference(bytes.first, 0xff)
			expectNoDifference(bytes.last, 0xff)
		}

		@Test
		func handshakeAgreesWithSRPServer() async throws {
			let pin: String = "482915"
			var session: SRPSession = .init(encoding: .base64)
			var server: SRPServer = .init(encoding: .base64, username: session.username, pin: pin)

			try session.setServerHello(serverPublic: server.serverPublic, salt: server.salt)
			let clientKey: BigUInt = try session.deriveSharedKey(pin: pin)
			let serverKey: BigUInt = try server.deriveSharedKey(clientPublic: session.clientPublic)
			expectNoDifference(clientKey, serverKey)

			let m: Data = try session.computeM()
			let hamk: Data = try server.verifyClient(m: m)
			expectNoDifference(try session.computeHAMK(m: m), hamk)
		}

		@Test
		func wrongPinFailsServerVerification() async throws {
			var session: SRPSession = .init(encoding: .base64)
			var server: SRPServer = .init(encoding: .base64, username: session.username, pin: "482915")

			try session.setServerHello(serverPublic: server.serverPublic, salt: server.salt)
			let wrongKey: BigUInt = try session.deriveSharedKey(pin: "000000")
			let serverKey: BigUInt = try server.deriveSharedKey(clientPublic: session.clientPublic)
			#expect(wrongKey != serverKey)

			let m: Data = try session.computeM()
			#expect(throws: PasswordsError.incorrectPin) {
				_ = try server.verifyClient(m: m)
			}
		}

		@Test
		func eachSideDecryptsWhatTheOtherSealed() async throws {
			let pin: String = "135790"
			var session: SRPSession = .init(encoding: .base64)
			var server: SRPServer = .init(encoding: .base64, username: session.username, pin: pin)

			try session.setServerHello(serverPublic: server.serverPublic, salt: server.salt)
			_ = try session.deriveSharedKey(pin: pin)
			_ = try server.deriveSharedKey(clientPublic: session.clientPublic)

			let sealedRequest: Data = try session.seal(["ACT": JSONValue.int(5), "URL": .string("example.com")])
			let openedRequest: JSONValue = try JSONDecoder().decode(
				JSONValue.self,
				from: try server.openRequest(sealedRequest)
			)
			expectNoDifference(openedRequest["URL"]?.stringValue, "example.com")

			let sealedReply: Data = try server.sealReply(["STATUS": JSONValue.int(0)])
			let openedReply: JSONValue = try JSONDecoder().decode(
				JSONValue.self,
				from: try session.open(sealedReply)
			)
			expectNoDifference(openedReply["STATUS"]?.int64Value, 0)
		}

		@Test
		func framesRoundTripAndRejectOversizedLengths() async throws {
			var buffer: Data = .init()
			buffer.append(try NativeMessagingFrame.encode(Data(#"{"cmd":14}"#.utf8)))
			buffer.append(try NativeMessagingFrame.encode(Data()))

			var offset: Int = 0

			expectNoDifference(
				try NativeMessagingFrame.decode(from: buffer, offset: &offset),
				Data(#"{"cmd":14}"#.utf8)
			)

			expectNoDifference(
				try NativeMessagingFrame.decode(from: buffer, offset: &offset),
				Data()
			)

			expectNoDifference(
				try NativeMessagingFrame.decode(from: buffer, offset: &offset),
				nil
			)

			var oversized: UInt32 = .max
			let header: Data = withUnsafeBytes(of: &oversized) { Data($0) }
			var badOffset: Int = 0
			#expect(throws: PasswordsError.self) {
				_ = try NativeMessagingFrame.decode(from: header, offset: &badOffset)
			}
		}

		@Test
		func payloadParsingToleratesAlternateSpellingsAndStatuses() async throws {
			let json: Data = Data(
				"""
				{
					"STATUS": 0,
					"RequiresUserAuthenticationToFill": true,
					"Entries": [
						{"USR": "ada@example.com", "sites": ["example.com", "www.example.com"]},
						{"username": "grace", "URL": "example.com", "password": "pw"},
						{"USR": "", "sites": [], "PWD": ""}
					]
				}
				""".utf8
			)
			let payload: DecryptedPayload = try .parse(json)
			try payload.ensureSuccess()
			expectNoDifference(payload.requiresLocalAuthentication, true)

			let records: [PasswordRecord] = payload.passwords
			expectNoDifference(records.count, 3)

			expectNoDifference(
				records[0],
				PasswordRecord(
					username: "ada@example.com",
					sites: ["example.com", "www.example.com"],
					password: nil
				)
			)

			expectNoDifference(
				records[1],
				PasswordRecord(
					username: "grace",
					sites: ["example.com"],
					password: "pw")
			)

			expectNoDifference(
				records[2],
				PasswordRecord(
					username: "",
					sites: [],
					password: nil
				)
			)

			let noResults: DecryptedPayload = try .parse(Data(#"{"STATUS":3}"#.utf8))
			expectNoDifference(noResults.status, .noResults)
			#expect(throws: PasswordsError.status(.noResults)) {
				try noResults.ensureSuccess()
			}
		}

		@Test
		func unsolicitedCommandsAndSecretRedaction() async throws {
			for code: Int64 in [3, 8, 9, 10, 11, 12, 13, 15, 1984] {
				#expect(HelperCommand.isUnsolicited(code))
			}
			for code: Int64 in [2, 4, 5, 7, 14, 16, 17] {
				#expect(!HelperCommand.isUnsolicited(code))
			}

			let secret: SecretBytes = .init(Data([1, 2, 3]))
			expectNoDifference(String(reflecting: secret), "SecretBytes([REDACTED])")
		}

		@Test
		func configAndPendingAuthPersistWithOwnerOnlyPermissions() async throws {
			let tempDir: URL = FileManager.default.temporaryDirectory
				.appendingPathComponent("apwh-swift-config-\(UUID().uuidString)")

			defer { try? FileManager.default.removeItem(at: tempDir) }

			let paths: PasswordsPaths = .init(home: tempDir)
			let restoredSession: SRPSession = .init(
				encoding: .base64,
				username: "aWRlbnRpdHktMTZieXRlcw==",
				sharedKey: PasswordsCrypto.fromBytesBE(Data(repeating: 0x7c, count: 32))
			)

			var config: PasswordsConfig = .init(browser: "Arx")
			try config.setSession(restoredSession)
			try config.save(to: paths.configURL)

			let fileMode: Int = try (
				FileManager.default.attributesOfItem(atPath: paths.configURL.path)[.posixPermissions] as? NSNumber
			)?.intValue ?? 0

			let dirMode: Int = try (
				FileManager.default.attributesOfItem(atPath: tempDir.path)[.posixPermissions] as? NSNumber
			)?.intValue ?? 0

			expectNoDifference(fileMode & 0o777, 0o600)
			expectNoDifference(dirMode & 0o777, 0o700)

			let loaded: PasswordsConfig = try .load(from: paths.configURL)
			expectNoDifference(loaded.effectiveBrowser, "Arx")
			let loadedSession: SRPSession = try #require(try loaded.restoreSession())
			expectNoDifference(loadedSession.username, restoredSession.username)
			expectNoDifference(loadedSession.sharedKey, restoredSession.sharedKey)
		}

		@Test
		func launchAgentPlistEscapesXMLAndPinsCustomHome() async throws {
			let paths: PasswordsPaths = .init(home: URL(fileURLWithPath: "/tmp/a&b"))
			let plist: String = LaunchAgent.plistContents(
				executableURL: URL(fileURLWithPath: "/tmp/<apwh>"),
				paths: paths
			)
			#expect(plist.contains("/tmp/&lt;apwh&gt;"))
			#expect(plist.contains("/tmp/a&amp;b"))
			#expect(plist.contains("<key>APWH_HOME</key>"))
		}

		@Test(
			.dependencies {
				$0.applePasswords.loginNames = { _, url, _ in
					[PasswordRecord(username: "ada@\(url)", sites: [url])]
				}
			}
		)
		func dependencyClientCanBeOverriddenInTests() async throws {
			@Dependency(\.applePasswords)
			var applePasswords

			let paths: PasswordsPaths = .init(home: URL(fileURLWithPath: "/tmp/test-apwh"))
			let records: [PasswordRecord] = try applePasswords.loginNames(paths, "example.com", .seconds(5))
			expectNoDifference(
				records,
				[
					PasswordRecord(
						username: "ada@example.com",
						sites: ["example.com"]
					)
				]
			)
		}
	}
}
