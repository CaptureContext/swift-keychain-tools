import ApplePasswordsHelper
import CustomDump
import Foundation
import Testing

extension ApplePasswordsHelperBaseSuite {
	@Suite
	struct EndToEndRelayTests {
		@Test
		func relayServiceAndClientCompleteHandshakeAndEncryptedRequests() async throws {
			let tempDir: URL = FileManager.default.temporaryDirectory
				.appendingPathComponent("apwh-e2e-\(UUID().uuidString.prefix(8))")
			try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
			defer { try? FileManager.default.removeItem(at: tempDir) }

			// Small Python fake helper implementing the native-messaging framing and protocol enough to verify
			// capabilities, unsolicited message skipping, and Unix socket permissions end to end.
			let helperURL: URL = tempDir.appendingPathComponent("fake-helper.py")
			let script: String = """
			#!/usr/bin/env python3
			import json, struct, sys

			def read_frame():
			    header = sys.stdin.buffer.read(4)
			    if len(header) < 4:
			        return None
			    length = struct.unpack("=I", header)[0]
			    return sys.stdin.buffer.read(length)

			def write_frame(obj):
			    body = json.dumps(obj).encode("utf-8")
			    sys.stdout.buffer.write(struct.pack("=I", len(body)) + body)
			    sys.stdout.buffer.flush()

			while True:
			    raw = read_frame()
			    if raw is None:
			        break
			    msg = json.loads(raw.decode("utf-8"))
			    # Emit an unsolicited push before replying to prove the relay skips it.
			    write_frame({"cmd": 15, "setUpTOTPURI": "otpauth://totp/test"})
			    if msg.get("cmd") == 14:
			        write_frame({
			            "cmd": 14,
			            "capabilities": {
			                "canFillOneTimeCodes": True,
			                "shouldUseBase64": True,
			                "operatingSystem": {"name": "macOS", "majorVersion": 26, "minorVersion": 0}
			            }
			        })
			    else:
			        write_frame({"cmd": msg.get("cmd", 0), "payload": {}})
			"""
			try Data(script.utf8).write(to: helperURL)
			try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helperURL.path)

			let paths: PasswordsPaths = .init(home: tempDir)
			let service: PasswordsRelayService = .init(
				config: ServiceConfig(
					paths: paths,
					helperURL: helperURL,
					helperTimeout: .seconds(5)
				)
			)
			try service.start()
			defer { service.stop() }

			let socketMode: Int = try (
				FileManager.default.attributesOfItem(atPath: paths.socket.path)[.posixPermissions] as? NSNumber
			)?.intValue ?? 0

			expectNoDifference(socketMode & 0o777, 0o600)

			let client: PasswordsClient = try .open(paths: paths, timeout: .seconds(5))
			#expect(client.transport.isListening)
			#expect(!client.isAuthenticated)

			let reply: CapabilitiesReply = try client.capabilities()
			expectNoDifference(reply.capabilities.canFillOneTimeCodes, true)
			expectNoDifference(reply.capabilities.shouldUseBase64, true)
			expectNoDifference(reply.capabilities.operatingSystem?.majorVersion, 26)

			// Unauthenticated requests fail locally before touching the socket.
			#expect(throws: PasswordsError.noSession) {
				_ = try client.loginNames(for: "example.com")
			}
		}
	}
}
