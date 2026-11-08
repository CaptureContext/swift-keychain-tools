import ApplePasswordsHelper
import CustomDump
import Foundation
import Testing

extension ApplePasswordsHelperBaseSuite {
	@Suite
	struct ReferenceVectorTests {
		private static let username: String = "AAECAwQFBgcICQoLDA0ODw=="
		private static let pin: String = "482915"
		private static let clientPrivateHex: String =
			"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		private static let saltHex: String = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
		private static let sharedKeyHex: String =
			"065173b9f78be309969a83095cd5911fb2d0fb9f548d36141fe182a9ff7610ca"
		private static let mHex: String =
			"573b79bba0030d768a592b47773a3cb6d8f0bdb9f8ea5a7566a7e7677bdfaf80"
		private static let hamkHex: String =
			"4908831c6e681ebb4994606221087105574e8f9749fe524eb9668ecc0f149d17"
		private static let aesKeyHex: String = "065173b9f78be309969a83095cd5911f"
		private static let ivHex: String = "404142434445464748494a4b4c4d4e4f"
		private static let plaintext: String = #"{"ACT":5,"URL":"example.com"}"#

		private static let clientPublicHex: String =
			"bc0e7cf5dc3babf67dcedbb3b140aacc6cac43f4336b43bbd5de48d6ea7c8eda"
			+ "66924e354255225bccad9debe21182e6bb050f3ff3e6cfbb62c229379968c70c"
			+ "a436ad649a0b051373184215eef046f6f1f2256838f958581f6c7b2b85fa4afe"
			+ "326a0e8a951d4489305331aff88a136fd8d108bcc95fceb7e557c889c828bd23"
			+ "fb0702f053e1ca6470fb3c76bce4843fc005c7ea675740f8550212656cfc8919"
			+ "d9db805a434a68229e0d9dfe43fc16dc680a5ce74b77cf374353b05759bc1da3"
			+ "a9dabde30a4209381c87ca83d9483abdf66b86f9b1cbda9ad82c62712b87ce6f"
			+ "b7069b8fc8df344261821a06d0dc5106af76d4245f3f7737a94dbc484b415555"
			+ "dc401842d3011204553ba9f611b02bc38de26eba1a76bf8350205a62c436ba1c"
			+ "3c7c69d59318bd107fd1c1f5d846b3142e85a5d49e522655e020ed1bfe1e186c"
			+ "f923bf328f0b9b4c6a8aa3266ed9125bb98d63827110713be7803122ee4603c5"
			+ "4ea31863ce4b10aff31f9073cf63b94733b4f066e72d4ec35687047d5d0db160"

		private static let responseShapedHex: String =
			"404142434445464748494a4b4c4d4e4f"
			+ "9c6b6679f3994c95539eca9b132a02a6b5a48e051db49852ca955624059c4c37"
			+ "f4a8afb15c445026d37b14a1de"

		private static let requestShapedHex: String =
			"9c6b6679f3994c95539eca9b132a02a6b5a48e051db49852ca955624059c4c37"
			+ "f4a8afb15c445026d37b14a1de"
			+ "404142434445464748494a4b4c4d4e4f"

		private func serverPublicBytes() -> Data {
			Data((0..<384).map { UInt8(($0 % 251) + 2) })
		}

		private func fixedSession() throws -> SRPSession {
			let clientPrivate: Data = try #require(PasswordsCrypto.hexDecode(Self.clientPrivateHex))
			let salt: Data = try #require(PasswordsCrypto.hexDecode(Self.saltHex))
			return SRPSession(
				encoding: .base64,
				username: Self.username,
				clientPrivate: PasswordsCrypto.fromBytesBE(clientPrivate),
				serverPublic: PasswordsCrypto.fromBytesBE(serverPublicBytes()),
				salt: PasswordsCrypto.fromBytesBE(salt)
			)
		}

		@Test
		func clientPublicKeyMatchesReference() async throws {
			let session: SRPSession = try fixedSession()
			expectNoDifference(
				PasswordsCrypto.hexEncode(PasswordsCrypto.toBytesBE(session.clientPublic)),
				Self.clientPublicHex
			)
		}

		@Test
		func sharedKeyMatchesReference() async throws {
			var session: SRPSession = try fixedSession()
			let sharedKey: BigUInt = try session.deriveSharedKey(pin: Self.pin)
			expectNoDifference(
				PasswordsCrypto.hexEncode(PasswordsCrypto.toBytesBE(sharedKey)),
				Self.sharedKeyHex
			)
		}

		@Test
		func clientAndServerProofsMatchReference() async throws {
			var session: SRPSession = try fixedSession()
			_ = try session.deriveSharedKey(pin: Self.pin)

			let m: Data = try session.computeM()
			expectNoDifference(PasswordsCrypto.hexEncode(m), Self.mHex)
			expectNoDifference(PasswordsCrypto.hexEncode(try session.computeHAMK(m: m)), Self.hamkHex)
		}

		@Test
		func aesKeyMatchesReference() async throws {
			var session: SRPSession = try fixedSession()
			let sharedKey: BigUInt = try session.deriveSharedKey(pin: Self.pin)
			let aesKey: SecretBytes = try PasswordsCrypto.aesKey(from: sharedKey)
			expectNoDifference(PasswordsCrypto.hexEncode(aesKey.data), Self.aesKeyHex)
		}

		@Test
		func sealingMatchesReferenceWithAppendedIV() async throws {
			let key: SecretBytes = .init(try #require(PasswordsCrypto.hexDecode(Self.aesKeyHex)))
			let iv: Data = try #require(PasswordsCrypto.hexDecode(Self.ivHex))
			let sealed: Data = try PasswordsCrypto.seal(
				key: key,
				plaintext: Data(Self.plaintext.utf8),
				iv: iv
			)
			expectNoDifference(PasswordsCrypto.hexEncode(sealed), Self.requestShapedHex)
		}

		@Test
		func openingReadsReferencePayloadWithPrefixedIV() async throws {
			let key: SecretBytes = .init(try #require(PasswordsCrypto.hexDecode(Self.aesKeyHex)))
			let payload: Data = try #require(PasswordsCrypto.hexDecode(Self.responseShapedHex))
			let opened: Data = try PasswordsCrypto.open(key: key, data: payload)
			expectNoDifference(String(decoding: opened, as: UTF8.self), Self.plaintext)
		}

		@Test
		func wrongPinProducesDifferentKey() async throws {
			var session: SRPSession = try fixedSession()
			let sharedKey: BigUInt = try session.deriveSharedKey(pin: "482916")
			#expect(
				PasswordsCrypto.hexEncode(PasswordsCrypto.toBytesBE(sharedKey))
				!= Self.sharedKeyHex
			)
		}

		@Test
		func sealRejectsWrongLengthIV() async throws {
			let key: SecretBytes = .init(try #require(PasswordsCrypto.hexDecode(Self.aesKeyHex)))
			#expect(throws: PasswordsError.self) {
				_ = try PasswordsCrypto.seal(
					key: key,
					plaintext: Data("x".utf8),
					iv: Data(repeating: 0, count: 12)
				)
			}
		}
	}
}
