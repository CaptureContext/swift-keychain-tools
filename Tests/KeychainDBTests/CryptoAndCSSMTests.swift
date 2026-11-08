import CustomDump
import Foundation
import KeychainDB
import Testing

extension KeychainDBBaseSuite {
	@Suite
	struct CryptoAndCSSMTests {
		private func hex(_ data: Data) -> String {
			data.map { String(format: "%02x", $0) }.joined()
		}

		@Test
		func masterKeyMatchesKeychainFormatVector() async throws {
			let key: SecretBytes = try KeychainCrypto.masterKey(
				password: Data("password".utf8),
				salt: Data("salt".utf8)
			)
			expectNoDifference(key.count, KeychainCrypto.keyLength)
			expectNoDifference(
				hex(key.data),
				"6e88be8bad7eae9d9e10aa061224034fed48d03fcbad968b"
			)
		}

		@Test
		func encryptAndDecryptRoundTripWithCSSMPadding() async throws {
			let key: Data = Data(repeating: 0x11, count: KeychainCrypto.keyLength)
			let iv: Data = Data(repeating: 0x22, count: KeychainCrypto.blockSize)
			let samples: [Data] = [
				Data(),
				Data("a".utf8),
				Data("12345678".utf8),
				Data("123456789".utf8),
				Data(repeating: 0xff, count: 64),
			]

			for plaintext in samples {
				let sealed: Data = try KeychainCrypto.encrypt(key: key, iv: iv, data: plaintext)
				#expect(sealed.count.isMultiple(of: KeychainCrypto.blockSize))
				#expect(sealed.count > plaintext.count)
				expectNoDifference(try KeychainCrypto.decrypt(key: key, iv: iv, data: sealed), plaintext)
			}
		}

		@Test
		func keyWrappingMatchesMacOS48ByteLayout() async throws {
			let encryptionKey: Data = Data(repeating: 0x5a, count: KeychainCrypto.keyLength)
			let iv: Data = Data(repeating: 0x77, count: KeychainCrypto.blockSize)
			let itemKey: Data = Data(repeating: 0xa5, count: KeychainCrypto.keyLength)

			let wrapped: Data = try KeychainCrypto.wrapKey(encryptionKey: encryptionKey, iv: iv, key: itemKey)
			expectNoDifference(wrapped.count, 48)

			let unwrapped: SecretBytes = try KeychainCrypto.unwrapKey(
				encryptionKey: encryptionKey,
				iv: iv,
				wrapped: wrapped
			)
			expectNoDifference(unwrapped.data, itemKey)
		}

		@Test
		func blobSignatureSelectsAlgorithmByVersion() async throws {
			let key: Data = Data(repeating: 0x33, count: 20)
			let chunks: [Data] = [Data("first-chunk".utf8), Data("second-chunk".utf8)]
			let legacy: Data = KeychainCrypto.signBlob(
				version: KeychainCrypto.blobVersionMacOS10_0,
				key: key,
				chunks: chunks
			)
			let partition: Data = KeychainCrypto.signBlob(
				version: KeychainCrypto.blobVersionPartition,
				key: key,
				chunks: chunks
			)
			expectNoDifference(legacy.count, 20)
			expectNoDifference(partition.count, 20)
			#expect(legacy != partition)
		}

		@Test
		func itemKeyHeaderMatchesMacOSBytes() async throws {
			let expected: String =
				"00000002"
				+ "87191ca20fc911d4849a000502b52122"
				+ "00000002"
				+ "00000000"
				+ "00000011"
				+ "00000002"
				+ "000000c0"
				+ "00000059"
				+ "00000003"
				+ "0000000000000000"
				+ "0000000000000000"
				+ "00000000"
				+ "00000000"
				+ "00000000"

			let bytes: Data = KeyHeader.itemKey().toData()
			expectNoDifference(bytes.count, KeyHeader.byteLength)
			expectNoDifference(hex(bytes), expected)
			expectNoDifference(try KeyHeader.parse(bytes), KeyHeader.itemKey())
		}

		@Test
		func keyCreatorUsesBracedAppleCSPGUID() async throws {
			let record: ItemKeyRecord = .forItemKey(label: Data(repeating: 0, count: 20))
			expectNoDifference(
				record.keyCreator,
				Data("{87191ca2-0fc9-11d4-849a-000502b52122}\0".utf8)
			)
		}

		@Test
		func secretBytesRedactsDebugDescription() async throws {
			let secret: SecretBytes = .init(Data("hunter2".utf8))
			expectNoDifference(String(reflecting: secret), "SecretBytes([REDACTED])")
			expectNoDifference(secret.data, Data("hunter2".utf8))
		}
	}
}
