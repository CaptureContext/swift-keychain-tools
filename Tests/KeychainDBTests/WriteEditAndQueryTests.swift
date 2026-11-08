import CustomDump
import Dependencies
import DependenciesTestSupport
import Foundation
import KeychainDB
import Testing

extension KeychainDBBaseSuite {
	@Suite
	struct WriteEditAndQueryTests {
		private static let sampleCertificateBase64: String =
			"MIICzDCCAbQCCQDjBOPvAqI4rTANBgkqhkiG9w0BAQsFADAoMRkwFwYDVQQDDBBrYyBpZGVudGl0"
			+ "eSB0ZXN0MQswCQYDVQQKDAJrYzAeFw0yNjA3MjUxMjAzMTJaFw0zNjA3MjIxMjAzMTJaMCgxGTAX"
			+ "BgNVBAMMEGtjIGlkZW50aXR5IHRlc3QxCzAJBgNVBAoMAmtjMIIBIjANBgkqhkiG9w0BAQEFAAOC"
			+ "AQ8AMIIBCgKCAQEAovSsY3lsY/7mA8gwXu4KAiEgI2Gv4+nEifdtGQFOMOMPl7EG9mqZo3A7SD6B"
			+ "HyZFwGdfkZvP4uUXCM2z54EbV64FdpyFGll96yIgW6nTy7WOHHL3s8myi1uWVWd0hfxYnJ9FRimV"
			+ "o4Y6mQK6anZs/WeiUKR+nQYSydYiCYJEzRY7xZVrSDrd2gcxzQ14okhx7VoWKN3pJhpT5Ot6HnvZ"
			+ "PUTPpacEEXDNnHSVlOF5wK1rAejp8X7FOgqBfbNKY8WJgPbtOqY5luv72PbBWJ4ueFLc3LlbQOVe"
			+ "GFqyIV4JqlADewaHNV4E1ZRHG369fZuHC/3/mWmHbphRBwz4ZyNZ1QIDAQABMA0GCSqGSIb3DQEB"
			+ "CwUAA4IBAQBXNRJTBjM45WJb/8yJyBF7VplpoV0UAUdLoEGV4u7yOZ0E4CVixq7WIy0Z443EtFjc"
			+ "0j5reSenUntTkDL82YlhRJQW0swfDuapNquBz/HD3GZviPzVboI7hgpimZdKV085iS3OmYP++HM4"
			+ "iZWFXA4FqQmZMa8BqArugAroPM2HH3/1ZmskhibcAaXx5zBK2kHAAMo9eFHujEaGyQaHMQKeyUNo"
			+ "aQmcoSi099cPIyLD1DJ2G2ue1WSZVqKNEvZ6ueXKLOT9pO8rKlKD3QRCdaV2hpxn4o+6h8c7/o86"
			+ "JkwsmuiKjVzhZLc3d0/r9OsTObFwOhBDzb0dyX581TQEOd0l"

		@Test
		func timestampsMatchKeychainFormat() async throws {
			expectNoDifference(formatKeychainTimestamp(0), "19700101000000Z")
			expectNoDifference(formatKeychainTimestamp(1_784_982_896), "20260725123456Z")
			expectNoDifference(formatKeychainTimestamp(1_709_164_800), "20240229000000Z")
			expectNoDifference(formatKeychainTimestamp(951_782_400), "20000229000000Z")
		}

		@Test(
			.dependencies {
				$0.date.now = Date(timeIntervalSince1970: 1_784_982_896)
			}
		)
		func createAddQueryUpdateDeleteAndReKeyRoundTrip() async throws {
			var file: KeychainFile = try .create(password: "master")
			try file.addPassword(
				recordType: .genericPassword,
				item: NewItem(
					label: "Café Token",
					account: "alice",
					service: "github.com",
					description: "api key",
					comment: "created in 2026"
				),
				secret: Data("gh-token-abc".utf8)
			)

			// Duplicate generic password is rejected via unique index.
			#expect(throws: KeychainError.duplicateItem) {
				try file.addPassword(
					recordType: .genericPassword,
					item: NewItem(account: "alice", service: "github.com"),
					secret: Data("other".utf8)
				)
			}

			// Serialize & reopen to verify complete binary round-trip.
			let savedData: Data = file.keychain.toData()
			var reopened: KeychainFile = try .fromData(savedData)
			#expect(throws: KeychainError.wrongPassword) {
				try reopened.unlock(password: "wrong")
			}
			try reopened.unlock(password: "master")

			// Typed query expression with [cd] case+diacritic folding, SQL-LIKE, and timestamp comparison.
			let matched: [Item] = try reopened.select(
				query: #"class:generic label[cd]:cafe% cdat:>=2026-07-25T00:00:00Z has-secret:true"#
			)
			expectNoDifference(matched.count, 1)
			expectNoDifference(matched[0].created, "20260725123456Z")
			expectNoDifference(try reopened.secret(for: matched[0]).data, Data("gh-token-abc".utf8))

			// Update comment and rotate secret.
			try reopened.updateItem(
				recordType: .genericPassword,
				recordNumber: matched[0].number,
				changes: ItemChanges(comment: "rotated"),
				secret: Data("gh-token-xyz".utf8),
				timestamp: "20260726000000Z"
			)
			let updated: Item = try reopened.findOne(Query(recordType: .genericPassword, account: "alice"))
			expectNoDifference(updated.text(named: "icmt"), "rotated")
			expectNoDifference(updated.modified, "20260726000000Z")
			expectNoDifference(try reopened.secret(for: updated).data, Data("gh-token-xyz".utf8))

			// Rewrite ACL access to prompt and verify audit reads it back.
			try reopened.setItemAccess(
				recordType: .genericPassword,
				recordNumber: updated.number,
				access: .prompt
			)
			expectNoDifference(
				try reopened.itemApplicationAccess(recordType: .genericPassword, recordNumber: updated.number),
				.prompt
			)

			// Change password & settings while preserving all secrets.
			try reopened.setSettings(KeychainSettings(idleTimeout: 900, lockOnSleep: false))
			expectNoDifference(try reopened.settings(), KeychainSettings(idleTimeout: 900, lockOnSleep: false))
			try reopened.changePassword(old: "master", new: "new-master")

			var afterRekey: KeychainFile = try .fromData(reopened.keychain.toData())
			#expect(throws: KeychainError.wrongPassword) {
				try afterRekey.unlock(password: "master")
			}
			try afterRekey.unlock(password: "new-master")
			let verification: KeychainVerification = try afterRekey.verify()
			#expect(verification.isHealthy)

			let finalItem: Item = try afterRekey.findOne(Query(recordType: .genericPassword, account: "alice"))
			expectNoDifference(try afterRekey.secret(for: finalItem).data, Data("gh-token-xyz".utf8))

			// Delete removes item + its symmetric key.
			let removed: Int = try afterRekey.deleteItem(recordType: .genericPassword, recordNumber: finalItem.number)
			expectNoDifference(removed, 2)
			expectNoDifference(afterRekey.items.count, 0)
		}

		@Test
		func itemRefRejectsStaleRevisionAfterMutation() async throws {
			let tempURL: URL = FileManager.default.temporaryDirectory
				.appendingPathComponent("kc-ref-\(UUID().uuidString).keychain-db")
			defer { try? FileManager.default.removeItem(at: tempURL) }

			var created: KeychainFile = try .create(password: "pw")
			try created.addPassword(
				recordType: .genericPassword,
				item: NewItem(account: "alice", service: "svc"),
				secret: Data("s".utf8),
				timestamp: "20260725123456Z"
			)
			try created.save(to: tempURL)

			var opened: KeychainFile = try .open(at: tempURL)
			let item: Item = try #require(opened.items.first)
			let encoded: String = try opened.itemRef(for: item).encode()
			let decoded: ItemRef = try .decode(encoded)
			expectNoDifference(try opened.resolveRef(decoded).number, item.number)

			try opened.updateItem(
				recordType: .genericPassword,
				recordNumber: item.number,
				changes: ItemChanges(comment: "changed"),
				timestamp: "20260726000000Z"
			)
			#expect(throws: KeychainError.self) {
				_ = try opened.resolveRef(decoded)
			}
		}

		@Test
		func x509CertificateDERMatchesMacOSFieldsAndPKCS12RoundTrips() async throws {
			let certDER: Data = try #require(Data(base64Encoded: Self.sampleCertificateBase64))
			let parsed: X509CertificateDER = try .parse(certDER)

			let serialHex: String = parsed.serialNumber.map { String(format: "%02x", $0) }.joined()
			let hashHex: String = parsed.publicKeyHash.map { String(format: "%02x", $0) }.joined()
			expectNoDifference(serialHex, "00e304e3ef02a238ad")
			expectNoDifference(parsed.subject.count, 42)
			expectNoDifference(parsed.issuer, parsed.subject)
			expectNoDifference(hashHex, "665e69a00dd3a6d68498c89ef3263702a475066d")
			expectNoDifference(parsed.subjectKeyIdentifier, nil)
			expectNoDifference(parsed.commonName, "kc identity test")

			// Structurally valid PKCS#1 RSA key normalized to PKCS#8 and round-tripped through PKCS#12.
			var pkcs1Body: Data = Data([0x02, 0x01, 0x00])
			for value: UInt8 in 1...8 {
				pkcs1Body.append(contentsOf: [0x02, 0x01, value])
			}
			let pkcs1DER: Data = DER.encodeElement(tag: DERTag.sequence, contents: pkcs1Body)
			let pkcs8DER: Data = try DER.decodePrivateKey(pkcs1DER)
			let keyInfo: PrivateKeyInfoDER = try .parse(pkcs8DER)
			#expect(keyInfo.isRSA)

			let identity: PKCS12Identity = .init(
				certificate: certDER,
				privateKey: pkcs8DER,
				friendlyName: "Test Identity"
			)
			let combinedPEM: Data = Data(identity.toPEM().utf8)
			#expect(PKCS12.isCombinedPEM(combinedPEM))
			let fromPEM: PKCS12Identity = try PKCS12.decodeIdentity(combinedPEM, password: nil)
			expectNoDifference(fromPEM.certificate, certDER)
			expectNoDifference(fromPEM.privateKey, pkcs8DER)

			let p12DER: Data = try identity.toPKCS12(password: "bundle-secret")
			let decodedP12: PKCS12Identity = try PKCS12.decodeIdentity(p12DER, password: "bundle-secret")
			expectNoDifference(decodedP12, identity)

			#expect(throws: KeychainError.self) {
				_ = try PKCS12.decode(p12DER, password: "wrong-password")
			}
		}

		@Test(
			.dependencies {
				$0.keychainDB.resolveKeychain = { name, _ in
					URL(fileURLWithPath: "/mock/\(name).keychain-db")
				}
			}
		)
		func dependencyClientCanBeOverriddenInTests() async throws {
			@Dependency(\.keychainDB)
			var keychainDB

			let resolved: URL = try keychainDB.resolveKeychain("login", [])
			expectNoDifference(resolved, URL(fileURLWithPath: "/mock/login.keychain-db"))
		}
	}
}
