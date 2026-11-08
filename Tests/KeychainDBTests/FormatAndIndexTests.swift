import CustomDump
import Foundation
import KeychainDB
import Testing

extension KeychainDBBaseSuite {
	@Suite
	struct FormatAndIndexTests {
		private func makeRecord(number: UInt32, data: Data = Data()) -> Record {
			Record(
				number: number,
				version: 0,
				unknown3: 0,
				unknown5: 0,
				keyData: data,
				attributes: [nil]
			)
		}

		@Test
		func freeListMatchesMacOSChainAndDeletionRules() async throws {
			var table: Table = .init(
				recordType: .genericPassword,
				freeListHead: 0,
				slots: (0..<4).map { .record(makeRecord(number: UInt32($0))) },
				layout: [0, 1, 2, 3],
				indexes: .parsed(IndexBlob(indexes: []))
			)

			let deleted2: Bool = table.delete(recordNumber: 2)
			let deleted0: Bool = table.delete(recordNumber: 0)
			#expect(deleted2)
			#expect(deleted0)
			expectNoDifference(table.freeListHead, UInt32(KeychainFormat.tableHeaderLength + 8) | 1)
			expectNoDifference(table.slots[2], .free(UInt32(KeychainFormat.tableHeaderLength) | 1))
			expectNoDifference(table.slots[0], .empty)

			// Deleting the last slot trims exactly one slot, never cascading past earlier free slots.
			let deleted3: Bool = table.delete(recordNumber: 3)
			#expect(deleted3)
			expectNoDifference(table.slots.count, 3)
			expectNoDifference(table.recordCount, 1)
			let deleted1: Bool = table.delete(recordNumber: 1)
			#expect(deleted1)
			expectNoDifference(table.slots.count, 3)
			expectNoDifference(table.recordCount, 0)
		}

		@Test
		func indexBlobRoundTripsAndMaintainsSortedKeyOrder() async throws {
			let relation: Relation = .init(
				recordType: .genericPassword,
				name: nil,
				attributes: [
					AttributeDef(id: fourCharCode("acct"), name: "acct", format: .blob),
					AttributeDef(id: fourCharCode("port"), name: "port", format: .uint32),
				]
			)

			var blob: IndexBlob = .init(
				indexes: [
					TableIndex(id: 0, kind: 1, attributeIDs: [fourCharCode("acct")], entries: []),
				]
			)
			for (number, account) in [(UInt32(0), "carol"), (1, "alice"), (2, "bob")] {
				blob.insertRecord(number) { _ in .bytes(Data(account.utf8)) }
			}
			expectNoDifference(blob.recordNumbers(forIndexID: 0), [1, 2, 0])

			for tableOffset in [0, 32, 492, 4096] {
				let encoded: Data = blob.toData(tableOffset: tableOffset)
				expectNoDifference(encoded.count, blob.encodedLength)
				let decoded: IndexBlob = try .parse(encoded, tableOffset: tableOffset, relation: relation)
				expectNoDifference(decoded, blob)
			}
		}

		@Test
		func aclBlobMatchesObservedMacOSSampleAndLengths() async throws {
			let expectedLengths: [(String, Int)] = [
				("a", 148),
				("abcd", 160),
				("abcdefgh", 172),
				("abcdefghijkl", 184),
				("myservice", 172),
				("example.com", 172),
			]
			for (name, expectedLength) in expectedLengths {
				let blob: ACLBlob = .forItem(named: name)
				let bytes: Data = blob.toData()
				expectNoDifference(bytes.count, expectedLength)
				expectNoDifference(try ACLBlob.parse(bytes), blob)
				expectNoDifference(blob.itemName, name)
			}

			let promptACL: ACLBlob = .forItemPrompting(named: "secret")
			expectNoDifference(promptACL.applicationAccess, .prompt)
			expectNoDifference(ACLBlob.forItem(named: "secret").applicationAccess, .allowAny)
		}

		@Test
		func codeRequirementExtractsFromSignedMacOSBinary() async throws {
			let sampleHex: String =
				"fade0c000000003000000001000000060000000200000012"
				+ "636f6d2e6170706c652e7365637572697479000000000003"
			let expectedBytes: Data = stride(from: 0, to: sampleHex.count, by: 2).reduce(into: Data()) { data, offset in
				let start = sampleHex.index(sampleHex.startIndex, offsetBy: offset)
				let end = sampleHex.index(start, offsetBy: 2)
				if let byte = UInt8(sampleHex[start..<end], radix: 16) {
					data.append(byte)
				}
			}

			let fromBlob: TrustedApplication = try CodeRequirement.fromBlob(
				path: "/usr/bin/security",
				requirement: expectedBytes
			)
			expectNoDifference(fromBlob.requirement, expectedBytes)
			expectNoDifference(fromBlob.legacyHash, Data(repeating: 0, count: 20))

			let securityURL: URL = URL(fileURLWithPath: "/usr/bin/security")
			if FileManager.default.fileExists(atPath: securityURL.path) {
				let extracted: TrustedApplication = try CodeRequirement.forApplication(at: securityURL)
				expectNoDifference(extracted.requirement, expectedBytes)
			}
		}

		@Test
		func locatorResolvesSystemAndBareNames() async throws {
			let locator: KeychainLocator = try .init(searchPaths: [URL(fileURLWithPath: "/keys")])
			expectNoDifference(locator.resolve("system"), URL(fileURLWithPath: systemKeychainPath))
			expectNoDifference(locator.resolve("machina"), URL(fileURLWithPath: "/keys/machina.keychain-db"))
		}
	}
}
