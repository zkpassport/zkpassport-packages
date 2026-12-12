import XCTest
import ZKPassportOpenSSL
@testable import ZKPassportChipReader

final class MalformedChipDataTests: XCTestCase {

    private let cmsWithoutCertificate = "MIIBuwYJKoZIhvcNAQcCoIIBrDCCAagCAQExDTALBglghkgBZQMEAgEwFAYJKoZIhvcNAQcBoAcEBTADAgEAMYIBfDCCAXgCAQEwKjASMRAwDgYDVQQDDAdUZXN0IERTAhRKDmCnUwXtm5DBs/9wcGGOn6ctJTALBglghkgBZQMEAgGggeQwGAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMTA1MTQwOTMzWjAvBgkqhkiG9w0BCQQxIgQgtWCDPW94evRhE7lqrU3VtdGuANzMac8wzJK+1lHFZhcweQYJKoZIhvcNAQkPMWwwajALBglghkgBZQMEASowCwYJYIZIAWUDBAEWMAsGCWCGSAFlAwQBAjAKBggqhkiG9w0DBzAOBggqhkiG9w0DAgICAIAwDQYIKoZIhvcNAwICAUAwBwYFKw4DAgcwDQYIKoZIhvcNAwICASgwCgYIKoZIzj0EAwIERzBFAiAfY11xmUUZCuVBe6IYg6aeG3HsWh7O7DGxpAXHC78YFgIhAPwS5NwbepTr4naxkLOp6808E8e38k0dhsBBRKpAhYJh"
    private let cmsWithCertificate = "MIIDPQYJKoZIhvcNAQcCoIIDLjCCAyoCAQExDTALBglghkgBZQMEAgEwFAYJKoZIhvcNAQcBoAcEBTADAgEAoIIBfTCCAXkwggEfoAMCAQICFEoOYKdTBe2bkMGz/3BwYY6fpy0lMAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB1Rlc3QgRFMwHhcNMjYxMTA1MTQwNzAyWhcNMjYxMTA2MTQwNzAyWjASMRAwDgYDVQQDDAdUZXN0IERTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEey52jYHOV8P9RXyVz6BpjLwNY4DED70UL/hL1tibpkpmyjPAoBpTi5bEPNcwZw8K/DtoVr2mw9PFv28Ef83f+KNTMFEwHQYDVR0OBBYEFFrVsImX6PaVHoO+AVOFArwGIfxVMB8GA1UdIwQYMBaAFFrVsImX6PaVHoO+AVOFArwGIfxVMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAN+E0wghaD3p5N5/LGl6IgmhBkiKhXf9OLiS9OREt3zfAiB1rSe5HnRjrpTBA7B2j51ikzryClPcgERWOEIOpuNWUzGCAX0wggF5AgEBMCowEjEQMA4GA1UEAwwHVGVzdCBEUwIUSg5gp1MF7ZuQwbP/cHBhjp+nLSUwCwYJYIZIAWUDBAIBoIHkMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEwNTE0MDkzM1owLwYJKoZIhvcNAQkEMSIEILVggz1veHr0YRO5aq1N1bXRrgDczGnPMMySvtZRxWYXMHkGCSqGSIb3DQEJDzFsMGowCwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcNAwcwDgYIKoZIhvcNAwICAgCAMA0GCCqGSIb3DQMCAgFAMAcGBSsOAwIHMA0GCCqGSIb3DQMCAgEoMAoGCCqGSM49BAMCBEgwRgIhAPh9MAyO6/0IYurV/bhr2zMWxaAHqER5FsqCMRN5dSJxAiEArgaZvWWnBD+fMffWHmKzHc1aThPk3QJEmhw0RssD8+c="
    private let ecPublicKeyDER = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEey52jYHOV8P9RXyVz6BpjLwNY4DED70UL/hL1tibpkpmyjPAoBpTi5bEPNcwZw8K/DtoVr2mw9PFv28Ef83f+A=="

    private func sodBytes(_ cmsBase64: String) throws -> [UInt8] {
        let der = [UInt8](Data(base64Encoded: cmsBase64)!)
        return [0x77] + (try toAsn1Length(der.count)) + der
    }

    func testWellFormedDG11Parses() throws {
        let name = Array("ZHANG<<SAN".utf8)
        let body: [UInt8] = [0x5C, 0x02, 0x5F, 0x0E, 0x5F, 0x0E, UInt8(name.count)] + name
        let dg = try DataGroup11([0x6B, UInt8(body.count)] + body)
        XCTAssertEqual(dg.fullName, "ZHANG<<SAN")
    }

    func testDG11WithValueLongerThanDataThrows() {
        XCTAssertThrowsError(try DataGroup11([0x6B, 0x07, 0x5C, 0x02, 0x5F, 0x0E, 0x5F, 0x0E, 0x0A, 0x5A]))
    }

    func testDG11EndingInsideTwoByteTagThrows() {
        XCTAssertThrowsError(try DataGroup11([0x6B, 0x05, 0x5C, 0x02, 0x5F, 0x0E, 0x5F]))
    }

    func testDataGroupWithNoLengthThrows() {
        XCTAssertThrowsError(try DataGroup11([0x6B]))
    }

    func testDataGroupWithTruncatedLongFormLengthThrows() {
        XCTAssertThrowsError(try DataGroup11([0x6B, 0x82, 0x01]))
    }

    func testSODHashParsingSkipsDataGroupNumbersOutsideLDS() throws {
        let dump = """
            0:d=0  hl=2 l=  60 cons: SEQUENCE
            5:d=2  hl=2 l=   9 prim: OBJECT            :sha256
           20:d=3  hl=2 l=   1 prim: INTEGER           :01
           23:d=3  hl=2 l=   2 prim: OCTET STRING      [HEX DUMP]:AABB
           30:d=3  hl=2 l=   1 prim: INTEGER           :20
           33:d=3  hl=2 l=   2 prim: OCTET STRING      [HEX DUMP]:CCDD
        """
        let (algo, hashes) = try NFCPassportModel().parseSODSignatureContent(dump)
        XCTAssertEqual(algo, "SHA256")
        XCTAssertEqual(hashes, [.DG1: "AABB"])
    }

    func testVerifyPassportWithEmbeddedCertificateExtractsIt() throws {
        let passport = NFCPassportModel()
        passport.addDataGroup(.SOD, dataGroup: try SOD(try sodBytes(cmsWithCertificate)))
        passport.verifyPassport(masterListURL: nil)
        XCTAssertTrue(passport.passportCorrectlySigned)
        XCTAssertNotNil(passport.documentSigningCertificate)
    }

    func testVerifyPassportWithoutEmbeddedCertificateRecordsAnError() throws {
        let passport = NFCPassportModel()
        passport.addDataGroup(.SOD, dataGroup: try SOD(try sodBytes(cmsWithoutCertificate)))
        passport.verifyPassport(masterListURL: nil)
        XCTAssertFalse(passport.passportCorrectlySigned)
        XCTAssertFalse(passport.verificationErrors.isEmpty)
    }

    func testECDSASignatureWithEmptyIntegerIsRejected() throws {
        let key = try XCTUnwrap(try OpenSSLUtils.readECPublicKey(data: [UInt8](Data(base64Encoded: ecPublicKeyDER)!)))
        defer { EVP_PKEY_free(key) }
        let signature: [UInt8] = [0x30, 0x04, 0x02, 0x00, 0x02, 0x00]
        XCTAssertFalse(OpenSSLUtils.verifySignature(data: [1, 2, 3], signature: signature, pubKey: key, digestType: "ecdsa-with-SHA256"))
    }

    func testASN1DumpTreeKeepsNesting() throws {
        let top = try XCTUnwrap(SimpleASN1DumpParser().parseLines(lines: [
            "    0:d=0  hl=2 l=  12 cons: SEQUENCE",
            "    2:d=1  hl=2 l=   6 cons: SEQUENCE",
            "    4:d=2  hl=2 l=   1 prim: INTEGER           :01",
            "    7:d=2  hl=2 l=   1 prim: INTEGER           :02",
            "   10:d=1  hl=2 l=   1 prim: INTEGER           :03",
        ]))
        XCTAssertEqual(top.getNumberOfChildren(), 2)
        XCTAssertEqual(top.getChild(0)?.getChild(1)?.value, "02")
        XCTAssertEqual(top.getChild(1)?.value, "03")
    }

    func testASN1DumpWithoutTopLevelItemReturnsNil() {
        XCTAssertNil(SimpleASN1DumpParser().parseLines(lines: [
            "    2:d=1  hl=2 l=   1 prim: INTEGER           :01",
        ]))
    }

    func testASN1DumpLineWithoutTypeParses() {
        let item = ASN1Item(line: "    0:d=0  hl=2 l=   0 prim:")
        XCTAssertEqual(item.type, "")
    }
}
