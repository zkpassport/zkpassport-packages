import CoreNFC
import XCTest
@testable import ZKPassportChipReader

final class RefusedKeyTests: XCTestCase {

    private let getChallenge: UInt8 = 0x84
    private let mutualAuthentication: UInt8 = 0x82
    private let setPACEKey: UInt8 = 0x22

    func testWrongKeyInBACIsRefused() async {
        let chip = FakeChip(answers: [mutualAuthentication: 0x6300])
        guard case .InvalidMRZKey = await readError(chip) else { return XCTFail("The key was refused") }
    }

    func testChipWithoutBACIsNotARefusedKey() async {
        let chip = FakeChip(answers: [getChallenge: 0x6D00])
        guard case .ResponseError(_, 0x6D, 0x00) = await readError(chip) else {
            return XCTFail("The chip never checked the key")
        }
    }

    func testKeyRefusedByPACEStaysRefusedOnAChipWithoutBAC() async {
        let chip = FakeChip(answers: [setPACEKey: 0x6300, getChallenge: 0x6D00], offersPACE: true)
        guard case .InvalidMRZKey = await readError(chip) else { return XCTFail("PACE refused the key") }
    }

    private func readError(_ chip: FakeChip) async -> PassportReaderError? {
        do {
            _ = try await PassportReader().startReading(tagReader: TagReader(tag: chip))
            return nil
        } catch {
            return error as? PassportReaderError
        }
    }
}

/// Answers every command with 9000, except the instructions in `answers`.
@objc(FakeChip)
private final class FakeChip: NSObject, NFCISO7816Tag {
    private let answers: [UInt8: UInt16]
    private let cardAccess: [UInt8]

    init(answers: [UInt8: UInt16], offersPACE: Bool = false) {
        self.answers = answers
        // PACE with ECDH, AES-128 and curve brainpoolP256r1
        cardAccess = offersPACE ? [
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07,
            0x02, 0x02, 0x04, 0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0D,
        ] : []
    }

    func sendCommand(apdu: NFCISO7816APDU, completionHandler: @escaping (Data, UInt8, UInt8, Error?) -> Void) {
        let statusWord = answers[apdu.instructionCode] ?? 0x9000
        completionHandler(statusWord == 0x9000 ? reply(to: apdu) : Data(), UInt8(statusWord >> 8), UInt8(statusWord & 0xFF), nil)
    }

    private func reply(to apdu: NFCISO7816APDU) -> Data {
        switch apdu.instructionCode {
        case 0xB0:
            let offset = Int(apdu.p1Parameter) << 8 | Int(apdu.p2Parameter)
            return Data(cardAccess.dropFirst(offset).prefix(apdu.expectedResponseLength))
        case 0x84: return Data(count: 8)
        default: return Data()
        }
    }

    // The rest of the protocol, which the reader does not use
    let initialSelectedAID = ""
    let identifier = Data()
    let historicalBytes: Data? = nil
    let applicationData: Data? = nil
    let proprietaryApplicationDataCoding = false
    let supportsPACE = false
    let type = __NFCTagType.iso7816Compatible
    let session: (any NFCReaderSessionProtocol)? = nil
    let isAvailable = true
    static let supportsSecureCoding = true
    init?(coder: NSCoder) { nil }
    func encode(with coder: NSCoder) {}
    func copy(with zone: NSZone? = nil) -> Any { self }
    func asNFCISO15693Tag() -> (any NFCISO15693Tag)? { nil }
    func asNFCISO7816Tag() -> (any NFCISO7816Tag)? { self }
    func asNFCFeliCaTag() -> (any NFCFeliCaTag)? { nil }
    func asNFCMiFareTag() -> (any NFCMiFareTag)? { nil }
    func queryNDEFStatus(completionHandler: @escaping (NFCNDEFStatus, Int, Error?) -> Void) {}
    func readNDEF(completionHandler: @escaping (NFCNDEFMessage?, Error?) -> Void) {}
    func writeNDEF(_ message: NFCNDEFMessage, completionHandler: @escaping (Error?) -> Void) {}
    func writeLock(completionHandler: @escaping (Error?) -> Void) {}
}
