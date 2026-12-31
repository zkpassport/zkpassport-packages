import CoreNFC
import Foundation
import ZKPassportChipReader

/// Reads an ID's chip over NFC with the App Clip's retries: other readings of document number characters the
/// camera may have confused, and another try when iOS has not yet closed the previous NFC session.
@MainActor
enum ChipReader {
    struct ReadError: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    /// The chip refused every key made from the photo page details, so the details are wrong.
    struct KeyRefused: LocalizedError {
        let errorDescription: String? =
            "The chip did not accept the photo page details. Scan the two lines at the bottom again."
    }

    /// After a dropped read, smaller reads: some chips refuse the large ones
    private static var largeReadsFailed = false

    static func read(_ mrz: MrzScan, wereTyped: Bool) async throws -> NFCPassportModel {
        guard NFCReaderSession.readingAvailable else { throw ReadError("This phone can't read ID chips.") }
        let reader = PassportReader()
        // The camera may have confused characters of the document number
        let otherReadings = wereTyped ? [] : alternativeDocumentNumbers(documentNumber: mrz.documentNumber).prefix(2)
        let docNumbers = [mrz.documentNumber] + otherReadings
        for (reading, docNumber) in docNumbers.enumerated() {
            NSLog("ChipReader: reading %d of %d of the %@ document number: %@", reading + 1, docNumbers.count,
                  wereTyped ? "typed" : "scanned", documentNumberShape(documentNumber: docNumber))
            let key = chipAccessKey(documentNumber: docNumber, dateOfBirth: mrz.dateOfBirth, dateOfExpiry: mrz.dateOfExpiry)
            var sessionRetries = 0
            retry: while true {
                let start = Date()
                do {
                    reader.overrideNFCDataAmountToRead(amount: largeReadsFailed ? 0xA0 : 0xDF)
                    let passport = try await reader.readPassport(
                        mrzKey: key, tags: [.COM, .DG1, .DG2, .SOD], isPacePolling: false,
                        customDisplayMessage: nfcSheetText)
                    guard passport.passportDataNotTampered else {
                        throw ReadError("The chip's data does not match its signature. Please scan again.")
                    }
                    NSLog("ChipReader: read done")
                    return passport
                } catch let error as ReadError {
                    throw error
                } catch {
                    let seconds = Date().timeIntervalSince(start)
                    NSLog("ChipReader: read failed after %.1f s: %@", seconds, "\(error)")
                    switch NFCOutcome.classify(error) {
                    case .keyRejected:
                        // Let the session close, then try the next reading of the document number
                        try? await Task.sleep(nanoseconds: 1_500_000_000)
                        break retry
                    case .sessionBusy where seconds < 3 && sessionRetries < 4:
                        sessionRetries += 1
                        try? await Task.sleep(nanoseconds: 2_500_000_000)
                        continue retry
                    case .sessionBusy, .connectionLost:
                        largeReadsFailed = true
                        throw ReadError("Connection lost. Hold the top of your phone flat against the passport and keep still.")
                    case .canceled:
                        throw CancellationError()
                    case .terminal(let message):
                        largeReadsFailed = true
                        throw ReadError(message)
                    }
                }
            }
        }
        throw KeyRefused()
    }

    /// The NFC sheet's text for a failed read. Nil keeps the reader's own text.
    nonisolated private static func nfcSheetText(for message: NFCViewDisplayMessage) -> String? {
        guard case .error(let error) = message else { return nil }
        switch NFCOutcome.classify(error) {
        case .keyRejected: return "Details do not match. The chip did not accept the details of your ID."
        case .terminal(let reason): return reason
        case .connectionLost, .sessionBusy, .canceled: return nil
        }
    }

    /// Sorts an NFC read failure into what to do next. Moved from the App Clip's ClipFlowView.
    private enum NFCOutcome {
        case keyRejected      // BAC/PACE: MRZ-derived key wrong → next candidate / rescan
        case connectionLost   // recoverable: reconnect with the same MRZ
        case sessionBusy      // transient: prior session not torn down / terminated unexpectedly → retry same key
        case canceled         // user stopped the NFC sheet
        case terminal(String) // unrecoverable

        static func classify(_ error: Error) -> NFCOutcome {
            if let e = error as? PassportReaderError {
                switch e {
                case .ResponseError(_, let sw1, let sw2):
                    // 0x63xx / 0x6982 during authentication = wrong BAC key.
                    // Any other status word is a genuine chip/read fault.
                    if sw1 == 0x63 || (sw1 == 0x69 && sw2 == 0x82) { return .keyRejected }
                    return .terminal("Couldn't read the chip of your ID. Please try again.")
                case .InvalidMRZKey, .InvalidResponseChecksum,
                     .UnableToProtectAPDU, .UnableToUnprotectAPDU, .PACEError:
                    return .keyRejected
                case .TagConnectionLost, .ConnectionError, .TagNotValid,
                     .NoConnectedTag, .MoreThanOneTagFound:
                    return .connectionLost
                case .WiFiInterference:
                    // iOS also reports this while the previous read is still closing
                    return .sessionBusy
                case .UnexpectedError:
                    // Usually a 202 "terminated unexpectedly" - often a session
                    // teardown race between sequential reads; treat as retryable.
                    return .sessionBusy
                case .UserCanceled:
                    return .canceled
                case .NFCNotSupported:
                    return .terminal("NFC isn't available on this device.")
                case .NFCSystemFailure:
                    return .terminal("The NFC system needs a restart - please restart your phone and try again.")
                case .UnsupportedCipherAlgorithm, .UnsupportedMappingType, .ChipAuthenticationFailed,
                     .UnsupportedDataGroup, .NotImplemented, .NotYetSupported:
                    return .terminal("This document isn't supported yet.")
                default:
                    return .terminal(e.errorDescription ?? "Passport read failed.")
                }
            }
            // System-level NFC session errors (e.g. sheet dismissed, tag lost).
            if let nfc = error as? NFCReaderError {
                switch nfc.code {
                case .readerSessionInvalidationErrorUserCanceled:
                    return .canceled
                case .readerSessionInvalidationErrorSessionTerminatedUnexpectedly,
                     .readerSessionInvalidationErrorSystemIsBusy:
                    return .sessionBusy
                default:
                    return .connectionLost
                }
            }
            return .terminal(error.localizedDescription)
        }
    }
}
