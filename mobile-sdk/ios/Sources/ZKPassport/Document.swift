import Foundation

extension ZKPassport {
    /// The data read from one ID.
    public struct Document {
        let id: IdData
        /// The ID's photo as JPEG or PNG, for a face match.
        let faceImage: Data?
    }

    /// Reads an ID's chip over NFC. For a scan from the camera, other readings of the document number are tried
    /// too; not for details typed by hand.
    @MainActor
    public static func readDocument(_ scan: MrzScan, wereTyped: Bool = false) async throws -> Document {
        let passport = try await ChipReader.read(scan, wereTyped: wereTyped)
        guard let sod = passport.getDataGroup(.SOD)?.data, let dg1 = passport.getDataGroup(.DG1)?.data else {
            throw ChipReader.ReadError("The chip did not give all of its data. Please scan again.")
        }
        return Document(id: .chip(sod: Data(sod), dg1: Data(dg1), isTestDocument: false),
                        faceImage: passport.passportImage?.jpegData(compressionQuality: 0.95))
    }
}

#if DEBUG
extension ZKPassport.Document {
    /// John Smith, a test passport that needs no NFC. Works only with requests in dev mode.
    public static var testPassport: Self {
        let john = DevPassports.all[0]
        return Self(id: .chip(sod: john.sod, dg1: john.dg1, isTestDocument: true), faceImage: nil)
    }
}
#endif
