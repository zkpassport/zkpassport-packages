import Foundation

extension ZKPassport {
    /// The data read from one ID.
    public struct Document {
        let id: IdData
        /// The ID's photo as JPEG or PNG, for a face match.
        let faceImage: Data?
        /// Who the ID belongs to, for showing which ID is saved.
        public let summary: String
    }

    /// Reads an ID's chip over NFC and saves it on this phone, so the next check needs no scan. For a scan from
    /// the camera, other readings of the document number are tried too; not for details typed by hand.
    @MainActor
    public static func readDocument(_ scan: MrzScan, wereTyped: Bool = false) async throws -> Document {
        let passport = try await ChipReader.read(scan, wereTyped: wereTyped)
        guard let sod = passport.getDataGroup(.SOD)?.data, let dg1 = passport.getDataGroup(.DG1)?.data else {
            throw ChipReader.ReadError("The chip did not give all of its data. Please scan again.")
        }
        let stored = SecureStore.StoredPassport(
            payload: HandoffPayload(
                requestJSON: "",
                mrzKey: chipAccessKey(documentNumber: passport.documentNumber, dateOfBirth: passport.dateOfBirth,
                                      dateOfExpiry: passport.documentExpiryDate),
                firstName: passport.firstName.capitalized, lastName: passport.lastName.capitalized,
                nationality: passport.nationality, documentNumber: passport.documentNumber,
                dateOfBirth: passport.dateOfBirth, dateOfExpiry: passport.documentExpiryDate,
                documentType: passport.documentType, passiveAuthPassed: passport.passportDataNotTampered,
                dataGroupsRead: passport.dataGroupsRead.keys.map { "\($0)" }.sorted(), capturedAt: .now,
                gender: passport.gender, issuingCountry: passport.issuingAuthority),
            sod: Data(sod), dg1: Data(dg1),
            faceImage: passport.passportImage?.jpegData(compressionQuality: 0.95))
        SecureStore.save(stored)
        return Document(stored)
    }

    /// The ID read last on this phone, or nil.
    public static var savedDocument: Document? {
        SecureStore.load().map(Document.init)
    }

    public static func deleteSavedDocument() {
        SecureStore.clear()
    }
}

extension ZKPassport.Document {
    init(_ stored: SecureStore.StoredPassport) {
        let holder = stored.payload
        self.init(id: .chip(sod: stored.sod, dg1: stored.dg1, isTestDocument: false),
                  faceImage: stored.faceImage,
                  summary: "\(holder.firstName) \(holder.lastName), \(holder.nationality), expires \(holder.dateOfExpiry)")
    }
}

#if DEBUG
extension ZKPassport.Document {
    /// John Smith, a test passport that needs no NFC. Works only with requests in dev mode.
    public static var testPassport: Self {
        let john = DevPassports.all[0]
        return Self(id: .chip(sod: john.sod, dg1: john.dg1, isTestDocument: true), faceImage: nil,
                    summary: "\(john.displayName) (test passport)")
    }
}
#endif
