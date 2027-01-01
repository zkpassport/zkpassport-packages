import DocumentReader
import UIKit
import ZKPassport

/// Reads a passport or ID card without a chip with Regula's Document Reader, and checks that it is a real
/// document with the rules of the ZKPassport app. It changes the settings of Regula's shared reader and replaces
/// a database the app loaded for its own scans.
public final class RegulaCameraReader: CameraIDReader {
    public enum DocumentKind {
        case passport, idCard
    }

    private let licence: Data
    private var firstScanKind: DocumentKind?

    /// `licence` is the content of our Regula licence file. Regula accepts it only in an app whose bundle id it lists.
    public convenience init(licence: Data) {
        self.init(licence: licence, documentKind: nil)
    }

    /// Pass `documentKind` when the app already knows it, so the first scan does not ask the user. Later scans ask,
    /// since the user may want to try another ID.
    public init(licence: Data, documentKind: DocumentKind?) {
        self.licence = licence
        firstScanKind = documentKind
    }

    public func prepare() {
        Task { try? await RegulaDatabase.file() }
    }

    @MainActor
    public func read(from presenter: UIViewController,
                     onStatus: @escaping @MainActor (String) -> Void) async throws -> ZKPassport.CameraRead {
        let twoSided = if let firstScanKind { firstScanKind == .idCard } else { try await askIfTwoSided(from: presenter) }
        firstScanKind = nil
        try await prepareReader(onStatus: onStatus)
        let results = try await ScanSession(twoSided: twoSided).run(from: presenter)
        let rejections = results.rejections(twoSided: twoSided)
        guard rejections.isEmpty else {
            results.logRefusal(rejections)
            if !twoSided, results.onlyCodeLinesFailed(rejections), SecondLook.isAvailable,
               let portrait = results.portraitField?.value.pngData(),
               let second = try await SecondLook().run(from: presenter),
               let lines = results.codeLines(replacing: results.joinedMRZ, with: second) {
                return ZKPassport.CameraRead(mrz: lines, portrait: portrait)
            }
            throw CameraReadError(rejections)
        }
        guard let portrait = results.portraitField?.value.pngData() else { throw CameraReadError([.portraitMissing]) }
        return ZKPassport.CameraRead(mrz: results.joinedMRZ, portrait: portrait)
    }

    // A card has its portrait on the front and its MRZ on the back, so both sides are read
    @MainActor
    private func askIfTwoSided(from presenter: UIViewController) async throws -> Bool {
        try await withCheckedThrowingContinuation { continuation in
            let sheet = UIAlertController(title: "What do you want to scan?", message: nil,
                                          preferredStyle: .actionSheet)
            sheet.addAction(UIAlertAction(title: "Passport", style: .default) { _ in
                continuation.resume(returning: false)
            })
            sheet.addAction(UIAlertAction(title: "ID card", style: .default) { _ in
                continuation.resume(returning: true)
            })
            sheet.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in
                continuation.resume(throwing: CancellationError())
            })
            // An iPad shows the sheet as a popover, which needs a place to point at
            sheet.popoverPresentationController?.sourceView = presenter.view
            sheet.popoverPresentationController?.sourceRect = CGRect(origin: presenter.view.center, size: .zero)
            presenter.present(sheet, animated: true)
        }
    }

    @MainActor
    private func prepareReader(onStatus: @escaping @MainActor (String) -> Void) async throws {
        let reader = DocReader.shared
        if !reader.isDocumentReaderIsReady || reader.version?.database.databaseID != RegulaDatabase.id {
            try await loadDatabaseAndStart(onStatus: onStatus)
            // Regula keeps the database it loaded first, so another one is removed before ours can load
            if let loaded = reader.version?.database.databaseID, loaded != RegulaDatabase.id {
                _ = try? await reader.removeDatabase()
                reader.deinitializeReader()
                try await loadDatabaseAndStart(onStatus: onStatus)
            }
        }
        guard reader.availableScenarios.contains(where: { $0.identifier == RGL_SCENARIO_FULL_AUTH }) else {
            throw CameraReadError([.authenticityUnavailable])
        }
    }

    @MainActor
    private func loadDatabaseAndStart(onStatus: @escaping @MainActor (String) -> Void) async throws {
        let reader = DocReader.shared
        onStatus("Almost ready...")
        let database = try await databaseFile(onStatus: onStatus)
        onStatus("Almost ready...")
        let config = DocReader.Config(license: licence)
        // The licence ships with the app, so there is nothing to fetch online
        config.licenseUpdateCheck = false
        config.databasePath = database.path
        try await regulaStep(failure: "The document reader could not start") { completion in
            reader.initializeReader(config: config, completion: completion)
        }
    }

    @MainActor
    private func databaseFile(onStatus: @escaping @MainActor (String) -> Void) async throws -> URL {
        RegulaDatabase.onProgress = { done in onStatus("Loading… \(Int(done * 100))%") }
        defer { RegulaDatabase.onProgress = { _ in } }
        do {
            return try await RegulaDatabase.file()
        } catch {
            throw CameraReadError("The document database could not be loaded", underlyingError: error)
        }
    }
}

// Regula reports the result of a start-up step once, as a flag and its own error
@MainActor
private func regulaStep(failure: String,
                        _ step: (@escaping @Sendable (Bool, Error?) -> Void) -> Void) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        step { succeeded, error in
            if succeeded {
                continuation.resume()
            } else {
                continuation.resume(throwing: CameraReadError(failure, underlyingError: error))
            }
        }
    }
}
