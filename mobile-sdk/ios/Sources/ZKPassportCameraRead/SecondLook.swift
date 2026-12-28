import DocumentReader
import UIKit
import ZKPassport

// When a passport passed everything but its code lines were misread, only
// those lines are read again instead of the whole scan. The page's own checks
// are the first scan's and are not repeated, so the new lines must be that
// page's: they may differ from the misread ones only in details the page also
// prints, and all of those must equal what was printed. The rules are in
// CodeLines.swift.

private let lookTimeout: TimeInterval = 25
private let lookText = "Hold over the two lines at the bottom"

extension DocumentReaderResults {
    /// The page was good and only its code lines kept it from passing.
    func onlyCodeLinesFailed(_ rejections: [ScanRejection]) -> Bool {
        // Lines of another length can't be compared mark by mark, so a second look could not be used
        joinedMRZ.count == 2 * CodeLines.lineLength
            && (rejections.contains(.mrzInvalid) || rejections.contains(.textInvalid))
            && rejections.allSatisfy { [.mrzFormat, .mrzInvalid, .issuerUnsupported, .textInvalid, .expired].contains($0) }
    }

    /// The new lines, if they belong to the page this scan passed.
    func codeLines(replacing first: String, with second: DocumentReaderResults) -> String? {
        guard second.status.detailsOptical.mrz == .ok, second.status.captureProcessIntegrity != .error,
              let lines = CodeLines(second.joinedMRZ),
              mrzExpired(lines.text) == false, cameraReadNamesAcceptedCountries(mrz: lines.text) else { return nil }
        var coded: [CodeLines.Detail: [String]] = [:]
        for detail in CodeLines.Detail.allCases {
            coded[detail] = detail.fields.map { second.values(of: $0, from: .mrzOCRExtended).first?.value ?? "" }
        }
        // The second look leaves the date format alone, so both scans and this mask agree
        let dateFormat = DocReader.shared.processParams.dateFormat ?? ""
        return page.accepts(lines, coded: coded, dateFormat: dateFormat, insteadOf: first) ? lines.text : nil
    }

    private var page: ScannedPage {
        var printed: [CodeLines.Detail: [[ScannedPage.Print]]] = [:]
        for detail in CodeLines.Detail.allCases {
            printed[detail] = detail.fields.map { type in
                values(of: type, from: .visualOCRExtended).map { .init(value: $0.value, confidence: $0.probability) }
            }
        }
        // As in ScanRules, a printed value that came out blank or garbled is not a fault. The five details
        // are held to more than that: each must have been read clearly.
        let faults = textResult.fields.filter { $0.isWrong && !$0.printedValueUnread }.map { field in
            ScannedPage.Fault(
                detail: CodeLines.Detail.allCases.first { $0.fields.contains(field.fieldType) }
                    ?? (field.fieldType == .ft_Surname_And_Given_Names ? .name
                        : field.fieldType == .ft_Issuing_State_Name ? .issuer : nil),
                fromLines: Self.fromLines.contains(field.fieldType),
                elsewhere: field.validityList.contains { $0.sourceType != .mrzOCRExtended && $0.status == .error })
        }
        let originDisagrees = textResult.fields.contains { field in
            [.ft_Issuing_State_Code, .ft_Nationality_Code].contains(field.fieldType) && field.comparisonStatus != .ok
                && field.values.contains { $0.sourceType == .visualOCRExtended && $0.probability >= ScannedPage.sureOfPrint }
        }
        return ScannedPage(printed: printed, faults: faults, textFailed: status.detailsOptical.text == .error,
                           originDisagrees: originDisagrees)
    }

    private func values(of type: FieldType, from source: ResultType) -> [DocumentReaderValue] {
        textResult.fields.filter { $0.fieldType == type }.flatMap(\.values).filter { $0.sourceType == source }
    }

    private static var fromLines: Set<FieldType> {
        [.ft_MRZ_Strings, .ft_Age, .ft_Document_Number_CheckDigit, .ft_Date_of_Birth_CheckDigit,
         .ft_Date_of_Expiry_CheckDigit, .ft_Optional_Data_CheckDigit, .ft_FinalCheckDigit]
    }
}

private extension DocumentReaderTextField {
    var isWrong: Bool { status == .error || validityStatus == .error || comparisonStatus == .error }
}

private extension CodeLines.Detail {
    var fields: [FieldType] {
        switch self {
        case .kind: [.ft_Document_Class_Code]
        case .issuer: [.ft_Issuing_State_Code]
        case .name: [.ft_Surname, .ft_Given_Names]
        case .number: [.ft_Document_Number]
        case .birth: [.ft_Date_of_Birth]
        case .sex: [.ft_Sex]
        case .expiry: [.ft_Date_of_Expiry]
        }
    }
}

/// Regula's camera screen once more, reading code lines and nothing else.
@MainActor
final class SecondLook {
    private let reader = DocReader.shared
    private var continuation: CheckedContinuation<DocumentReaderResults?, Error>?
    private var timer: Task<Void, Never>?
    // Which look is running: a late answer from an earlier one must not end it
    private var attempt = 0

    static var isAvailable: Bool {
        DocReader.shared.availableScenarios.contains { $0.identifier == RGL_SCENARIO_MRZ }
    }

    /// nil when the lines could not be read in time. Regula ends a look on
    /// whatever it read, so a poor read is looked at again while time is left.
    func run(from presenter: UIViewController) async throws -> DocumentReaderResults? {
        // The shared reader goes back to how it was, whatever the look comes to, once its camera screen has closed
        let putBack = keepSettings()
        let outcome: Result<DocumentReaderResults?, Error>
        do { outcome = .success(try await looks(from: presenter)) } catch { outcome = .failure(error) }
        // In a task of its own, so that a cancelled read waits for its screen as any other does
        await Task { @MainActor in
            for _ in 0..<30 where presenter.presentedViewController != nil {
                try? await Task.sleep(for: .milliseconds(100))
            }
        }.value
        putBack()
        try Task.checkCancellation()
        return try outcome.get()
    }

    private func looks(from presenter: UIViewController) async throws -> DocumentReaderResults? {
        let end = ContinuousClock.now + .seconds(lookTimeout)
        while ContinuousClock.now < end {
            guard let results = try await look(from: presenter, until: end) else { return nil }
            try Task.checkCancellation()
            if results.status.detailsOptical.mrz == .ok, CodeLines(results.joinedMRZ)?.isSound == true { return results }
        }
        return nil
    }

    private func look(from presenter: UIViewController, until end: ContinuousClock.Instant) async throws -> DocumentReaderResults? {
        // The first camera screen may still be closing
        for _ in 0..<30 where presenter.presentedViewController != nil {
            try await Task.sleep(for: .milliseconds(100))
        }
        guard presenter.presentedViewController == nil, ContinuousClock.now < end else { return nil }
        try Task.checkCancellation()
        configure()
        reader.startNewSession()
        attempt += 1
        let mine = attempt
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                timer = Task {
                    try? await Task.sleep(until: end, clock: .continuous)
                    if !Task.isCancelled { stop(mine, with: .success(nil)) }
                }
                let config = DocReader.ScannerConfig(scenario: RGL_SCENARIO_MRZ)
                reader.startScanner(presenter: presenter, config: config) { action, results, _ in
                    Task { @MainActor in
                        switch action {
                        case .cancel: self.finish(mine, .failure(CancellationError()))
                        case .complete, .processTimeout, .error: self.finish(mine, .success(results))
                        default: break
                        }
                    }
                }
            }
        } onCancel: {
            Task { @MainActor in self.stop(mine, with: .failure(CancellationError())) }
        }
    }

    // Ends a look from this side. The answer waits for the camera screen to close, so the settings are not put
    // back under it, but not for ever.
    private func stop(_ look: Int, with result: Result<DocumentReaderResults?, Error>) {
        guard look == attempt, continuation != nil else { return }
        reader.stopScanner { Task { @MainActor in self.finish(look, result) } }
        Task {
            try? await Task.sleep(for: .seconds(2))
            finish(look, result)
        }
    }

    private func finish(_ look: Int, _ result: Result<DocumentReaderResults?, Error>) {
        guard look == attempt else { return }
        timer?.cancel()
        continuation?.resume(with: result)
        continuation = nil
    }

    // Everything configure() changes, as it stood before the look
    private func keepSettings() -> () -> Void {
        let reader = self.reader, params = reader.processParams, quality = params.imageQA
        let multipage = params.multipageProcessing, hologram = params.checkHologram
        let authenticity = params.authenticityParams, custom = params.customParams
        let requiredText = params.checkRequiredTextFields, strict = params.strictImageQuality
        let occlusion = quality.occlusionCheck, expected = quality.expectedPass
        let timeout = params.timeout, fromDetect = params.timeoutFromFirstDetect, fromType = params.timeoutFromFirstDocType
        let integrity = params.checkCaptureProcessIntegrity, backend = params.backendProcessingConfig
        let texts = reader.localizationHandler
        let animation = reader.customization.showNextPageAnimation, status = reader.customization.status
        return {
            params.multipageProcessing = multipage
            params.checkHologram = hologram
            params.authenticityParams = authenticity
            params.customParams = custom
            params.checkRequiredTextFields = requiredText
            params.strictImageQuality = strict
            quality.occlusionCheck = occlusion
            quality.expectedPass = expected
            params.timeout = timeout
            params.timeoutFromFirstDetect = fromDetect
            params.timeoutFromFirstDocType = fromType
            params.checkCaptureProcessIntegrity = integrity
            params.backendProcessingConfig = backend
            reader.localizationHandler = texts
            reader.customization.showNextPageAnimation = animation
            reader.customization.status = status
        }
    }

    // Everything changed here is put back by keepSettings() when the look ends
    private func configure() {
        let params = reader.processParams
        params.multipageProcessing = false
        params.checkHologram = false
        params.authenticityParams = nil
        params.customParams = nil
        params.checkRequiredTextFields = false
        params.strictImageQuality = false
        params.imageQA.occlusionCheck = false
        params.imageQA.expectedPass = [.imageFocus]
        params.timeout = 0
        params.timeoutFromFirstDetect = 0
        params.timeoutFromFirstDocType = 0
        params.checkCaptureProcessIntegrity = true
        params.backendProcessingConfig = nil
        reader.localizationHandler = { $0.hasPrefix("str") ? lookText : nil }
        reader.customization.showNextPageAnimation = false
        reader.customization.status = lookText
    }
}
