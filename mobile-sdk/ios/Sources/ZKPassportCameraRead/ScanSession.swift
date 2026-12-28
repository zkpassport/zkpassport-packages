import AVFoundation
import DocumentReader
import UIKit

// How long the scanner may look for a page it can read
private let scanTimeout: TimeInterval = 90
// How long the tilt checks may take once they start
private let livenessTimeout: TimeInterval = 25
// How long after the tilt checks' own timeout the scan is stopped for them
private let tiltGrace: TimeInterval = 10
// Tilt checks that end with more than this much of their time left were cut short
private let tiltCutShortMargin: TimeInterval = 3
// A tilted ID turns by about 20 degrees at most in the picture and keeps about 80% of its width
private let maxTurnDegrees = 25.0
private let minWidthShare = 0.7
private let maxAway: Duration = .seconds(1)
// Regula gives no position for up to 1 s while it still reads the ID
private let maxUnseen: Duration = .seconds(3)

// A fingertip on the page's edge covers under 2% of it; a label pasted over a printed field covers more
private let maxOcclusionPart = 0.02
// Regula's default refuses a page held at 7 degrees; the checks read a page fine at a modest tilt
private let maxPerspectiveAngle = 15
// As on Android: once the card was tilted this far each way, Regula's checks can run on until their timeout
private let fullTiltDegrees = 8
// Regula's tilt checks can run up to 20 s after the card was tilted: after this long, a new text shows the scan is
// not stuck
private let stillCheckingDelay: Duration = .seconds(5)

// The app's background colour
private let navy = UIColor(red: 0x14 / 255, green: 0x22 / 255, blue: 0x62 / 255, alpha: 1)

private let tiltMessage = "Keep tilting slowly"
private let turnOverMessage = "Turn the card over"

// Regula's messages in simpler words, as the ZKPassport app says them
private let regulaMessages = [
    "strOcclusionOnDocument": "Keep your fingers on the edge",
    "strTiltDocument": tiltMessage,
    "strPresentNextPage": turnOverMessage,
]

// One scan on Regula's camera screen, set up as the ZKPassport app sets it up
@MainActor
final class ScanSession {
    private let reader = DocReader.shared
    private let twoSided: Bool
    private var continuation: CheckedContinuation<DocumentReaderResults, Error>?
    private var giveUpTimer: Task<Void, Never>?
    private var statusTimer: Task<Void, Never>?
    // The page index of the side shown: Regula's results hold the ID's position on every side read so far
    private var side = 0
    private var document: String { twoSided ? "card" : "passport" }
    // Regula asks to come closer while it already reads the ID, which takes seconds: users who moved closer then
    // held the ID too close for the tilt checks
    private var holdStill: String { "Hold the \(document) still" }
    private var stillChecking: String { "Still checking the \(document). Keep holding it still" }
    private var sideText = ""
    private var tiltChecksRunning = false
    // When this side's tilt checks started
    private var tiltStart: ContinuousClock.Instant?
    // Page numbers can't tell whose check ran out of time: Regula renumbers the sides once it knows the front
    private var timedOutChecksOnFirstSide = 0
    // Where this side was when its tilt checks started
    private var tiltStartPosition: DocumentPosition?
    private var awaySince: ContinuousClock.Instant?
    private var unseenSince: ContinuousClock.Instant?
    // Regula's results keep the position of the side already read
    private var positionsOfFirstSide = 0
    // Regula locks its own text when the tilt checks start, until the next side. From the tilt's start to the next
    // side's first frame, this text replaces Regula's.
    private var fixedText: String? {
        didSet {
            guard fixedText != oldValue else { return }
            fixedTextSetAt = .now
            showFixedText()
        }
    }
    private var fixedTextSetAt = ContinuousClock.now
    // Regula draws the border green only while it sees the ID, and loses it for a moment before it turns the
    // flashlight on: once a frame of this side shows the ID, the border stays green
    private var idFoundOnThisSide = false {
        didSet {
            reader.customization.cameraFrameDefaultColor = idFoundOnThisSide ? .systemGreen : .clear
            showMessages()
        }
    }

    init(twoSided: Bool) {
        self.twoSided = twoSided
    }

    func run(from presenter: UIViewController) async throws -> DocumentReaderResults {
        configureProcessing()
        configureCameraScreen()
        reader.startNewSession()
        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            giveUp(after: scanTimeout, with: .noCleanRead)
            let config = DocReader.ScannerConfig(scenario: RGL_SCENARIO_FULL_AUTH)
            reader.startScanner(presenter: presenter, config: config) { action, results, error in
                Task { @MainActor in self.handle(action, results, error) }
            }
        }
    }

    private func handle(_ action: DocReaderAction, _ results: DocumentReaderResults?, _ error: Error?) {
        guard continuation != nil else { return }
        let sideRead = action == .morePagesAvailable || action == .complete
        if (action == .process || sideRead) && tiltCutShort(results) || action == .process && movedAway(results) {
            stop(refusedWith: .leftFrame)
            return
        }
        switch action {
        case .process:
            // Regula also finds shapes that are not an ID, and on the next side the side already read, but knows the
            // document's type only for the right side of an ID
            if !idFoundOnThisSide, let results,
               results.documentPosition?.contains(where: { $0.pageIndex == side }) == true,
               results.documentType?.contains(where: { $0.pageIndex == side }) == true {
                idFoundOnThisSide = true
            }
            if tiltChecksRunning, !tiltNeeded(results) {
                tiltChecksRunning = false
                showMessages()
                fixedText = holdStill
            } else if fixedText == turnOverMessage {
                fixedText = nil
            }
        case .processWhiteFlashLight:
            // Regula turns the flashlight on only once it found the ID
            if !idFoundOnThisSide { idFoundOnThisSide = true }
            if tiltStart == nil {
                tiltStart = .now
                giveUp(after: livenessTimeout + tiltGrace, with: .authenticityTimeout)
            }
            tiltChecksRunning = true
            showMessages()
            fixedText = tiltMessage
        case .morePagesAvailable:
            // Regula reads either side first, and an ID card's code lines are on its back
            let backRead = results?.mrzPosition?.contains(where: { $0.pageIndex == side }) == true
            side += 1
            tiltStart = nil
            tiltStartPosition = nil
            unseenSince = nil
            positionsOfFirstSide = results?.documentPosition?.count ?? 0
            timedOutChecksOnFirstSide = timedOutChecks(results)
            idFoundOnThisSide = false
            askForSide(backRead ? "Now show the front of your ID card" : "Now show the back of your ID card")
            // Regula's own text for this is blocked while a fixed text shows
            fixedText = turnOverMessage
            giveUp(after: scanTimeout, with: .noCleanRead)
            // Regula's camera screen starts the next side itself: a second start left 9.11 without any frames
        case .cancel:
            finish(.failure(CancellationError()))
        case .complete, .processTimeout, .error:
            if let results {
                finish(.success(results))
            } else if let error {
                finish(.failure(CameraReadError("The \(document) could not be read", underlyingError: error)))
            } else {
                finish(.failure(CameraReadError("No passport data could be read. Try again with better lighting.")))
            }
        default:
            // Frames keep arriving until Regula stops
            break
        }
    }

    // While the tilt checks run, the seconds they have left count down behind the text, as in the ZKPassport app
    private func showFixedText() {
        statusTimer?.cancel()
        let heldStillForLong = fixedText == holdStill && fixedTextSetAt.duration(to: .now) >= stillCheckingDelay
        let text = heldStillForLong ? stillChecking : fixedText
        let secondsLeft = tiltStart.map { Int(livenessTimeout) - Int($0.duration(to: .now).components.seconds) } ?? 0
        guard let text, secondsLeft > 0 else {
            reader.customization.status = text
            return
        }
        reader.customization.status = "\(text) · \(secondsLeft)s"
        statusTimer = Task {
            try? await Task.sleep(for: .seconds(1))
            if !Task.isCancelled { showFixedText() }
        }
    }

    // Once the ID leaves the frame, Regula ends this side's tilt checks for good, with time left, and goes on without
    // them or waits for ever
    private func tiltCutShort(_ results: DocumentReaderResults?) -> Bool {
        guard let tiltStart, tiltStart.duration(to: .now) < .seconds(livenessTimeout - tiltCutShortMargin) else { return false }
        return timedOutChecks(results) > timedOutChecksOnFirstSide
    }

    private func timedOutChecks(_ results: DocumentReaderResults?) -> Int {
        (results?.authenticityResults?.checks ?? []).flatMap { $0.elements ?? [] }
            .filter { $0.elementDiagnose == .finishedByTimeout }.count
    }

    // Regula never says that the ID is gone: it waits for it, or goes on with anything else it takes for one, at
    // another place. A short misread does not count.
    private func movedAway(_ results: DocumentReaderResults?) -> Bool {
        guard tiltStart != nil else { return false }
        // The side shown comes first
        let positions = results?.documentPosition ?? []
        guard positions.count > positionsOfFirstSide, let position = positions.first else {
            let start = unseenSince ?? .now
            unseenSince = start
            return start.duration(to: .now) >= maxUnseen
        }
        unseenSince = nil
        let start = tiltStartPosition ?? position
        tiltStartPosition = start
        let turn = abs(position.angle - start.angle).truncatingRemainder(dividingBy: 360)
        let jumped = min(turn, 360 - turn) > maxTurnDegrees || position.size.width < start.size.width * minWidthShare
        awaySince = jumped ? awaySince ?? .now : nil
        return awaySince.map { $0.duration(to: .now) >= maxAway } ?? false
    }

    // Regula's frames carry the range the card was tilted through only while its tilt checks run
    private func tiltNeeded(_ results: DocumentReaderResults?) -> Bool {
        guard let raw = results?.rawResult,
              let min = jsonInt("docAngleMin", in: raw), let max = jsonInt("docAngleMax", in: raw) else { return false }
        return min > -fullTiltDegrees || max < fullTiltDegrees
    }

    private func jsonInt(_ key: String, in json: String) -> Int? {
        guard let valueStart = json.range(of: "\"\(key)\":")?.upperBound else { return nil }
        return Int(json[valueStart...].prefix { "-0123456789".contains($0) })
    }

    // A page Regula can never read cleanly would keep the camera open for ever
    private func giveUp(after seconds: TimeInterval, with reason: ScanRejection) {
        giveUpTimer?.cancel()
        giveUpTimer = Task {
            try? await Task.sleep(for: .seconds(seconds))
            if !Task.isCancelled { stop(refusedWith: reason) }
        }
    }

    private func stop(refusedWith reason: ScanRejection) {
        reader.stopScanner(nil)
        finish(.failure(CameraReadError([reason])))
    }

    private func finish(_ result: Result<DocumentReaderResults, Error>) {
        giveUpTimer?.cancel()
        statusTimer?.cancel()
        continuation?.resume(with: result)
        continuation = nil
    }

    private func configureProcessing() {
        let params = reader.processParams
        params.checkRequiredTextFields = true
        params.multipageProcessing = NSNumber(value: twoSided)
        // A covered part of the page only counts against the document in strict mode
        params.strictImageQuality = true
        params.imageQA.occlusionCheck = true
        let occlusion = ImageQA.OcclusionCheckParams()
        occlusion.maxOcclusionPart = NSNumber(value: maxOcclusionPart)
        params.imageQA.occlusionCheckParams = occlusion
        params.imageQA.angleThreshold = NSNumber(value: maxPerspectiveAngle)
        // The scanner keeps looking until a frame passes these. Glare is left out: a reflection off the laminate
        // in one corner would keep a real passport from ever passing.
        params.imageQA.expectedPass = [.imageResolution, .imageFocus, .imagePerspective, .imageBounds, .occlusion]
        params.timeoutLiveness = NSNumber(value: livenessTimeout)
        // Regula's own timeouts end a scan on whatever it saw last; the give-up timer ends it instead
        params.timeout = 0
        params.timeoutFromFirstDetect = 0
        params.timeoutFromFirstDocType = 0
        params.checkCaptureProcessIntegrity = true
        // The ID is read on the phone: no server processes it
        params.backendProcessingConfig = nil
        params.shouldReturnPackageForReprocess = false
        // Regula support's name for the check that looks for patched areas on the page
        params.customParams = ["checkDocLivenessNN": true]
        // The older switch for the tilt checks, kept until Regula confirms which one starts them
        params.checkHologram = true

        let authenticity = params.authenticityParams ?? .default()
        authenticity.useLivenessCheck = true
        authenticity.checkImagePatterns = true
        authenticity.checkPhotoEmbedding = true
        // Not available on a phone; off, so they can't drag the status down
        authenticity.checkExtMRZ = false
        authenticity.checkExtOCR = false
        authenticity.checkPhotoComparison = false
        authenticity.checkUVLuminiscence = false
        authenticity.checkIRB900 = false
        authenticity.checkFibers = false
        authenticity.checkIRVisibility = false
        authenticity.checkSecurityText = false
        authenticity.checkAxial = false
        let liveness = authenticity.livenessParams ?? .default()
        liveness.checkHolo = true
        liveness.checkOVI = true
        liveness.checkMLI = true
        liveness.checkED = true
        liveness.checkDynaprint = true
        liveness.checkGeometry = true
        liveness.checkBlackAndWhiteCopy = true
        authenticity.livenessParams = liveness
        params.authenticityParams = authenticity

        // The tilt checks need the background around the document, and at least 200 PPI on the page. The card-shaped
        // frame, as on Android and in Regula's own app: a whole-screen one showed the camera picture uncropped.
        reader.functionality.cameraFrame = .document
        reader.functionality.videoSessionPreset = .hd4K3840x2160
    }

    private func configureCameraScreen() {
        let buttons = reader.functionality
        buttons.showCaptureButton = false
        buttons.showCameraSwitchButton = false
        buttons.showSkipNextPageButton = false
        buttons.showTorchButton = true
        buttons.showCloseButton = true
        buttons.manualMultipageMode = false

        let screen = reader.customization
        // Regula keeps it between scans
        screen.status = nil
        screen.showStatusMessages = true
        screen.showHelpAnimation = false
        screen.showNextPageAnimation = twoSided
        screen.cameraPreviewBackgroundColor = navy
        screen.showBackgroundMask = true
        screen.backgroundMaskColor = navy
        // The 4K picture is shorter than the screen, so a see-through mask would end in a hard edge above the navy
        screen.backgroundMaskAlpha = 1
        // The border shows only once the scanner finds the ID. Green, as the face scan's oval when a face is right.
        screen.cameraFrameShapeType = .line
        screen.cameraFrameBorderWidth = 4
        screen.cameraFrameDefaultColor = .clear
        screen.cameraFrameActiveColor = .systemGreen
        screen.statusTextColor = .white
        screen.statusBackgroundColor = navy.withAlphaComponent(0.8)
        // Below a document held in the middle of the screen
        screen.statusPositionMultiplier = 1.45

        askForSide(twoSided ? "Show the front of your ID card" : "Show the photo page of your passport")
    }

    private func askForSide(_ text: String) {
        sideText = text
        tiltChecksRunning = false
        showMessages()
    }

    // Regula's texts ask to fit the ID into a frame the screen does not show, to hold the phone still before the ID
    // is in view, or to come closer while it already reads the ID. It also says them for shapes that are not the ID,
    // and for the side already read shown again (there also "hold straight").
    private func showMessages() {
        let text = tiltChecksRunning ? tiltMessage : idFoundOnThisSide ? holdStill : sideText
        var messages = regulaMessages.merging([
            "strLookingDocument": text,
            "strPlaceDocumentInFrame": text,
            "strDocumentTooSmall": text,
            "strKeepDeviceStill": text,
            "strPlaceDocumentCloser": text,
            "strProcessingDocument": text,
        ]) { $1 }
        if !idFoundOnThisSide { messages["strHoldDocumentStraight"] = sideText }
        // Regula may ask from its own thread, so the handler keeps its own copy
        reader.localizationHandler = { [messages] in messages[$0] }
    }
}
