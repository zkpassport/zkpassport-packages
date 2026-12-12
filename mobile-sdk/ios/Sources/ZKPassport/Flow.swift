import SwiftUI
import UIKit

extension Request {
    /// Runs the whole check on the SDK's screens: what is asked, the ID (saved, scanned and read from its
    /// chip, or an Aadhaar QR code), a face scan when needed, and the proofs. Returns the proofs for the
    /// client's server. Throws `CancellationError` when the user closes it. With a `cameraReader`, a request
    /// whose service accepts IDs read by camera also offers an ID without a chip.
    @MainActor
    public func start(from presenter: UIViewController,
                      cameraReader: CameraIDReader? = nil) async throws -> ProofResult {
        guard !offeredIdTypes(cameraReader: cameraReader).isEmpty else {
            throw ZkPassportError.InvalidRequest(
                reason: "the request accepts only an ID read by camera, and start got no cameraReader")
        }
        // A screen that is still closing, such as a React Native modal, blocks the present until it is gone
        if let closingScreen = presenter.presentedViewController, closingScreen.isBeingDismissed,
           let closing = closingScreen.transitionCoordinator {
            await withCheckedContinuation { closed in
                closing.animate(alongsideTransition: nil) { _ in closed.resume() }
            }
        }
        // UIKit refuses to present from these without an error, and start would never return
        guard presenter.presentedViewController == nil, presenter.viewIfLoaded?.window != nil else {
            throw ZkPassportError.InvalidRequest(
                reason: "start needs a view controller on screen that is not showing or closing another screen")
        }
        // The scans and the proofs outlast a short screen timeout, and a locked phone loses the cloud prover's
        // connection. The client app may keep the screen on itself, so its setting comes back afterwards.
        let clientKeptScreenOn = UIApplication.shared.isIdleTimerDisabled
        UIApplication.shared.isIdleTimerDisabled = true
        defer { UIApplication.shared.isIdleTimerDisabled = clientKeptScreenOn }
        // The flow can close while its proofs run
        defer { cancel() }
        return try await withCheckedThrowingContinuation { continuation in
            var screen: FlowScreen?
            let flow = VerificationFlowView(request: self, cameraReader: cameraReader, flowController: { screen }) { outcome in
                // Only the first outcome counts: a scan can still deliver after the user closed the flow
                guard let shownScreen = screen else { return }
                screen = nil
                shownScreen.dismiss(animated: true) { continuation.resume(with: outcome) }
            }
            let controller = FlowScreen(rootView: flow)
            controller.onClosedByApp = {
                guard screen != nil else { return }
                screen = nil
                continuation.resume(throwing: CancellationError())
            }
            controller.modalPresentationStyle = .fullScreen
            screen = controller
            presenter.present(controller, animated: true)
        }
    }

    /// The accepted ID types the flow can read. A camera read also needs the client app's camera reader.
    fileprivate func offeredIdTypes(cameraReader: CameraIDReader?) -> [IdType] {
        acceptedIdTypes().filter { $0 != .cameraRead || cameraReader != nil }
    }

    /// Whether an ID of this type gets a face scan. The rule looks only at the ID type, so an ID with no data
    /// answers it.
    fileprivate func scansFace(_ idType: IdType) -> Bool {
        let emptyID: IdData = switch idType {
        case .chip: .chip(sod: Data(), dg1: Data(), isTestDocument: false)
        case .aadhaar: .aadhaar(signedData: Data(), signature: Data())
        case .cameraRead: .cameraRead(mrz: "", portrait: Data())
        }
        return facematchMode(id: emptyID) != nil
    }
}

/// Shows the flow, and tells when the client app closed it, for example by closing the screen below it.
final class FlowScreen: UIHostingController<VerificationFlowView> {
    var onClosedByApp: () -> Void = {}

    // The camera screens and the face checks expect the phone upright, as on Android
    override var supportedInterfaceOrientations: UIInterfaceOrientationMask { .portrait }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        // Off screen and not under a screen of its own, such as the camera reader's
        if view.window == nil && presentedViewController == nil { onClosedByApp() }
    }
}

/// The screens of `Request.start(from:)`, one step at a time.
struct VerificationFlowView: View {
    let request: Request
    let cameraReader: CameraIDReader?
    /// The view controller that shows the flow, which the camera reader shows its own screen from. Nil once the
    /// flow finished.
    let flowController: () -> UIViewController?
    let finish: (Result<ProofResult, Error>) -> Void

    private enum Step {
        case consent
        case savedDocument(ZKPassport.Document)
        case chooseIDType
        case scanMRZ
        case typeDetails(refused: MrzScan?)
        case readingChip
        case chipReadStopped(MrzScan, wereTyped: Bool)
        case scanAadhaar
        case readingByCamera(status: String)
        case faceScan(ZKPassport.Document)
        case proving(status: String)
        /// "Try again" goes on with the scanned ID when there is one
        case failed(Error, scannedID: ZKPassport.Document? = nil)
    }

    @State private var step = Step.consent

    private static let chipReadHint = "Hold the top of your phone flat against your ID and keep still until it finishes."

    var body: some View {
        ZStack {
            ZK.bgNavy.ignoresSafeArea()
            switch step {
            case .consent:
                RequestView(consent: request.consent(), onConfirm: chooseDocument,
                            onClose: { finish(.failure(CancellationError())) })
            case .savedDocument(let document):
                message(title: "Use your saved ID?", text: document.summary) {
                    // As in the App Clip: only the phone's owner may reuse the saved ID
                    primaryButton("Continue") {
                        Task { if await Biometrics.authenticate(reason: "Unlock your saved ID") { continueWith(document) } }
                    }
                    secondaryButton("Scan a different ID", action: scanNewID)
                }
            case .chooseIDType:
                ZStack(alignment: .topLeading) {
                    IDTypeList(offered: offeredIdTypes, onChoose: scan)
                    closeButton
                }
            case .scanMRZ:
                ZStack(alignment: .topLeading) {
                    ZKPassport.MRZScannerView { mrz in Task { await readChip(mrz, wereTyped: false) } }
                    backButton
                }
                .overlay(alignment: .bottom) { typeDetailsLink }
            case .typeDetails(let refused):
                ZStack(alignment: .topLeading) {
                    DetailsView(refused: refused) { typed in
                        primaryButton("Read the chip") {
                            if let typed { Task { await readChip(typed, wereTyped: true) } }
                        }
                        .disabled(typed == nil).opacity(typed == nil ? 0.4 : 1)
                        secondaryButton("Scan the ID again") { step = .scanMRZ }
                    }
                    backButton
                }
            case .readingChip:
                message(title: "Reading your ID", text: Self.chipReadHint, busy: true) {}
            case .chipReadStopped(let mrz, let wereTyped):
                message(title: "Scan the chip", text: Self.chipReadHint) {
                    primaryButton("Scan chip") { Task { await readChip(mrz, wereTyped: wereTyped) } }
                    secondaryButton("Scan the ID again") { step = .scanMRZ }
                }
            case .scanAadhaar:
                ZStack(alignment: .topLeading) {
                    AadhaarScanView(onScan: useAadhaar)
                    backButton
                }
            case .readingByCamera(let status):
                message(title: "Getting the camera ready", text: status, busy: true) {}
            case .faceScan(let document):
                ZStack(alignment: .topLeading) {
                    ZKPassport.FaceScanView(request: request, document: document) { result in
                        switch result {
                        case .success(let faceScan): Task { await prove(document, faceScan: faceScan) }
                        case .failure(let error): step = .failed(error)
                        }
                    }
                    closeButton
                }
            case .proving(let status):
                message(title: "Making your proof", text: status, busy: true) {}
            case .failed(let error, let scannedID):
                message(title: "Something went wrong",
                        text: (error as? ZkPassportError)?.message() ?? error.localizedDescription) {
                    primaryButton("Try again") {
                        if let scannedID { continueWith(scannedID) } else { chooseDocument() }
                    }
                    secondaryButton("Close") { finish(.failure(error)) }
                }
            }
        }
        // The background is navy in light mode too
        .environment(\.colorScheme, .dark)
    }

    /// The saved ID when it can answer the request. A face match needs the photo, which older saved IDs lack.
    private func chooseDocument() {
        if let saved = ZKPassport.savedDocument, request.acceptedIdTypes().contains(.chip),
           request.facematchMode(id: saved.id) == nil || saved.faceImage != nil {
            if request.facematchMode(id: saved.id) != nil { FaceMatcher.prepareModel() }
            step = .savedDocument(saved)
        } else {
            scanNewID()
        }
    }

    private var offeredIdTypes: [IdType] { request.offeredIdTypes(cameraReader: cameraReader) }

    private func scanNewID() {
        let offered = offeredIdTypes
        if offered.count == 1 {
            scan(offered[0])
        } else {
            step = .chooseIDType
        }
    }

    private func scan(_ idType: IdType) {
        // The model downloads while the ID is read, so the face scan does not wait for it
        if request.scansFace(idType) { FaceMatcher.prepareModel() }
        switch idType {
        case .chip: step = .scanMRZ
        case .aadhaar: step = .scanAadhaar
        case .cameraRead: Task { await readByCamera() }
        }
    }

    private func readByCamera() async {
        guard let cameraReader, let presenter = flowController() else { return }
        step = .readingByCamera(status: "")
        do {
            let read = try await cameraReader.read(from: presenter) { status in step = .readingByCamera(status: status) }
            continueWith(ZKPassport.Document(read))
        } catch is CancellationError {
            backToIDChoice()
        } catch {
            step = .failed(error)
        }
    }

    private func readChip(_ mrz: MrzScan, wereTyped: Bool) async {
        guard flowController() != nil else { return }
        step = .readingChip
        do {
            continueWith(try await ZKPassport.readDocument(mrz, wereTyped: wereTyped))
        } catch is CancellationError {
            step = .chipReadStopped(mrz, wereTyped: wereTyped)
        } catch is ChipReader.KeyRefused {
            step = .typeDetails(refused: mrz)
        } catch {
            step = .failed(error)
        }
    }

    /// An Aadhaar is not saved on the phone.
    private func useAadhaar(_ aadhaar: AadhaarQr) {
        guard let faceImage = aadhaar.faceImage else {
            step = .failed(ZKPassport.FaceScanError(
                reason: "We couldn't read the photo in this Aadhaar QR code, which the face check needs."))
            return
        }
        continueWith(ZKPassport.Document(id: .aadhaar(signedData: aadhaar.signedData, signature: aadhaar.signature),
                                         faceImage: faceImage, summary: aadhaar.name))
    }

    private func continueWith(_ document: ZKPassport.Document) {
        if request.facematchMode(id: document.id) != nil {
            step = .faceScan(document)
        } else {
            Task { await prove(document, faceScan: nil) }
        }
    }

    private func prove(_ document: ZKPassport.Document, faceScan: FaceScan?) async {
        guard flowController() != nil else { return }
        step = .proving(status: ProofProgress.gettingReady.message())
        do {
            let result = try await request.prove(document, faceScan: faceScan) { progress in
                Task { @MainActor in step = .proving(status: progress.message()) }
            }
            finish(.success(result))
        } catch {
            step = .failed(error, scannedID: isAboutTheID(error) ? nil : document)
        }
    }

    /// A failure that another try with the same ID would only repeat.
    private func isAboutTheID(_ error: Error) -> Bool {
        switch error as? ZkPassportError {
        case .UnsupportedId, .IdNotAccepted, .RequirementsNotMet: true
        default: false
        }
    }

    /// Back to the list of ID types, or to the request when the flow offers one type only.
    private func backToIDChoice() {
        step = offeredIdTypes.count == 1 ? .consent : .chooseIDType
    }

    private func message<Actions: View>(title: String, text: String, busy: Bool = false,
                                        @ViewBuilder actions: () -> Actions) -> some View {
        VStack(spacing: 16) {
            Spacer()
            if busy { ProgressView().tint(.white).padding(.bottom, 8) }
            Text(title).font(.system(size: 26, weight: .semibold)).foregroundColor(ZK.textNear)
            Text(text).font(.system(size: 16)).foregroundColor(ZK.textMuted).multilineTextAlignment(.center)
            Spacer()
            actions()
        }
        .padding(.horizontal, ZK.hPadding).padding(.bottom, 24)
    }

    private func primaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 18, weight: .semibold)).foregroundColor(.black)
                .frame(maxWidth: .infinity).frame(height: 56)
                .background(ZK.gold).clipShape(Capsule())
        }
    }

    private func secondaryButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action).font(.system(size: 16, weight: .medium)).foregroundColor(ZK.textSecondary)
    }

    private var typeDetailsLink: some View {
        Button("Enter details by hand") { step = .typeDetails(refused: nil) }
            .font(.system(size: 16, weight: .medium)).foregroundColor(.white)
            .padding(.horizontal, 20).padding(.vertical, 12)
            .background(.black.opacity(0.4), in: Capsule())
            // Above the camera's status line
            .padding(.bottom, 72)
    }

    private var closeButton: some View {
        Button { finish(.failure(CancellationError())) } label: {
            Image(systemName: "xmark").font(.system(size: 18, weight: .semibold)).foregroundColor(.white).padding(16)
        }
        .accessibilityLabel("Close")
    }

    private var backButton: some View {
        Button(action: backToIDChoice) {
            Image(systemName: "chevron.left").font(.system(size: 18, weight: .semibold)).foregroundColor(.white).padding(16)
        }
        .accessibilityLabel("Back")
    }
}

/// The ID types the flow can read. The cards are the App Clip's "Choose an ID type" list.
struct IDTypeList: View {
    let offered: [IdType]
    let onChoose: (IdType) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Choose an ID type")
                .font(.system(size: 26, weight: .semibold)).foregroundColor(ZK.textNear)
                .padding(.top, 64).padding(.bottom, 8)
            ForEach(offered, id: \.self) { idType in
                switch idType {
                case .chip:
                    card("Passport or ID card", "Scan the ID, then read its chip with your phone",
                         icon: "book.closed.fill") { onChoose(idType) }
                case .aadhaar:
                    card("Aadhaar", "Scan the Secure QR code on your Aadhaar card, letter or the mAadhaar app",
                         icon: "person.text.rectangle.fill") { onChoose(idType) }
                case .cameraRead:
                    card("My ID has no chip", "Scan your passport or ID card with the camera, then scan your face",
                         icon: "camera.fill") { onChoose(idType) }
                }
            }
        }
        .padding(.horizontal, ZK.hPadding)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func card(_ name: String, _ description: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 16) {
                Image(systemName: icon)
                    .font(.system(size: 18)).foregroundColor(ZK.bgNavy)
                    .frame(width: 40, height: 40)
                    .background(ZK.goldSolid, in: Circle())
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.system(size: 20, weight: .semibold)).foregroundColor(.white)
                    Text(description)
                        .font(.system(size: 12)).foregroundColor(ZK.textSecondary)
                        .multilineTextAlignment(.leading)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(ZK.gold)
            }
            .padding(16)
            .background(ZK.cardBorder, in: RoundedRectangle(cornerRadius: ZK.pillRadius))
        }
    }
}
