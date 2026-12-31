import AVFoundation
import CoreImage
import CryptoKit
import DeviceCheck
import SwiftUI
import UIKit
import Vision

// Attested face capture result. For the real facematch flow, liveFaceprint + cosine
// carry the on-device match (face bytes never leave the device).
struct AttestedCapture {
    let jpeg: Data
    let keyId: String
    let attestation: Data
    let clientDataHash: Data
    let nonce: String
    var liveFaceprint: [Float] = []
    var cosine: Float = 0
}

// Front camera + Vision facematch capture, modeled on the full app: an oval frame that
// turns green once the face is centered AND matches the passport reference in real time
// (no instant snap). Strict mode adds a head-turn liveness step. `referenceFaceprint` is
// the passport (DG2) embedding; nil disables matching (dev diagnostics).
struct FaceCaptureView: UIViewControllerRepresentable {
    var clientDataHash: (_ jpeg: Data, _ nonce: String) -> Data = { jpeg, nonce in
        Data(SHA256.hash(data: jpeg + Data(nonce.utf8)))
    }
    var attest: Bool = true
    var requireLiveness: Bool = true
    var referenceFaceprint: [Float]? = nil
    var strictMode: Bool = false
    var onResult: (Result<AttestedCapture, Error>) -> Void
    func makeUIViewController(context: Context) -> FaceCaptureController {
        let c = FaceCaptureController()
        c.clientDataHash = clientDataHash; c.shouldAttest = attest
        c.requireLiveness = requireLiveness; c.referenceFaceprint = referenceFaceprint
        c.strictMode = strictMode; c.onResult = onResult
        return c
    }
    func updateUIViewController(_ vc: FaceCaptureController, context: Context) {}
}

final class FaceCaptureController: UIViewController, AVCaptureVideoDataOutputSampleBufferDelegate {
    var clientDataHash: ((Data, String) -> Data)?
    var shouldAttest = true
    var requireLiveness = true
    var referenceFaceprint: [Float]?
    var strictMode = false
    var onResult: ((Result<AttestedCapture, Error>) -> Void)?

    private enum Stage { case positioning, liveness, finalMatch, done }
    private var stage: Stage = .positioning
    private var heldFrames = 0            // consecutive good frames (hold-to-capture)
    private var bestJPEG: Data?
    private var bestFrontalJPEG: Data?   // the matched frontal frame, used for the face match

    // Strict-mode liveness: the user moves their head in a slow circle and ring
    // segments light up as each head angle is reached. A segment counts only when its
    // frame shows the same person as the matched frontal face. The Rust core holds the circle's rules.
    private let segmentCount = Int(headCirclePartCount())
    private var headCircle: HeadCircle?
    private var nextSegment = 0
    private var shownProgress: HeadCircleProgress?
    private var ringLayers: [CAShapeLayer] = []
    private let arrow = CAShapeLayer()
    private var ringGeometry = (center: CGPoint.zero, rx: CGFloat(0), ry: CGFloat(0))
    private let litColor = UIColor(red: 0.96, green: 0.80, blue: 0.36, alpha: 1)   // gold
    private let unlitColor = UIColor.white.withAlphaComponent(0.18)

    private static let savedScansKey = "id.zkpassport.sdk.faceScans"
    private let maxScanTime: CFTimeInterval = 60
    private var startedAt: CFTimeInterval = 0

    // Real-time matching state.
    private let matcher = FaceMatcher()
    private var embedding = false
    private var framesSinceEmbed = 6      // the first comparison starts at once
    private let comparisons = PhotoComparisons()
    private var matched: Bool { comparisons.enoughMatch() }
    // The last faceprint that matched the passport
    private var matchCosine: Float = 0
    private var liveFaceprint: [Float] = []
    private var lastFaceSeenAt: CFTimeInterval = 0
    // Vision loses the face for a moment at strong head tilts
    private let maxFaceGap: CFTimeInterval = 0.3

    private let session = AVCaptureSession()
    private let output = AVCaptureVideoDataOutput()
    private var preview: AVCaptureVideoPreviewLayer?
    private let oval = CAShapeLayer()
    private let dim = CAShapeLayer()
    private let promptBox = UIView()
    private let label = UILabel()
    private let matchingSpinner = UIActivityIndicatorView(style: .medium)
    private let queue = DispatchQueue(label: "facecapture")
    private var finished = false

    private var needsMatch: Bool { referenceFaceprint != nil }
    private var holdTarget: Int { needsMatch ? 10 : 8 }
    private var expectsFrontalFace: Bool { stage == .positioning || stage == .finalMatch }

    private func err(_ m: String) -> NSError { NSError(domain: "FaceCapture", code: 1, userInfo: [NSLocalizedDescriptionKey: m]) }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        setupLabel()
        AVCaptureDevice.requestAccess(for: .video) { [weak self] ok in
            guard let self else { return }
            guard ok else { self.finish(.failure(self.err("Camera permission denied"))); return }
            self.queue.async { self.configure() }
        }
    }

    override func viewWillDisappear(_ a: Bool) { super.viewWillDisappear(a); queue.async { if self.session.isRunning { self.session.stopRunning() } } }

    private func setupLabel() {
        promptBox.translatesAutoresizingMaskIntoConstraints = false
        promptBox.backgroundColor = UIColor(red: 0.03, green: 0.06, blue: 0.17, alpha: 0.82)
        promptBox.layer.cornerRadius = 18
        view.addSubview(promptBox)
        label.textColor = .white; label.font = .systemFont(ofSize: 22, weight: .regular)
        label.textAlignment = .center; label.numberOfLines = 0
        label.text = "Position your face in the oval"
        matchingSpinner.color = .white
        matchingSpinner.hidesWhenStopped = true
        let stack = UIStackView(arrangedSubviews: [label, matchingSpinner])
        stack.axis = .vertical; stack.spacing = 8; stack.alignment = .center
        stack.translatesAutoresizingMaskIntoConstraints = false
        promptBox.addSubview(stack)
        NSLayoutConstraint.activate([
            promptBox.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20),
            promptBox.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20),
            promptBox.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 12),
            stack.leadingAnchor.constraint(equalTo: promptBox.leadingAnchor, constant: 18),
            stack.trailingAnchor.constraint(equalTo: promptBox.trailingAnchor, constant: -18),
            stack.topAnchor.constraint(equalTo: promptBox.topAnchor, constant: 16),
            stack.bottomAnchor.constraint(equalTo: promptBox.bottomAnchor, constant: -16),
        ])
    }
    private func prompt(_ t: String, matching: Bool = false) {
        let text = NSAttributedString(string: t, attributes: [
            .font: UIFont.systemFont(ofSize: 22, weight: .semibold), .foregroundColor: UIColor.white,
        ])
        DispatchQueue.main.async {
            self.label.attributedText = text
            if matching { self.matchingSpinner.startAnimating() } else { self.matchingSpinner.stopAnimating() }
        }
    }

    private func configure() {
        session.beginConfiguration(); session.sessionPreset = .high
        guard let cam = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
              let input = try? AVCaptureDeviceInput(device: cam), session.canAddInput(input) else {
            finish(.failure(err("No front camera"))); return
        }
        session.addInput(input)
        output.setSampleBufferDelegate(self, queue: queue)
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        output.alwaysDiscardsLateVideoFrames = true
        if session.canAddOutput(output) { session.addOutput(output) }
        session.commitConfiguration()
        guard !needsMatch || saveScanStart() else {
            finish(.failure(err("Too many face scans. Please try again in a few minutes."))); return
        }
        session.startRunning()
        startedAt = CACurrentMediaTime()
        DispatchQueue.main.async { self.attachPreview(); self.prompt("Position your face in the oval") }
    }
    private func saveScanStart() -> Bool {
        let earlier = UserDefaults.standard.array(forKey: Self.savedScansKey) as? [UInt64] ?? []
        guard let scans = addFaceScan(earlierScans: earlier, now: UInt64(Date().timeIntervalSince1970)) else { return false }
        UserDefaults.standard.set(scans, forKey: Self.savedScansKey)
        return true
    }
    private func attachPreview() {
        let l = AVCaptureVideoPreviewLayer(session: session); l.videoGravity = .resizeAspectFill
        l.frame = view.bounds; view.layer.insertSublayer(l, at: 0); preview = l
        dim.fillRule = .evenOdd
        dim.fillColor = UIColor(red: 0.02, green: 0.04, blue: 0.12, alpha: 0.6).cgColor
        view.layer.insertSublayer(dim, above: l)
        oval.fillColor = UIColor.clear.cgColor
        oval.lineWidth = 5
        oval.strokeColor = UIColor.white.withAlphaComponent(0.6).cgColor
        view.layer.addSublayer(oval)
        // Liveness progress ring: one arc per segment, hidden until the liveness stage.
        for _ in 0..<segmentCount {
            let seg = CAShapeLayer()
            seg.fillColor = UIColor.clear.cgColor
            seg.lineWidth = 8
            seg.lineCap = .round
            seg.strokeColor = unlitColor.cgColor
            seg.isHidden = true
            view.layer.addSublayer(seg)
            ringLayers.append(seg)
        }
        arrow.fillColor = UIColor.clear.cgColor
        arrow.strokeColor = UIColor.white.cgColor
        arrow.lineWidth = 4; arrow.lineCap = .round; arrow.lineJoin = .round
        arrow.isHidden = true
        view.layer.addSublayer(arrow)
        layoutOval()
    }
    override func viewDidLayoutSubviews() { super.viewDidLayoutSubviews(); preview?.frame = view.bounds; layoutOval() }
    private func layoutOval() {
        let w = view.bounds.width * 0.68, h = w * 1.3
        let rect = CGRect(x: (view.bounds.width - w) / 2, y: (view.bounds.height - h) / 2 + 10, width: w, height: h)
        oval.path = UIBezierPath(ovalIn: rect).cgPath
        let cutout = UIBezierPath(rect: view.bounds)
        cutout.append(UIBezierPath(ovalIn: rect))
        dim.path = cutout.cgPath
        // Ring segments trace an oval just outside the face oval, one arc each with a gap.
        let center = CGPoint(x: rect.midX, y: rect.midY)
        ringGeometry = (center, w / 2 + 14, h / 2 + 14)
        let span = (2 * Double.pi) / Double(segmentCount)
        let gap = 0.16
        for (i, layer) in ringLayers.enumerated() {
            let start = Double(i) * span - Double.pi / 2 + gap / 2
            let path = UIBezierPath(arcCenter: .zero, radius: 1,
                                    startAngle: CGFloat(start), endAngle: CGFloat(start + span - gap),
                                    clockwise: true)
            path.apply(CGAffineTransform(scaleX: ringGeometry.rx, y: ringGeometry.ry))
            path.apply(CGAffineTransform(translationX: center.x, y: center.y))
            layer.path = path.cgPath
        }
        placeArrow()
    }

    /// Points the arrow outside the ring at the segment the user should move toward next.
    private func placeArrow() {
        let (center, rx, ry) = ringGeometry
        let angle = (Double(nextSegment) + 0.5) * (2 * Double.pi) / Double(segmentCount) - Double.pi / 2
        let chevron = UIBezierPath()
        chevron.move(to: CGPoint(x: -5, y: -9))
        chevron.addLine(to: CGPoint(x: 5, y: 0))
        chevron.addLine(to: CGPoint(x: -5, y: 9))
        chevron.apply(CGAffineTransform(rotationAngle: CGFloat(angle)))
        chevron.apply(CGAffineTransform(translationX: center.x + (rx + 24) * CGFloat(cos(angle)),
                                        y: center.y + (ry + 24) * CGFloat(sin(angle))))
        arrow.path = chevron.cgPath
    }

    private func show(_ progress: HeadCircleProgress) {
        shownProgress = progress
        // The ring's arrow shows where to move next: a text that changed with it could not be read while moving
        prompt("Move your head slowly in a circle and follow the arrow")
        nextSegment = Int(progress.nextPart)
        let next = nextSegment
        DispatchQueue.main.async {
            for (i, layer) in self.ringLayers.enumerated() {
                layer.isHidden = false
                layer.removeAnimation(forKey: "pulse")
                if progress.litParts[i] {
                    layer.strokeColor = self.litColor.cgColor
                } else if i == next {
                    layer.strokeColor = UIColor.white.cgColor
                    let pulse = CABasicAnimation(keyPath: "opacity")
                    pulse.fromValue = 1; pulse.toValue = 0.3
                    pulse.duration = 0.7; pulse.autoreverses = true; pulse.repeatCount = .infinity
                    layer.add(pulse, forKey: "pulse")
                } else {
                    layer.strokeColor = self.unlitColor.cgColor
                }
            }
            self.placeArrow()
            self.arrow.isHidden = false
        }
    }

    private func setOval(_ color: UIColor) {
        DispatchQueue.main.async { self.oval.strokeColor = color.cgColor }
    }

    func captureOutput(_ o: AVCaptureOutput, didOutput sb: CMSampleBuffer, from c: AVCaptureConnection) {
        guard !finished, stage != .done, let pb = CMSampleBufferGetImageBuffer(sb) else { return }
        if needsMatch, CACurrentMediaTime() - startedAt > maxScanTime {
            finished = true
            let neverMatched = liveFaceprint.isEmpty
            finish(.failure(neverMatched ? ZkPassportError.FaceDoesNotMatch : err("The face scan took too long. Please try again.")))
            return
        }
        let req = VNDetectFaceRectanglesRequest()
        // This revision reports the up/down tilt and gives all angles as smooth values; the ring needs both
        req.revision = VNDetectFaceRectanglesRequestRevision3
        try? VNImageRequestHandler(cvPixelBuffer: pb, orientation: .leftMirrored, options: [:]).perform([req])
        // A single, large-enough face must be present. Being centered is required except
        // during the head circle, where the head intentionally tilts off-center.
        guard let face = (req.results ?? []).first, (req.results ?? []).count == 1,
              faceIsCloseEnough(face: face.inFrame) else {
            setOval(.systemRed.withAlphaComponent(0.8))
            if stage == .positioning {
                heldFrames = 0; comparisons.clear()
                prompt("Center your face in the oval")
            } else if CACurrentMediaTime() - lastFaceSeenAt > maxFaceGap {
                restartFaceCheck()
            }
            return
        }
        lastFaceSeenAt = CACurrentMediaTime()
        let centered = faceIsCentered(face: face.inFrame)
        if expectsFrontalFace && !centered {
            heldFrames = 0; comparisons.clear()
            setOval(.systemRed.withAlphaComponent(0.8))
            prompt("Center your face in the oval")
            return
        }

        // Compare with the passport only while the face looks at the camera.
        if expectsFrontalFace, needsMatch, !embedding, framesSinceEmbed >= 6, let jpeg = jpeg(pb) {
            framesSinceEmbed = 0
            matchPassport(jpeg)
        } else {
            framesSinceEmbed += 1
        }

        switch stage {
        case .positioning:
            let good = !needsMatch || matched   // positioned AND (matched, if we have a reference)
            if good {
                setOval(.systemGreen)
                heldFrames += 1
                if strictMode && requireLiveness {
                    let circle = HeadCircle(start: headPose(face))
                    headCircle = circle
                    stage = .liveness
                    show(circle.progress())
                } else if heldFrames >= holdTarget {
                    bestJPEG = jpeg(pb)
                    capture()
                }
            } else {
                setOval(needsMatch ? .systemYellow : .systemGreen)
                prompt(needsMatch ? "Hold still, matching your photo…" : "Hold still", matching: needsMatch)
                heldFrames = 0
            }
        case .liveness:
            setOval(.systemGreen)
            guard let headCircle else { return }
            // As the head sweeps a circle it points at every ring segment in turn
            if let segment = headCircle.follow(pose: headPose(face)) {
                if !embedding, let jpeg = jpeg(pb) { confirmSegment(segment, jpeg) }
            } else if headCircle.progress() != shownProgress {
                show(headCircle.progress())
            }
        case .finalMatch:
            setOval(.systemYellow)
            prompt("Now look at the camera", matching: true)
        case .done: break
        }
    }

    private func confirmSegment(_ segment: UInt32, _ jpeg: Data) {
        let frontalFaceprint = liveFaceprint
        embedInBackground(jpeg) { faceprint in
            guard self.similarity(faceprint, frontalFaceprint) >= FaceMatcher.threshold,
                  let progress = self.headCircle?.light(part: segment) else { return }
            if progress.isComplete {
                for (i, isLit) in progress.litParts.enumerated() where isLit { self.lightSegment(i) }
                self.startFinalMatch()
            } else {
                self.show(progress)
            }
        }
    }

    private func startFinalMatch() {
        stage = .finalMatch
        comparisons.clear(); framesSinceEmbed = 6
        DispatchQueue.main.async {
            self.arrow.isHidden = true
            self.ringLayers.forEach { $0.removeAnimation(forKey: "pulse") }
        }
    }

    private func restartFaceCheck() {
        stage = .positioning
        comparisons.clear(); framesSinceEmbed = 6
        headCircle = nil
        DispatchQueue.main.async {
            self.ringLayers.forEach {
                $0.isHidden = true; $0.strokeColor = self.unlitColor.cgColor; $0.removeAnimation(forKey: "pulse")
            }
            self.arrow.isHidden = true
        }
        prompt("Center your face in the oval")
    }

    /// In the mirrored image a positive yaw points to the screen's right.
    private func headPose(_ face: VNFaceObservation) -> HeadPose {
        HeadPose(right: face.yaw?.doubleValue ?? 0, down: face.pitch?.doubleValue ?? 0)
    }

    private func lightSegment(_ i: Int) {
        guard i >= 0, i < ringLayers.count else { return }
        DispatchQueue.main.async { self.ringLayers[i].strokeColor = self.litColor.cgColor }
    }

    private func matchPassport(_ jpeg: Data) {
        guard let passportFaceprint = referenceFaceprint else { return }
        embedInBackground(jpeg) { faceprint in
            let cosine = self.similarity(faceprint, passportFaceprint)
            guard self.comparisons.add(similarity: cosine) else { return }
            self.liveFaceprint = faceprint
            self.matchCosine = cosine
            if self.matched && self.stage == .finalMatch {
                self.bestFrontalJPEG = jpeg
                self.capture()
            }
        }
    }

    private func embedInBackground(_ jpeg: Data, then handle: @escaping ([Float]) -> Void) {
        let startStage = stage
        embedding = true
        Task {
            defer { self.queue.async { self.embedding = false } }
            guard let faceprint = try? await matcher.embed(jpeg) else { return }
            self.queue.async {
                // A result from an earlier step must not count for the current one
                guard self.stage == startStage else { return }
                handle(faceprint)
            }
        }
    }

    private func similarity(_ a: [Float], _ b: [Float]) -> Float {
        a.count == b.count ? zip(a, b).reduce(0) { $0 + $1.0 * $1.1 } : 0
    }

    private func jpeg(_ pb: CVPixelBuffer) -> Data? {
        let ci = CIImage(cvPixelBuffer: pb).oriented(.leftMirrored)
        guard let cg = CIContext().createCGImage(ci, from: ci.extent) else { return nil }
        return UIImage(cgImage: cg).jpegData(compressionQuality: 0.85)
    }

    private func capture() {
        stage = .done; finished = true
        UserDefaults.standard.removeObject(forKey: Self.savedScansKey)
        setOval(.systemGreen); prompt("Got it")
        if shouldAttest { attest() } else {
            guard let jpeg = bestFrontalJPEG ?? bestJPEG else { finish(.failure(err("No frame"))); return }
            finish(.success(AttestedCapture(jpeg: jpeg, keyId: "", attestation: Data(), clientDataHash: Data(),
                                            nonce: "", liveFaceprint: liveFaceprint, cosine: matchCosine)))
        }
    }

    private func attest() {
        guard let jpeg = bestFrontalJPEG ?? bestJPEG else { finish(.failure(err("No frame"))); return }
        Task {
            let svc = DCAppAttestService.shared
            guard svc.isSupported else { finish(.failure(err("App Attest unsupported"))); return }
            let nonce = UUID().uuidString
            let hash = clientDataHash?(jpeg, nonce) ?? Data(SHA256.hash(data: jpeg + Data(nonce.utf8)))
            do {
                let keyId: String = try await withCheckedThrowingContinuation { c in
                    svc.generateKey { id, e in if let e { c.resume(throwing: e) } else { c.resume(returning: id ?? "") } }
                }
                let att: Data = try await withCheckedThrowingContinuation { c in
                    svc.attestKey(keyId, clientDataHash: hash) { o, e in if let e { c.resume(throwing: e) } else { c.resume(returning: o ?? Data()) } }
                }
                finish(.success(AttestedCapture(jpeg: jpeg, keyId: keyId, attestation: att, clientDataHash: hash,
                                                nonce: nonce, liveFaceprint: liveFaceprint, cosine: matchCosine)))
            } catch { finish(.failure(error)) }
        }
    }

    private func finish(_ r: Result<AttestedCapture, Error>) {
        guard onResult != nil else { return }
        let cb = onResult; onResult = nil
        DispatchQueue.main.async { self.queue.async { if self.session.isRunning { self.session.stopRunning() } }; cb?(r) }
    }
}

private extension VNFaceObservation {
    var inFrame: FaceInFrame {
        FaceInFrame(middleX: Double(boundingBox.midX), middleY: Double(boundingBox.midY), width: Double(boundingBox.width))
    }
}
