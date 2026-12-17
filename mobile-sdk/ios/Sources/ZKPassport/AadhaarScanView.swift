import AVFoundation
import SwiftUI
import UIKit

/// Camera screen that reads an Aadhaar Secure QR code. The App Clip's QR scan screen, kept to what an
/// Aadhaar needs: its code has small modules, so it is read at full resolution, close up.
struct AadhaarScanView: View {
    let onScan: (AadhaarQr) -> Void

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            AadhaarCameraView(onFound: onScan).ignoresSafeArea()

            GeometryReader { geo in
                let side = min(geo.size.width, geo.size.height) * 0.68
                let center = CGPoint(x: geo.size.width / 2, y: geo.size.height * 0.44)
                ZStack {
                    // Dimmed surround with a clear square window punched out.
                    Color.black.opacity(0.45)
                        .mask(
                            Rectangle()
                                .overlay(
                                    RoundedRectangle(cornerRadius: 16)
                                        .frame(width: side, height: side)
                                        .position(center)
                                        .blendMode(.destinationOut)
                                )
                                .compositingGroup()
                        )

                    CornerBrackets()
                        .stroke(ZK.gold, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .frame(width: side, height: side)
                        .position(center)

                    VStack(spacing: 4) {
                        Text("Scan the QR code on your Aadhaar card, letter or in the mAadhaar app")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundColor(.white)
                        Text("Tap the code to focus")
                            .font(.system(size: 13))
                            .foregroundColor(.white.opacity(0.7))
                    }
                        .multilineTextAlignment(.center)
                        .padding(12)
                        .background(.black.opacity(0.55))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .padding(.horizontal, 28)
                        .position(x: geo.size.width / 2, y: center.y + side / 2 + 44)
                }
            }
            // The whole overlay, so the window and the corner marks share one coordinate space
            .ignoresSafeArea()
            // Taps reach the camera, which focuses where the user taps
            .allowsHitTesting(false)
        }
    }
}

/// Camera preview that reports the first Aadhaar QR code it sees.
private struct AadhaarCameraView: UIViewControllerRepresentable {
    let onFound: (AadhaarQr) -> Void

    func makeUIViewController(context: Context) -> AadhaarCameraViewController {
        let controller = AadhaarCameraViewController()
        controller.onFound = onFound
        return controller
    }

    func updateUIViewController(_ uiViewController: AadhaarCameraViewController, context: Context) {}
}

private final class AadhaarCameraViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onFound: ((AadhaarQr) -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var device: AVCaptureDevice?
    private var zoomAtPinchStart: CGFloat = 1
    private let focusRing = UIView()
    private var delivered = false
    private let statusLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        statusLabel.textColor = .white
        statusLabel.font = .preferredFont(forTextStyle: .footnote)
        statusLabel.numberOfLines = 0
        statusLabel.textAlignment = .center
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(statusLabel)
        NSLayoutConstraint.activate([
            statusLabel.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            statusLabel.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),
            statusLabel.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])

        AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
            DispatchQueue.main.async {
                granted
                    ? self?.configureSession()
                    : (self?.statusLabel.text = "Camera access is off. Allow it for this app in Settings, then come back and try again.")
            }
        }
    }

    private func configureSession() {
        // The multi-camera device switches to its close-up lens by itself
        guard let device = AVCaptureDevice.default(.builtInTripleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device) else {
            statusLabel.text = "No camera available"
            return
        }

        session.beginConfiguration()
        if session.canSetSessionPreset(.hd4K3840x2160) { session.sessionPreset = .hd4K3840x2160 }
        if session.canAddInput(input) { session.addInput(input) }
        self.device = device
        if (try? device.lockForConfiguration()) != nil {
            // A multi-camera device starts on its ultra-wide lens (zoom 1); the first switch-over
            // factor is the main lens's 1x, where a code fills enough of the frame to read
            if let mainLens = device.virtualDeviceSwitchOverVideoZoomFactors.first {
                device.videoZoomFactor = CGFloat(truncating: mainLens)
            }
            if device.isFocusModeSupported(.continuousAutoFocus) { device.focusMode = .continuousAutoFocus }
            if device.isAutoFocusRangeRestrictionSupported { device.autoFocusRangeRestriction = .near }
            device.unlockForConfiguration()
        }

        let output = AVCaptureMetadataOutput()
        if session.canAddOutput(output) { session.addOutput(output) }
        // metadataObjectTypes must be set AFTER the output is added to the session.
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = output.availableMetadataObjectTypes.contains(.qr) ? [.qr] : []
        session.commitConfiguration()

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.insertSublayer(preview, at: 0)
        previewLayer = preview

        focusRing.frame = CGRect(x: 0, y: 0, width: 72, height: 72)
        focusRing.layer.cornerRadius = 36
        focusRing.layer.borderWidth = 2
        focusRing.layer.borderColor = UIColor.white.cgColor
        focusRing.alpha = 0
        focusRing.isUserInteractionEnabled = false
        view.addSubview(focusRing)
        view.addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(focus(_:))))
        view.addGestureRecognizer(UIPinchGestureRecognizer(target: self, action: #selector(zoom(_:))))

        DispatchQueue.global(qos: .userInitiated).async { [session] in session.startRunning() }
    }

    @objc private func focus(_ tap: UITapGestureRecognizer) {
        guard let device, let previewLayer else { return }
        let point = tap.location(in: view)
        let devicePoint = previewLayer.captureDevicePointConverted(fromLayerPoint: point)
        if (try? device.lockForConfiguration()) != nil {
            if device.isFocusPointOfInterestSupported, device.isFocusModeSupported(.autoFocus) {
                device.focusPointOfInterest = devicePoint
                device.focusMode = .autoFocus
            }
            if device.isExposurePointOfInterestSupported, device.isExposureModeSupported(.continuousAutoExposure) {
                device.exposurePointOfInterest = devicePoint
                device.exposureMode = .continuousAutoExposure
            }
            device.unlockForConfiguration()
        }
        focusRing.center = point
        focusRing.alpha = 1
        focusRing.transform = CGAffineTransform(scaleX: 1.3, y: 1.3)
        UIView.animate(withDuration: 0.2) { self.focusRing.transform = .identity }
        UIView.animate(withDuration: 0.4, delay: 0.6) { self.focusRing.alpha = 0 }
    }

    @objc private func zoom(_ pinch: UIPinchGestureRecognizer) {
        guard let device else { return }
        if pinch.state == .began { zoomAtPinchStart = device.videoZoomFactor }
        let factor = min(max(zoomAtPinchStart * pinch.scale, device.minAvailableVideoZoomFactor),
                         min(device.maxAvailableVideoZoomFactor, 12))
        if (try? device.lockForConfiguration()) != nil {
            device.videoZoomFactor = factor
            device.unlockForConfiguration()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning { DispatchQueue.global(qos: .userInitiated).async { [session] in session.stopRunning() } }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !delivered,
              let code = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              code.type == .qr,
              let text = code.stringValue, let aadhaar = parseAadhaarQr(qrText: text) else { return }
        delivered = true
        DispatchQueue.global(qos: .userInitiated).async { [session] in session.stopRunning() }
        onFound?(aadhaar)
    }
}
