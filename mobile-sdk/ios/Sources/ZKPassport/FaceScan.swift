import DeviceCheck
import SwiftUI

extension ZKPassport {
    /// Camera view for a request that asks for a face match: matches the user's face to the ID's photo on
    /// this phone. Strict mode adds a head turn. Downloads the face model on first use. The face scan it
    /// gives is signed by Apple for the app that runs the SDK: pass it to `prove`.
    public struct FaceScanView: View {
        let mode: FacematchMode
        let document: Document
        let onScan: (Result<FaceScan, Error>) -> Void
        @State private var idPhotoFaceprint: [Float]?

        public init(request: Request, document: Document, onScan: @escaping (Result<FaceScan, Error>) -> Void) {
            mode = request.facematchMode(id: document.id) ?? .strict
            self.document = document
            self.onScan = onScan
        }

        public var body: some View {
            Group {
                if let idPhotoFaceprint {
                    FaceCaptureView(attest: false, requireLiveness: mode == .strict,
                                    referenceFaceprint: idPhotoFaceprint, strictMode: mode == .strict) { result in
                        switch result {
                        case .success(let capture):
                            Task { await sign(capture, idPhotoFaceprint: idPhotoFaceprint) }
                        case .failure(let error):
                            onScan(.failure(error))
                        }
                    }
                    .ignoresSafeArea()
                } else {
                    ProgressView("Preparing the face check…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .task { await loadIdPhotoFaceprint() }
        }

        /// The faceprint of the ID's photo, which the camera matches the live face against.
        private func loadIdPhotoFaceprint() async {
            guard let faceImage = document.faceImage else {
                return onScan(.failure(FaceScanError(reason: "We couldn't read the photo on this ID's chip, which the face check needs.")))
            }
            do {
                idPhotoFaceprint = try await FaceMatcher().embed(faceImage)
            } catch {
                onScan(.failure(error))
            }
        }

        /// Asks Apple to sign the match result for this app, as the App Clip does.
        private func sign(_ capture: AttestedCapture, idPhotoFaceprint: [Float]) async {
            do {
                let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
                let signedData = try facematchClientData(result: FacematchResult(
                    appVersion: appVersion, mode: mode, id: document.id, idPhotoFaceprint: idPhotoFaceprint,
                    similarity: capture.cosine, threshold: FaceMatcher.threshold))
                let appAttest = DCAppAttestService.shared
                guard appAttest.isSupported else {
                    throw FaceScanError(reason: "This phone cannot confirm the face check.")
                }
                let newKeyId = try await appAttest.generateKey()
                let attestation = try await appAttest.attestKey(newKeyId, clientDataHash: signedData.hashToAttest)
                onScan(.success(.appAttest(attestation: attestation, clientData: signedData.clientData)))
            } catch {
                onScan(.failure(error))
            }
        }
    }

    public struct FaceScanError: LocalizedError {
        let reason: String
        public var errorDescription: String? { reason }
    }
}
