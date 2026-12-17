import UIKit

extension ZKPassport {
    /// What a camera read of an ID without a chip gives.
    public struct CameraRead {
        /// The lines of the machine-readable zone joined: 88 characters for a passport, 90 for a card.
        public let mrz: String
        /// The ID's photo, as PNG or JPEG.
        public let portrait: Data

        public init(mrz: String, portrait: Data) {
            self.mrz = mrz
            self.portrait = portrait
        }
    }
}

/// Reads an ID that has no chip with the camera, on its own screen, and checks that it is a real document.
/// The library `ZKPassportCameraRead` has one made with Regula's Document Reader.
public protocol CameraIDReader {
    /// Starts a download the camera needs, so the user waits less for it. Called once the user accepts a request that
    /// offers an ID without a chip. A failure shows only when `read` fails too.
    @MainActor func prepare()

    /// `onStatus` gets a short text for the SDK's waiting screen while the camera is not shown yet. Throws
    /// `CancellationError` when the user closes the camera, and an error with a message when the ID is refused.
    @MainActor func read(from presenter: UIViewController,
                         onStatus: @escaping @MainActor (String) -> Void) async throws -> ZKPassport.CameraRead
}

extension CameraIDReader {
    public func prepare() {}
}

extension ZKPassport.Document {
    init(_ read: ZKPassport.CameraRead) {
        self.init(id: .cameraRead(mrz: read.mrz, portrait: read.portrait), faceImage: read.portrait)
    }
}
