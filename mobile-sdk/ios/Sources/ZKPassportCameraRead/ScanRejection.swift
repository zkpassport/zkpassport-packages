import Foundation

// Why a scan is refused, with the texts of the ZKPassport app
enum ScanRejection: Equatable {
    case notFound
    case mrzMissing
    case mrzFormat
    case mrzInvalid
    case issuerUnsupported
    case documentType
    case textInvalid
    case textUnread(fields: [String])
    case sidesMismatch
    case portraitMissing
    case imageQuality
    case occluded
    case expired
    case deviceIntegrity
    case authenticityFailed
    case authenticityTimeout
    case leftFrame
    case authenticityUnavailable
    case authenticityUnchecked
    case documentNotLive
    case noCleanRead

    var text: String {
        switch self {
        case .notFound:
            "The document wasn't found in the frame. Keep only the page or side asked for inside the frame, with nothing over it, and try again."
        case .mrzMissing:
            "The code lines (the ones with <<<) could not be read."
        case .mrzFormat:
            "The code lines on this card (the ones with <<<) are in a layout the app can't use yet."
        case .mrzInvalid:
            "The code lines (the ones with <<<) were not read correctly. Hold the document flat in even light and try again."
        case .issuerUnsupported:
            "IDs from this issuer can't be added by camera. If you have another ID, such as a passport, add that instead."
        case .documentType:
            "The document type was not recognised."
        case .textInvalid:
            "The printed details do not match the code lines (the ones with <<<)."
        case .textUnread(let fields):
            "Some printed details could not be read clearly: \(fields.joined(separator: ", ")). Keep the whole page inside the frame, flat and in even light, with no glare over them, and try again."
        case .sidesMismatch:
            "The back of the card did not match its front. Scan both sides of the same card, front first."
        case .portraitMissing:
            "The photo on the document could not be read. Keep the whole page with the photo in the frame, without glare on the photo, and try again."
        case .imageQuality:
            "The image was too blurry, dark or small. Hold the document flat in good light."
        case .occluded:
            "Part of the page was covered. Hold the document by its edges and keep everything else off it."
        case .expired:
            "The document has expired."
        case .deviceIntegrity:
            "This phone appears to be modified (jailbroken or rooted) or to be using a virtual camera, so IDs can't be added with the camera on it."
        case .authenticityFailed:
            "The security features of the page could not be verified."
        case .authenticityTimeout:
            "The tilt check did not finish in time. When the app asks, pick the document up by its edges and tilt it slowly, following the animation, until it says it is done."
        case .leftFrame:
            "The document moved out of the camera's view before the tilt check was done. Keep all of it inside the frame while you tilt it, then hold it still until the app moves on."
        case .authenticityUnavailable:
            "This version of the app can't verify the page's security features."
        case .authenticityUnchecked:
            "The app can't check this card's security features yet, so it can't be added with the camera."
        case .documentNotLive:
            "The picture looked like a copy of the page rather than the document itself. Flickering LED or dimmed lights put stripes across the picture that look the same: scan it in daylight or under a plain lamp, and try again."
        case .noCleanRead:
            "The page could not be read cleanly. Lay it flat under even light, with nothing on it, and try again."
        }
    }

    // Misread code lines also disagree with the printed details and can carry a past date: one cause, one text
    var comesFromMisreadMRZ: Bool {
        switch self {
        case .textInvalid, .textUnread, .sidesMismatch, .expired: true
        default: false
        }
    }
}

struct CameraReadError: LocalizedError {
    let errorDescription: String?

    init(_ message: String) {
        errorDescription = message
    }

    init(_ rejections: [ScanRejection]) {
        let shown = rejections.contains(.mrzInvalid) ? rejections.filter { !$0.comesFromMisreadMRZ } : rejections
        self.init(shown.map(\.text).joined(separator: "\n\n"))
    }

    init(_ message: String, underlyingError: Error?) {
        self.init(underlyingError.map { "\(message): \($0.localizedDescription) (code \(($0 as NSError).code))" } ?? message)
    }
}
