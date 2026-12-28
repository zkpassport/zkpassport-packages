package id.zkpassport.sdk.cameraread

import com.regula.documentreader.api.errors.DocumentReaderException

// Why a scan is refused, with the texts of the ZKPassport app
internal sealed class ScanRejection(val text: String) {
    data object NotFound : ScanRejection(
        "The document wasn't found in the frame. Keep only the page or side asked for inside the frame, with nothing over it, and try again."
    )
    data object MrzMissing : ScanRejection("The code lines (the ones with <<<) could not be read.")
    data object MrzFormat : ScanRejection(
        "The code lines on this card (the ones with <<<) are in a layout the app can't use yet."
    )
    data object MrzInvalid : ScanRejection(
        "The code lines (the ones with <<<) were not read correctly. Hold the document flat in even light and try again."
    )
    data object IssuerUnsupported : ScanRejection(
        "IDs from this issuer can't be added by camera. If you have another ID, such as a passport, add that instead."
    )
    data object DocumentType : ScanRejection("The document type was not recognised.")
    data object TextInvalid : ScanRejection("The printed details do not match the code lines (the ones with <<<).")
    data class TextUnread(val fields: List<String>) : ScanRejection(
        "Some printed details could not be read clearly: ${fields.joinToString(", ")}. Keep the whole page inside the frame, flat and in even light, with no glare over them, and try again."
    )
    data object SidesMismatch : ScanRejection(
        "The back of the card did not match its front. Scan both sides of the same card, front first."
    )
    data object PortraitMissing : ScanRejection(
        "The photo on the document could not be read. Keep the whole page with the photo in the frame, without glare on the photo, and try again."
    )
    data object ImageQuality : ScanRejection("The image was too blurry, dark or small. Hold the document flat in good light.")
    data object Occluded : ScanRejection(
        "Part of the page was covered. Hold the document by its edges and keep everything else off it."
    )
    data object Expired : ScanRejection("The document has expired.")
    data object DeviceIntegrity : ScanRejection(
        "This phone appears to be modified (jailbroken or rooted) or to be using a virtual camera, so IDs can't be added with the camera on it."
    )
    data object AuthenticityFailed : ScanRejection("The security features of the page could not be verified.")
    data object AuthenticityTimeout : ScanRejection(
        "The tilt check did not finish in time. When the app asks, pick the document up by its edges and tilt it slowly, following the animation, until it says it is done."
    )
    data object LeftFrame : ScanRejection(
        "The document moved out of the camera's view before the tilt check was done. Keep all of it inside the frame while you tilt it, then hold it still until the app moves on."
    )
    data object AuthenticityUnavailable : ScanRejection(
        "This version of the app can't verify the page's security features."
    )
    data object AuthenticityUnchecked : ScanRejection(
        "The app can't check this card's security features yet, so it can't be added with the camera."
    )
    data object DocumentNotLive : ScanRejection(
        "The picture looked like a copy of the page rather than the document itself. Flickering LED or dimmed lights put stripes across the picture that look the same: scan it in daylight or under a plain lamp, and try again."
    )
    data object NoCleanRead : ScanRejection(
        "The page could not be read cleanly. Lay it flat under even light, with nothing on it, and try again."
    )
}

internal class CameraReadException(message: String) : Exception(message) {
    constructor(rejections: List<ScanRejection>) : this(shownText(rejections))

    constructor(message: String, regulaError: DocumentReaderException?) :
        this(regulaError?.let { "$message: ${it.message} (code ${it.errorCode})" } ?: message)

    private companion object {
        // Misread code lines also disagree with the printed details and can carry a past date: one cause, one text
        val ScanRejection.comesFromMisreadMrz: Boolean
            get() = this == ScanRejection.TextInvalid || this is ScanRejection.TextUnread ||
                this == ScanRejection.SidesMismatch || this == ScanRejection.Expired

        fun shownText(rejections: List<ScanRejection>): String {
            val misread = ScanRejection.MrzInvalid in rejections
            val shown = if (misread) rejections.filterNot { it.comesFromMisreadMrz } else rejections
            return shown.joinToString("\n\n") { it.text }
        }
    }
}
