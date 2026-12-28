package id.zkpassport.sdk

import android.app.Activity
import android.content.Context
import id.zkpassport.sdk.core.IdData

/** What a camera read of an ID without a chip gives. */
class CameraRead(
    /** The lines of the machine-readable zone joined: 88 characters for a passport, 90 for a card. */
    val mrz: String,
    /** The ID's photo, as JPEG or PNG. */
    val portrait: ByteArray,
)

/**
 * Reads an ID that has no chip with the camera, on its own screen, and checks that it is a real document. The
 * library `camera-read` has one made with Regula's Document Reader.
 */
interface CameraIdReader {
    /**
     * Starts a download the camera needs, so the user waits less for it. Called once the user accepts a request that
     * offers an ID without a chip. A failure shows only when `read` fails too.
     */
    fun prepare(context: Context) {}

    /**
     * `onStatus` gets a short text for the SDK's waiting screen while the camera is not shown yet. Throws
     * `CancellationException` when the user closes the camera, and an exception with a message when the ID is refused.
     */
    suspend fun read(activity: Activity, onStatus: (String) -> Unit): CameraRead
}

/** A camera read is not saved on the phone. */
internal fun Document(read: CameraRead) =
    Document(IdData.CameraRead(mrz = read.mrz, portrait = read.portrait), faceImage = read.portrait)
