package id.zkpassport.sdk

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import com.gemalto.jp2.JP2Decoder
import id.zkpassport.sdk.core.AadhaarQr
import java.io.ByteArrayOutputStream

/**
 * The photo as JPEG, for the face match. The face fills the small photo, which the face detector cannot read, so the
 * photo is enlarged on a white margin as in the ZKPassport app. Null when the photo cannot be decoded.
 */
internal val AadhaarQr.faceImage: ByteArray?
    get() {
        val decoded = decodedPhoto() ?: return null
        val side = 480
        val scale = side / 2f / maxOf(decoded.width, decoded.height)
        val width = decoded.width * scale
        val height = decoded.height * scale
        val framed = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
        Canvas(framed).apply {
            drawColor(android.graphics.Color.WHITE)
            val place = RectF((side - width) / 2, (side - height) / 2, (side + width) / 2, (side + height) / 2)
            drawBitmap(decoded, null, place, Paint(Paint.FILTER_BITMAP_FLAG))
        }
        return ByteArrayOutputStream().also { framed.compress(Bitmap.CompressFormat.JPEG, 95, it) }.toByteArray()
    }

/** The photo is a bare JPEG 2000 codestream. Where the decoder refuses it, it takes the codestream cut at its end marker. */
private fun AadhaarQr.decodedPhoto(): Bitmap? {
    JP2Decoder(photo).decode()?.let { return it }
    val end = (photo.size - 2 downTo 0).firstOrNull { photo[it] == 0xFF.toByte() && photo[it + 1] == 0xD9.toByte() }
        ?: return null
    return JP2Decoder(photo.copyOf(end + 2)).decode()
}
