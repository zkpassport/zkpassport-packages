package id.zkpassport.sdk

import android.content.Context
import android.graphics.RectF
import android.util.Log
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** A face the library found in a picture. */
internal class DetectedFace(
    /** Where the eyes, the nose and the corners of the mouth are, in the JSON the library gives and takes. */
    val landmarks: String,
    /** The edges of the face, in pixels of the picture. */
    val box: RectF,
    /**
     * How far the head is turned to the left and to the top of the picture, in radians, from the library's face mesh
     * model. When that model finds no face, they are an estimate from the distances between the eyes, the nose and
     * the mouth, and not angles.
     */
    val yaw: Float,
    val pitch: Float,
)

/**
 * Finds faces and makes faceprints on this phone, with the ZKPassport app's face library and its models.
 * The library keeps one set of open models for the whole app and has no locks, so every call to it runs on `thread`.
 */
internal class FaceMatcher private constructor(private val detectorPath: String, private val recognitionPath: String) {
    /** The face in a JPEG, or null when the library finds none. Call it on `thread`. */
    fun detect(jpeg: ByteArray): DetectedFace? {
        val found = reply { analyze_face_detection(jpeg, jpeg.size.toLong(), detectorPath) }
        val landmarks = found.optJSONArray("landmarks") ?: return null
        val box = found.getJSONArray("bbox").let { edges -> List(4) { edges.getDouble(it).toFloat() } }
        return DetectedFace(
            landmarks.toString(), RectF(box[0], box[1], box[2], box[3]),
            found.getDouble("yaw").toFloat(), found.getDouble("pitch").toFloat(),
        )
    }

    /** The 128 numbers that describe a face found in the JPEG, or null when the library cannot make them. Call it on `thread`. */
    fun faceprint(jpeg: ByteArray, face: DetectedFace): FloatArray? {
        val made = reply { analyze_face_embedding(jpeg, jpeg.size.toLong(), recognitionPath, face.landmarks) }
        val faceprint = made.optJSONArray("embedding") ?: return null
        return FloatArray(faceprint.length()) { faceprint.optDouble(it).toFloat() }
    }

    /** The faceprint of the face in a JPEG, or null when the library finds no face. */
    suspend fun faceprint(jpeg: ByteArray): FloatArray? = withContext(dispatcher) { detect(jpeg)?.let { faceprint(jpeg, it) } }

    companion object {
        /** The least similarity of two faceprints of the same person, as in the ZKPassport app. */
        const val THRESHOLD = 0.5f

        val thread: ExecutorService = Executors.newSingleThreadExecutor()
        private val dispatcher = thread.asCoroutineDispatcher()

        /** Opens the models, which are downloaded on first use. */
        suspend fun open(context: Context): FaceMatcher {
            val detector = detectorModel.onDisk(context)
            val recognition = recognitionModel.onDisk(context)
            val headPose = headPoseModel.onDisk(context)
            withContext(dispatcher) {
                // The library refuses to open while the models of an earlier face check are still open
                reply { facematch_cleanup_sessions() }
                if (reply { facematch_init_sessions(detector.path, recognition.path) }.has("error") ||
                    reply { facematch_init_head_pose_session(headPose.path) }.has("error")
                ) {
                    throw FlowException("The face check could not start. Please try again.")
                }
            }
            return FaceMatcher(detector.path, recognition.path)
        }

        /** Frees the memory of the open models. */
        fun close() = thread.execute { reply { facematch_cleanup_sessions() } }

        /** Downloads the models, which takes long the first time, before a face scan needs them. */
        suspend fun download(context: Context) {
            detectorModel.onDisk(context)
            recognitionModel.onDisk(context)
            headPoseModel.onDisk(context)
        }
    }
}

/** The models the ZKPassport app uses on Android, with their sizes in bytes and their SHA-256. */
private val detectorModel =
    Model("face_detection_yunet_2023mar.onnx", 232_589, "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4")
private val recognitionModel = Model(
    "face_recognition_sface_2021dec_int8.onnx", 9_896_933, "2b0e941e6f16cc048c20aee0c8e31f569118f65d702914540f7bfdc14048d78a",
)
private val headPoseModel =
    Model("face_landmarker_v2.onnx", 2_628_408, "f7ac9873e738d0bd2ff743353a16f38c09d3bc424c7d7021da6cde69b56f7b2a")

/** The files of the models that older SDK versions downloaded into the app's cache. */
private val replacedModelFiles = listOf("scrfd_2.5g_bnkps.ort", "arcface_int8.onnx")

private const val DOWNLOAD_TIMEOUT_MILLISECONDS = 30_000

private class Model(val fileName: String, val bytes: Long, val sha256: String) {
    // A face scan that starts during the flow's early download waits for it
    private val downloading = Mutex()

    /**
     * The model's file in the app's cache, downloaded first when it is missing. As in the ZKPassport app, a file
     * of the full size is complete.
     */
    suspend fun onDisk(context: Context): File = downloading.withLock {
        val model = File(context.cacheDir, fileName)
        if (model.length() != bytes) download(context, model)
        model
    }

    private suspend fun download(context: Context, model: File) {
        val download = File(context.cacheDir, "$fileName.part")
        try {
            runInterruptible(Dispatchers.IO) {
                for (replaced in replacedModelFiles) {
                    File(context.cacheDir, replaced).delete()
                    File(context.cacheDir, "$replaced.part").delete()
                }
                val digest = MessageDigest.getInstance("SHA-256")
                val connection = URL("https://cdn.zkpassport.id/models/$fileName").openConnection() as HttpURLConnection
                try {
                    connection.connectTimeout = DOWNLOAD_TIMEOUT_MILLISECONDS
                    connection.readTimeout = DOWNLOAD_TIMEOUT_MILLISECONDS
                    connection.inputStream.use { received ->
                        download.outputStream().use { DigestInputStream(received, digest).copyTo(it) }
                    }
                } finally {
                    connection.disconnect()
                }
                // A swapped model could let any face pass
                val isExpectedFile = download.length() == bytes && digest.digest().toHex() == sha256
                if (!isExpectedFile || !download.renameTo(model)) throw IOException("$fileName is not complete or not the expected file")
            }
        } catch (error: IOException) {
            Log.w(LOG_TAG, "The face model did not download", error)
            throw FlowException("The download for the face check failed. Check your connection and try again.")
        }
    }
}

/** The C functions of the face library. Each returns JSON that the library frees. */
@Suppress("FunctionName")
private interface FaceLibrary : Library {
    fun facematch_init_sessions(detectorPath: String, recognitionPath: String): Pointer
    fun facematch_cleanup_sessions(): Pointer
    fun facematch_init_head_pose_session(modelPath: String): Pointer

    // `length` is a size_t, which has 64 bits on the 64-bit ARM phones the SDK is built for
    fun analyze_face_detection(image: ByteArray, length: Long, detectorPath: String): Pointer
    fun analyze_face_embedding(image: ByteArray, length: Long, recognitionPath: String, landmarks: String): Pointer
    fun rust_string_free(json: Pointer)
}

private val faceLibrary: FaceLibrary by lazy {
    // The face library is linked against ONNX Runtime
    System.loadLibrary("onnxruntime")
    Native.load("facematch", FaceLibrary::class.java)
}

private fun reply(call: FaceLibrary.() -> Pointer): JSONObject {
    val json = faceLibrary.call()
    try {
        val reply = JSONObject(json.getString(0))
        val error = reply.optString("error")
        if (error.isNotEmpty() && error != "no_face_found") Log.w(LOG_TAG, "The face library failed: $error")
        return reply
    } finally {
        faceLibrary.rust_string_free(json)
    }
}
