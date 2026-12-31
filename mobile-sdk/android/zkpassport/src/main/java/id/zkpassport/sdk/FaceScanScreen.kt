package id.zkpassport.sdk

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.zkpassport.sdk.core.FaceScan
import id.zkpassport.sdk.core.FacematchMode
import id.zkpassport.sdk.core.FacematchResult
import id.zkpassport.sdk.core.addFaceScan
import id.zkpassport.sdk.core.facematchClientData
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private sealed interface FaceCheck {
    data object Preparing : FaceCheck
    class Capturing(val matcher: FaceMatcher, val idPhotoFaceprint: FloatArray) : FaceCheck
    data object Signing : FaceCheck
}

/**
 * The face check of a request: matches the user's face to the ID's photo on this phone, with head turns in strict
 * mode. Downloads the face models on first use. The face scan it gives is signed for the app that runs the SDK.
 */
@Composable
internal fun FaceScanScreen(mode: FacematchMode, document: Document, onScan: (Result<FaceScan>) -> Unit) {
    val context = LocalContext.current
    var faceCheck by remember { mutableStateOf<FaceCheck>(FaceCheck.Preparing) }
    val capture = remember { CompletableDeferred<Float>() }
    val savedScans = remember { SavedFaceScans(context) }

    LaunchedEffect(Unit) {
        try {
            val idPhoto = document.faceImage
                ?: throw FlowException("We couldn't read the photo on your ID's chip, which the face check needs.")
            if (!FaceScanSigner.hasGooglePlay(context)) {
                throw FlowException("This phone has no working Google Play, which the face check needs.")
            }
            val matcher = FaceMatcher.open(context)
            val idPhotoFaceprint = matcher.faceprint(idPhoto)
                ?: throw FlowException("We couldn't find a face in the photo on your ID.")
            if (!savedScans.addNow()) throw FlowException("Too many face scans. Please try again in a few minutes.")
            faceCheck = FaceCheck.Capturing(matcher, idPhotoFaceprint)
            val similarity = capture.await()
            savedScans.clear()
            faceCheck = FaceCheck.Signing
            val appVersion = context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "1.0"
            val signedData = withContext(Dispatchers.Default) {
                facematchClientData(
                    FacematchResult(appVersion, mode, document.id, idPhotoFaceprint.asList(), similarity, FaceMatcher.THRESHOLD),
                )
            }
            onScan(Result.success(FaceScanSigner.sign(context, signedData)))
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            // Also an Error: loading the face library can fail with one, which would otherwise close the client's app
            onScan(Result.failure(error))
        }
    }
    DisposableEffect(Unit) {
        onDispose { FaceMatcher.close() }
    }

    when (val current = faceCheck) {
        FaceCheck.Preparing -> Busy("Preparing the face check…")
        is FaceCheck.Capturing -> WithCameraAllowed {
            FaceCaptureScreen(current.matcher, current.idPhotoFaceprint, mode) {
                it.fold(capture::complete, capture::completeExceptionally)
            }
        }
        FaceCheck.Signing -> Busy("Got it. Confirming the face check…")
    }
}

/** When the latest face scans started. They outlast a restart of the app, and a face that matches clears them. */
private class SavedFaceScans(context: Context) {
    private val storage = context.getSharedPreferences("id.zkpassport.sdk", Context.MODE_PRIVATE)

    /** False when there were too many scans lately. */
    fun addNow(): Boolean {
        val earlier = storage.getString(KEY, null)?.split(",")?.map { it.toULong() }.orEmpty()
        val scans = addFaceScan(earlier, now = (System.currentTimeMillis() / 1000).toULong()) ?: return false
        storage.edit().putString(KEY, scans.joinToString(",")).apply()
        return true
    }

    fun clear() = storage.edit().remove(KEY).apply()

    private companion object {
        const val KEY = "face_scans"
    }
}

@Composable
private fun Busy(text: String) {
    Column(
        Modifier.fillMaxSize().padding(horizontal = Zk.horizontalPadding),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
    ) {
        CircularProgressIndicator(color = Color.White)
        Text(text, color = Zk.textMuted, fontSize = 16.sp, textAlign = TextAlign.Center)
    }
}
