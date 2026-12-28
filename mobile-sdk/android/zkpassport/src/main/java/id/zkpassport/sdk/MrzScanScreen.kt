package id.zkpassport.sdk

import android.util.Size
import androidx.annotation.OptIn
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import id.zkpassport.sdk.core.MrzReader
import id.zkpassport.sdk.core.MrzScan
import java.util.concurrent.Executors

/** Camera screen that reads the lines of letters and digits at the bottom of an ID. They can also be typed by hand. */
@Composable
internal fun MrzScanScreen(onScan: (MrzScan) -> Unit, onTypeDetails: () -> Unit) {
    Box(Modifier.fillMaxSize().background(Color.Black)) {
        WithCameraAllowed { MrzCamera(onScan) }
        Text(
            "Enter details by hand", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Medium,
            modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 32.dp).clip(CircleShape)
                .background(Color.Black.copy(alpha = 0.4f)).clickable(onClick = onTypeDetails)
                .padding(horizontal = 20.dp, vertical = 12.dp),
        )
    }
}

@OptIn(ExperimentalGetImage::class)
@Composable
private fun MrzCamera(onScan: (MrzScan) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val preview = remember { PreviewView(context) }
    var camera by remember { mutableStateOf<Camera?>(null) }
    var torchIsOn by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        // The text model is inside the app, so this works without Google Play
        val textRecognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
        val mrzReader = MrzReader()
        val frameReader = Executors.newSingleThreadExecutor()
        var scanDelivered = false
        var isClosed = false
        val frames = ImageAnalysis.Builder()
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(ResolutionStrategy(Size(1920, 1080), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER))
                    .build(),
            )
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()
        frames.setAnalyzer(frameReader) { frame ->
            val image = frame.image ?: return@setAnalyzer frame.close()
            textRecognizer.process(InputImage.fromMediaImage(image, frame.imageInfo.rotationDegrees))
                .addOnSuccessListener { text ->
                    // A frame can finish after the screen closed the reader
                    if (isClosed) return@addOnSuccessListener
                    val lines = text.textBlocks.flatMap { it.lines }.map { it.text.withoutMlKitMisreadings() }
                    // The reader votes across frames, and gives a scan only once every checksum passes
                    val scan = mrzReader.offer(lines)
                    if (scan != null && !scanDelivered) {
                        scanDelivered = true
                        onScan(scan)
                    }
                }
                .addOnCompleteListener { frame.close() }
        }
        val viewfinder = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val cameraProvider = ProcessCameraProvider.getInstance(context)
        cameraProvider.addListener({
            // The camera can get ready after the screen closed
            if (isClosed) return@addListener
            camera = cameraProvider.get().bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, viewfinder, frames)
        }, ContextCompat.getMainExecutor(context))

        onDispose {
            isClosed = true
            // Only our own: the client app may use the camera too
            cameraProvider.get().unbind(viewfinder, frames)
            frameReader.shutdown()
            textRecognizer.close()
            mrzReader.close()
        }
    }

    Box(Modifier.fillMaxSize()) {
        AndroidView(factory = { preview }, modifier = Modifier.fillMaxSize())
        if (camera?.cameraInfo?.hasFlashUnit() == true) {
            IconButton(
                onClick = {
                    torchIsOn = !torchIsOn
                    camera?.cameraControl?.enableTorch(torchIsOn)
                },
                modifier = Modifier.align(Alignment.TopEnd).padding(top = 16.dp, end = 20.dp).size(44.dp)
                    .background(Color.Black.copy(alpha = 0.4f), CircleShape),
            ) {
                Icon(torchIcon, contentDescription = "Light", tint = if (torchIsOn) Zk.goldSolid else Color.White)
            }
        }
    }
}

/** ML Kit's usual misreadings of the `<` filler, corrected as the ZKPassport app does. */
private fun String.withoutMlKitMisreadings() =
    replace("«", "<<").replace("»", "<<").replace(">", "<").replace(".", "<").replace(",", "<")
        .replace("'", "").replace("\"", "").replace("-", "")

private val torchIcon = ImageVector.Builder(defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
    .path(fill = SolidColor(Color.White)) {
        moveTo(7f, 2f); verticalLineToRelative(11f); horizontalLineToRelative(3f); verticalLineToRelative(9f)
        lineToRelative(7f, -12f); horizontalLineToRelative(-4f); lineToRelative(4f, -8f); close()
    }
    .build()
