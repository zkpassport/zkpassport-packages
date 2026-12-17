package id.zkpassport.sdk

import android.util.Size
import android.view.MotionEvent
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.min
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import id.zkpassport.sdk.core.AadhaarQr
import id.zkpassport.sdk.core.parseAadhaarQr
import java.util.concurrent.Executors

/**
 * Camera screen that reads an Aadhaar Secure QR code, as the iOS SDK's. The code has small modules, so it is read at
 * a high resolution, close up.
 */
@Composable
internal fun AadhaarScanScreen(onScan: (AadhaarQr) -> Unit) {
    Box(Modifier.fillMaxSize().background(Color.Black)) {
        WithCameraAllowed {
            AadhaarCamera(onScan)
            ScanWindow()
        }
    }
}

@OptIn(ExperimentalGetImage::class)
@Composable
private fun AadhaarCamera(onScan: (AadhaarQr) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val preview = remember { PreviewView(context) }

    DisposableEffect(Unit) {
        // The QR code model is inside the app, so this works without Google Play
        val qrReader = BarcodeScanning.getClient(BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
        val frameReader = Executors.newSingleThreadExecutor()
        var scanDelivered = false
        var isClosed = false
        val frames = ImageAnalysis.Builder()
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(ResolutionStrategy(Size(3840, 2160), ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER))
                    .build(),
            )
            .build()
        frames.setAnalyzer(frameReader) { frame ->
            val image = frame.image ?: return@setAnalyzer frame.close()
            qrReader.process(InputImage.fromMediaImage(image, frame.imageInfo.rotationDegrees))
                .addOnSuccessListener { codes ->
                    // A frame can finish after the screen closed
                    if (isClosed) return@addOnSuccessListener
                    val aadhaar = codes.firstNotNullOfOrNull { code -> code.rawValue?.let(::parseAadhaarQr) }
                    if (aadhaar != null && !scanDelivered) {
                        scanDelivered = true
                        onScan(aadhaar)
                    }
                }
                .addOnCompleteListener { frame.close() }
        }
        val viewfinder = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val cameraProvider = ProcessCameraProvider.getInstance(context)
        cameraProvider.addListener({
            // The camera can get ready after the screen closed
            if (isClosed) return@addListener
            val camera = cameraProvider.get().bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, viewfinder, frames)
            preview.setOnTouchListener { view, touch ->
                if (touch.action == MotionEvent.ACTION_UP) {
                    val tapped = preview.meteringPointFactory.createPoint(touch.x, touch.y)
                    camera.cameraControl.startFocusAndMetering(FocusMeteringAction.Builder(tapped).build())
                    view.performClick()
                }
                true
            }
        }, ContextCompat.getMainExecutor(context))

        onDispose {
            isClosed = true
            // Only our own: the client app may use the camera too
            cameraProvider.get().unbind(viewfinder, frames)
            frameReader.shutdown()
            qrReader.close()
        }
    }

    AndroidView(factory = { preview }, modifier = Modifier.fillMaxSize())
}

/** The dimmed camera with a clear square for the code, its gold corners, and what to do. */
@Composable
private fun ScanWindow() {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val side = min(maxWidth, maxHeight) * 0.68f
        val top = maxHeight * 0.44f - side / 2
        Canvas(Modifier.fillMaxSize().graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)) {
            val left = (size.width - side.toPx()) / 2
            val window = Rect(left, top.toPx(), left + side.toPx(), top.toPx() + side.toPx())
            drawRect(Color.Black.copy(alpha = 0.45f))
            drawRoundRect(Color.Black, window.topLeft, window.size, CornerRadius(16.dp.toPx()), blendMode = BlendMode.Clear)
            drawPath(cornerMarks(window, arm = 22.dp.toPx()), Zk.gold, style = Stroke(3.dp.toPx(), cap = StrokeCap.Round))
        }
        Column(
            Modifier.fillMaxWidth().padding(start = 28.dp, end = 28.dp, top = top + side + 24.dp)
                .clip(RoundedCornerShape(12.dp)).background(Color.Black.copy(alpha = 0.55f)).padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                "Scan the QR code on your Aadhaar card, letter or in the mAadhaar app", color = Color.White,
                fontSize = 15.sp, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth(),
            )
            Text(
                "Tap the code to focus", color = Color.White.copy(alpha = 0.7f), fontSize = 13.sp,
                textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

private fun cornerMarks(window: Rect, arm: Float) = Path().apply {
    for ((corner, armX, armY) in listOf(
        Triple(window.topLeft, arm, arm),
        Triple(window.topRight, -arm, arm),
        Triple(window.bottomRight, -arm, -arm),
        Triple(window.bottomLeft, arm, -arm),
    )) {
        moveTo(corner.x, corner.y + armY)
        lineTo(corner.x, corner.y)
        lineTo(corner.x + armX, corner.y)
    }
}
