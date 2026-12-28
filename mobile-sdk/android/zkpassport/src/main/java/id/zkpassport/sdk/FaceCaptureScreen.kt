package id.zkpassport.sdk

import android.graphics.Bitmap
import android.graphics.Matrix
import android.os.SystemClock
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import id.zkpassport.sdk.core.FaceInFrame
import id.zkpassport.sdk.core.FacematchMode
import id.zkpassport.sdk.core.HeadCircle
import id.zkpassport.sdk.core.HeadCircleProgress
import id.zkpassport.sdk.core.HeadPose
import id.zkpassport.sdk.core.ZkPassportException
import id.zkpassport.sdk.core.faceIsCentered
import id.zkpassport.sdk.core.faceIsCloseEnough
import java.io.ByteArrayOutputStream
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt
import kotlinx.coroutines.delay

/**
 * The front camera with an oval for the user's face, with the look and the rules of the iOS SDK's face screen.
 * Gives how similar the live face is to the ID's photo once the two match. Fails when they did not match for a
 * minute.
 */
@Composable
internal fun FaceCaptureScreen(
    matcher: FaceMatcher,
    idPhotoFaceprint: FloatArray,
    mode: FacematchMode,
    onCapture: (Result<Float>) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val preview = remember { PreviewView(context) }
    val faceCheck = remember { LiveFaceCheck(matcher, idPhotoFaceprint, mode) }
    var status by remember { mutableStateOf(statusBeforeFirstFrame) }

    DisposableEffect(Unit) {
        var isShown = true
        val mainThread = ContextCompat.getMainExecutor(context)
        val frames = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
        frames.setAnalyzer(FaceMatcher.thread) { frame ->
            frame.use {
                if (faceCheck.isDone) return@setAnalyzer
                status = faceCheck.onFrame(frame.toSnapshot())
                if (faceCheck.isDone) {
                    val similarity = faceCheck.similarity
                    mainThread.execute { if (isShown) onCapture(Result.success(similarity)) }
                }
            }
        }
        val viewfinder = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val cameraProvider = ProcessCameraProvider.getInstance(context)
        cameraProvider.addListener({
            // The camera can get ready after the screen closed
            if (!isShown) return@addListener
            cameraProvider.get().bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_FRONT_CAMERA, viewfinder, frames)
        }, mainThread)

        onDispose {
            isShown = false
            // Only our own: the client app may use the camera too
            cameraProvider.get().unbind(viewfinder, frames)
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            val timeLeft = TIMEOUT_MILLISECONDS - (SystemClock.elapsedRealtime() - faceCheck.lastMatchAt)
            if (timeLeft <= 0) break
            delay(timeLeft)
        }
        onCapture(Result.failure(ZkPassportException.FaceDoesNotMatch()))
    }

    Box(Modifier.fillMaxSize()) {
        AndroidView(factory = { preview }, modifier = Modifier.fillMaxSize())
        FaceOval(status.oval)
        status.headCircle?.let { HeadCircleRing(it) }
        PromptBox(status.prompt)
    }
}

// The ZKPassport app's values for Android
private const val SNAPSHOT_JPEG_QUALITY = 40
private const val FRAMES_BETWEEN_FACEPRINTS = 1
private const val TIMEOUT_MILLISECONDS = 60_000L

/** Regular mode ends at the third frame in a row with a matched face, which brings a second faceprint that matches. */
private const val HELD_FRAMES_TO_CAPTURE = 3

/** How long the face may be missing during the head circle: the detector loses it for a moment at strong head tilts. */
private const val MAX_FACE_GAP_MILLISECONDS = 300L

/**
 * How much a small head turn of one radian changes the face library's yaw and pitch, for a face of usual shape.
 * The rules of the head circle count in radians.
 */
private const val YAW_PER_RADIAN = 0.4f
private const val PITCH_PER_RADIAN = 0.8f

/** The oval's colors, with the iPhone's values. */
private enum class Oval(val color: Color) {
    NoFrameYet(Color.White.copy(alpha = 0.6f)),
    FaceNotInPlace(Color(0xCCFF3B30)),
    Matching(Color(0xFFFFCC00)),
    Matched(Color(0xFF34C759)),
}

/** A matching prompt shows a spinner. */
private data class Prompt(val text: String, val isMatching: Boolean = false)

private val centerFacePrompt = Prompt("Center your face in the oval")
private val matchingPrompt = Prompt("Hold still, matching your photo…", isMatching = true)
private val lookAtCameraPrompt = Prompt("Now look at the camera", isMatching = true)
// The ring's arrow shows where to move next: a text that changed with it could not be read while moving
private val headCirclePrompt = Prompt("Move your head slowly to complete the circle")

/** What the camera screen shows after a frame. The ring of the head circle shows once the circle has started. */
private data class FaceCaptureStatus(val oval: Oval, val prompt: Prompt, val headCircle: HeadCircleProgress? = null)

private val statusBeforeFirstFrame = FaceCaptureStatus(Oval.NoFrameYet, Prompt("Position your face in the oval"))

/**
 * Checks the camera's frames by the rules of the iOS SDK's face screen. The face has to be in the oval and match
 * the ID's photo. Regular mode then ends once the face still matches a moment later. Strict mode asks for the
 * head circle, where the frame of each part has to show the matched face, and then for one more match with the
 * ID's photo. It runs on the face library's thread.
 */
private class LiveFaceCheck(private val matcher: FaceMatcher, idPhotoFaceprint: FloatArray, private val mode: FacematchMode) {
    private val idPhotoFaceprint = idPhotoFaceprint.normalized()
    private var framesSinceFaceprint = FRAMES_BETWEEN_FACEPRINTS
    private var isMatched = false
    private var heldFrames = 0

    /** The last faceprint of the live face while it looked at the camera. */
    private var frontalFaceprint = FloatArray(0)

    /** Null until the face matches in strict mode. */
    private var headCircle: HeadCircle? = null
    private var lastFaceSeenAt = 0L
    private var shownStatus = statusBeforeFirstFrame

    var isDone = false
        private set

    /** How similar the live face was to the ID's photo when the two were last compared. */
    var similarity = 0f
        private set

    /** When the live face last matched the ID's photo. The head circle has no time limit, as on iPhone. */
    @Volatile
    var lastMatchAt = SystemClock.elapsedRealtime()
        private set

    fun onFrame(snapshot: Snapshot): FaceCaptureStatus = statusAfter(snapshot).also { shownStatus = it }

    private fun statusAfter(snapshot: Snapshot): FaceCaptureStatus {
        val now = SystemClock.elapsedRealtime()
        val circle = headCircle
        val face = matcher.detect(snapshot.jpeg)
        val place = face?.placeIn(snapshot)?.takeIf(::faceIsCloseEnough)
        if (face == null || place == null) {
            val isShortGap = circle != null && now - lastFaceSeenAt <= MAX_FACE_GAP_MILLISECONDS
            return if (isShortGap) shownStatus.copy(oval = Oval.FaceNotInPlace) else restart()
        }
        lastFaceSeenAt = now
        if (circle != null && !circle.progress().isComplete) {
            lastMatchAt = now
            return statusAfterHeadCircleFrame(circle, snapshot, face)
        }

        if (!faceIsCentered(place)) {
            isMatched = false
            heldFrames = 0
            return status(Oval.FaceNotInPlace, centerFacePrompt)
        }
        var isNewMatch = false
        if (framesSinceFaceprint >= FRAMES_BETWEEN_FACEPRINTS) {
            framesSinceFaceprint = 0
            matcher.faceprint(snapshot.jpeg, face)?.normalized()?.let { live ->
                frontalFaceprint = live
                similarity = similarityOf(live, idPhotoFaceprint)
                isMatched = similarity >= FaceMatcher.THRESHOLD
                isNewMatch = isMatched
            }
        } else {
            framesSinceFaceprint += 1
        }
        if (isNewMatch) lastMatchAt = now

        return when {
            circle != null -> if (isNewMatch) done() else status(Oval.Matching, lookAtCameraPrompt)
            !isMatched -> {
                heldFrames = 0
                status(Oval.Matching, matchingPrompt)
            }
            else -> when (mode) {
                FacematchMode.STRICT -> headCircleStatus(HeadCircle(face.headPose).also { headCircle = it }.progress())
                FacematchMode.REGULAR -> {
                    heldFrames += 1
                    if (heldFrames >= HELD_FRAMES_TO_CAPTURE) done() else status(Oval.Matched, matchingPrompt)
                }
            }
        }
    }

    private fun statusAfterHeadCircleFrame(circle: HeadCircle, snapshot: Snapshot, face: DetectedFace): FaceCaptureStatus {
        val part = circle.unlitPartPointedAt(face.headPose) ?: return headCircleStatus(circle.progress())
        val turnedFaceprint = matcher.faceprint(snapshot.jpeg, face)?.normalized()
        if (turnedFaceprint == null || similarityOf(turnedFaceprint, frontalFaceprint) < FaceMatcher.THRESHOLD) {
            return headCircleStatus(circle.progress())
        }
        val progress = circle.light(part)
        if (!progress.isComplete) return headCircleStatus(progress)
        framesSinceFaceprint = FRAMES_BETWEEN_FACEPRINTS
        return status(Oval.Matching, lookAtCameraPrompt)
    }

    private fun restart(): FaceCaptureStatus {
        headCircle = null
        isMatched = false
        heldFrames = 0
        framesSinceFaceprint = FRAMES_BETWEEN_FACEPRINTS
        return status(Oval.FaceNotInPlace, centerFacePrompt)
    }

    private fun done(): FaceCaptureStatus {
        isDone = true
        return status(Oval.Matched, Prompt("Got it"))
    }

    private fun status(oval: Oval, prompt: Prompt) = FaceCaptureStatus(oval, prompt, headCircle?.progress())

    private fun headCircleStatus(progress: HeadCircleProgress) = FaceCaptureStatus(
        Oval.Matched, headCirclePrompt, progress,
    )
}

private fun DetectedFace.placeIn(snapshot: Snapshot) = FaceInFrame(
    middleX = (box.centerX() / snapshot.width).toDouble(),
    middleY = (box.centerY() / snapshot.height).toDouble(),
    width = (box.width() / snapshot.width).toDouble(),
)

/**
 * The snapshot shows the head as the screen does, and the library's yaw and pitch grow as the head turns to the
 * left and to the top of it.
 */
private val DetectedFace.headPose
    get() = HeadPose(right = (-yaw / YAW_PER_RADIAN).toDouble(), down = (-pitch / PITCH_PER_RADIAN).toDouble())

private fun FloatArray.normalized(): FloatArray {
    val length = sqrt(sumOf { it.toDouble() * it }).toFloat()
    return FloatArray(size) { this[it] / length }
}

private fun similarityOf(a: FloatArray, b: FloatArray) = a.indices.sumOf { a[it].toDouble() * b[it] }.toFloat()

/** An upright camera frame as a JPEG, mirrored like the picture the user sees. */
private class Snapshot(val jpeg: ByteArray, val width: Int, val height: Int)

/**
 * The frame as a snapshot of the ZKPassport app's JPEG quality. Its sides are cut to the shape of the iPhone's
 * camera frames, 9 wide and 16 high, so that the shared rules for the face's place mean the same on both phones.
 */
private fun ImageProxy.toSnapshot(): Snapshot {
    val frame = toBitmap()
    val isSideways = imageInfo.rotationDegrees % 180 != 0
    val uprightWidth = if (isSideways) frame.height else frame.width
    val uprightHeight = if (isSideways) frame.width else frame.height
    val width = min(uprightWidth, uprightHeight * 9 / 16)
    val cutFromEachSide = (uprightWidth - width) / 2
    val uprightAndMirrored = Matrix().apply {
        postRotate(imageInfo.rotationDegrees.toFloat())
        postScale(-1f, 1f)
    }
    val snapshot = if (isSideways) {
        Bitmap.createBitmap(frame, 0, cutFromEachSide, frame.width, width, uprightAndMirrored, false)
    } else {
        Bitmap.createBitmap(frame, cutFromEachSide, 0, width, frame.height, uprightAndMirrored, false)
    }
    val jpeg = ByteArrayOutputStream().also { snapshot.compress(Bitmap.CompressFormat.JPEG, SNAPSHOT_JPEG_QUALITY, it) }
    return Snapshot(jpeg.toByteArray(), snapshot.width, snapshot.height)
}

/** The oval of the iOS SDK's face screen. It sits below the middle, so the arrow above it stays clear of the prompt. */
private fun DrawScope.faceOval(): Rect {
    val width = size.width * 0.68f
    val height = width * 1.3f
    return Rect(Offset((size.width - width) / 2, (size.height - height) / 2 + 40.dp.toPx()), Size(width, height))
}

/** Dims the picture around the oval. */
@Composable
private fun FaceOval(oval: Oval) {
    Canvas(Modifier.fillMaxSize()) {
        val ovalEdge = faceOval()
        val aroundOval = Path().apply {
            fillType = PathFillType.EvenOdd
            addRect(Rect(Offset.Zero, size))
            addOval(ovalEdge)
        }
        drawPath(aroundOval, Zk.navy.copy(alpha = 0.6f))
        drawOval(oval.color, ovalEdge.topLeft, ovalEdge.size, style = Stroke(width = 5.dp.toPx()))
    }
}

private const val RING_GAP_DEGREES = 9f

/**
 * The ring around the oval, with one arc for each part of the head circle. Until the circle is complete, the next
 * part blinks and an arrow outside the ring points at it.
 */
@Composable
private fun HeadCircleRing(headCircle: HeadCircleProgress) {
    val blink by rememberInfiniteTransition().animateFloat(
        initialValue = 1f, targetValue = 0.3f, animationSpec = infiniteRepeatable(tween(700), RepeatMode.Reverse),
    )
    Canvas(Modifier.fillMaxSize()) {
        val ring = faceOval().inflate(14.dp.toPx())
        val partDegrees = 360f / headCircle.litParts.size
        val nextPart = headCircle.nextPart.toInt().takeUnless { headCircle.isComplete }
        headCircle.litParts.forEachIndexed { part, isLit ->
            val color = when {
                isLit -> Zk.goldSolid
                part == nextPart -> Color.White.copy(alpha = blink)
                else -> Color.White.copy(alpha = 0.18f)
            }
            // Part 0 starts at the top of the ring, and drawArc counts from the right
            drawArc(
                color, startAngle = part * partDegrees - 90f + RING_GAP_DEGREES / 2, sweepAngle = partDegrees - RING_GAP_DEGREES,
                useCenter = false, topLeft = ring.topLeft, size = ring.size,
                style = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round),
            )
        }
        if (nextPart != null) {
            val degrees = (nextPart + 0.5f) * partDegrees - 90f
            val radians = Math.toRadians(degrees.toDouble())
            val fromRing = 24.dp.toPx()
            val middle = ring.center + Offset(
                (ring.width / 2 + fromRing) * cos(radians).toFloat(), (ring.height / 2 + fromRing) * sin(radians).toFloat(),
            )
            val arrow = Path().apply {
                moveTo(middle.x - 5.dp.toPx(), middle.y - 9.dp.toPx())
                lineTo(middle.x + 5.dp.toPx(), middle.y)
                lineTo(middle.x - 5.dp.toPx(), middle.y + 9.dp.toPx())
            }
            rotate(degrees, pivot = middle) {
                drawPath(arrow, Color.White, style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
            }
        }
    }
}

@Composable
private fun PromptBox(prompt: Prompt) {
    Column(
        // Below the close button
        Modifier.padding(top = 56.dp).padding(horizontal = 20.dp).fillMaxWidth().clip(RoundedCornerShape(18.dp))
            .background(Zk.navy.copy(alpha = 0.82f)).padding(horizontal = 18.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(prompt.text, color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        if (prompt.isMatching) CircularProgressIndicator(Modifier.size(20.dp), color = Color.White, strokeWidth = 2.dp)
    }
}
