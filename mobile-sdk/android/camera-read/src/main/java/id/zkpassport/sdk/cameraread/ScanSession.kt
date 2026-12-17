package id.zkpassport.sdk.cameraread

import android.app.Activity
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import com.regula.common.LocalizationCallbacks
import com.regula.documentreader.api.DocumentReader
import com.regula.documentreader.api.config.ScannerConfig
import com.regula.documentreader.api.enums.DocReaderAction
import com.regula.documentreader.api.enums.DocReaderFrame
import com.regula.documentreader.api.enums.DocReaderOrientation
import com.regula.documentreader.api.enums.FrameShapeType
import com.regula.documentreader.api.enums.Scenario
import com.regula.documentreader.api.enums.eCheckDiagnose
import com.regula.documentreader.api.enums.eImageQualityCheckType
import com.regula.documentreader.api.errors.DocumentReaderException
import com.regula.documentreader.api.params.AuthenticityParams
import com.regula.documentreader.api.params.LivenessParams
import com.regula.documentreader.api.params.OcclusionCheckParams
import com.regula.documentreader.api.results.DocumentReaderResults
import com.regula.documentreader.api.results.ElementPosition
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.suspendCancellableCoroutine
import org.json.JSONObject
import kotlin.coroutines.cancellation.CancellationException
import kotlin.math.abs

// How long the scanner may look for a page it can read
private const val SCAN_TIMEOUT_MS = 90_000L
// How long the tilt checks may take once they start
private const val LIVENESS_TIMEOUT_S = 25
// How long after the tilt checks' own timeout the scan is stopped for them
private const val TILT_GRACE_S = 10
// Tilt checks that end with more than this much of their time left were cut short
private const val TILT_CUT_SHORT_MARGIN_S = 3
// A tilted ID turns by about 20 degrees at most in the picture and keeps about 80% of its width
private const val MAX_TURN_DEGREES = 25
private const val MIN_WIDTH_SHARE = 0.7
private const val MAX_AWAY_MS = 1_000L
// After the tilt, Regula gives no position for up to 4 s while it still reads the ID
private const val MAX_UNSEEN_MS = 8_000L

// A fingertip on the page's edge covers under 2% of it; a label pasted over a printed field covers more
private const val MAX_OCCLUSION_PART = 0.02
// Regula's default refuses a page held at 7 degrees; the checks read a page fine at a modest tilt
private const val MAX_PERSPECTIVE_ANGLE = 15
// Regula's tilt screen is done once the card was tilted this far each way; its checks can run seconds longer
private const val TILT_SCREEN_DEGREES = 8
// Regula's tilt checks can run up to 20 s after the card was tilted: after this long, a new text shows the scan is
// not stuck
private const val STILL_CHECKING_DELAY_MS = 5_000L

// The app's background colour, and the face scan's green
private const val NAVY = "#142262"
private const val NAVY_80_PERCENT = "#CC142262"
private const val GREEN = "#34C759"
private const val CLEAR = "#00000000"
private const val WHITE = "#FFFFFF"

private const val TILT_MESSAGE = "Keep tilting slowly"
private const val TURN_OVER_MESSAGE = "Turn the card over"

// Regula's messages in simpler words, as the ZKPassport app says them
private val regulaMessages = mapOf(
    "strOcclusionOnDocument" to "Keep your fingers on the edge",
    "strTiltDocument" to TILT_MESSAGE,
    "strPresentNextPage" to TURN_OVER_MESSAGE,
)

// One scan on Regula's camera screen, set up as the ZKPassport app sets it up. Used on the main thread.
internal class ScanSession(private val activity: Activity, private val twoSided: Boolean) {
    private val reader = DocumentReader.Instance()
    private val timers = Handler(Looper.getMainLooper())
    private val statusTimer = Handler(Looper.getMainLooper())
    private var continuation: CancellableContinuation<DocumentReaderResults>? = null
    // The page index of the side shown: Regula's results hold the ID's position on every side read so far
    private var side = 0
    private val document = if (twoSided) "card" else "passport"
    // Regula asks to come closer while it already reads the ID, which takes seconds: users who moved closer then
    // held the ID too close for the tilt checks
    private val holdStill = "Hold the $document still"
    private val stillChecking = "Still checking the $document. Keep holding it still"
    private var sideText = ""
    private var tiltChecksRunning = false
    // When this side's tilt checks started
    private var tiltStartedAtMs: Long? = null
    // Page numbers can't tell whose check ran out of time: Regula renumbers the sides once it knows the front
    private var timedOutChecksOnFirstSide = 0
    // Where this side was when its tilt checks started
    private var tiltStartPosition: ElementPosition? = null
    private var awaySinceMs: Long? = null
    private var unseenSinceMs: Long? = null
    // Regula's results keep the position of the side already read
    private var positionsOfFirstSide = 0
    private var messages = regulaMessages
    // Regula holds this callback only weakly, and its camera screen reads it once, when it opens: so one callback,
    // kept here, serves the whole scan
    private val localization = LocalizationCallbacks { messages[it] }
    // Regula sets its text once when the tilt checks start, then none until the next side. From the tilt's start to
    // the next side's first frame, this text replaces Regula's.
    private var fixedText: String? = null
        set(text) {
            if (text == field) return
            field = text
            fixedTextSetAtMs = SystemClock.elapsedRealtime()
            showFixedText()
        }
    private var fixedTextSetAtMs = 0L

    // Regula draws the border green only while it sees the ID, and loses it for a moment before it turns the
    // flashlight on: once a frame of this side shows the ID, the border stays green
    private var idFoundOnThisSide = false
        set(found) {
            field = found
            reader.customization().edit().setCameraFrameDefaultColor(if (found) GREEN else CLEAR).applyImmediately(activity)
            showMessages()
        }

    suspend fun run(): DocumentReaderResults {
        configureProcessing()
        configureCameraScreen()
        reader.startNewSession()
        return suspendCancellableCoroutine { continuation ->
            this.continuation = continuation
            continuation.invokeOnCancellation {
                timers.removeCallbacksAndMessages(null)
                statusTimer.removeCallbacksAndMessages(null)
            }
            giveUp(SCAN_TIMEOUT_MS, ScanRejection.NoCleanRead)
            val config = ScannerConfig.Builder(Scenario.SCENARIO_FULL_AUTH).build()
            reader.startScanner(activity, config) { action, results, error ->
                activity.runOnUiThread { handle(action, results, error) }
            }
        }
    }

    private fun handle(action: Int, results: DocumentReaderResults?, error: DocumentReaderException?) {
        if (continuation == null) return
        val sideRead = action == DocReaderAction.MORE_PAGES_AVAILABLE || action == DocReaderAction.COMPLETE
        val frame = action == DocReaderAction.PROCESS || action == DocReaderAction.PROCESS_WHITE_FLASHLIGHT
        if ((action == DocReaderAction.PROCESS || sideRead) && tiltCutShort(results) || frame && movedAway(results)) {
            stop(ScanRejection.LeftFrame)
            return
        }
        when (action) {
            DocReaderAction.PROCESS -> {
                // Regula also finds shapes that are not an ID, and on the next side the side already read, but knows
                // the document's type only for the right side of an ID
                if (!idFoundOnThisSide && results != null &&
                    results.documentPosition.orEmpty().any { it.pageIndex == side } &&
                    results.documentType.orEmpty().any { it.pageIndex == side }
                ) {
                    idFoundOnThisSide = true
                }
                // Every tilt frame reports PROCESS_WHITE_FLASHLIGHT, so the first plain frame after them ends the tilt
                if (tiltChecksRunning) {
                    tiltChecksRunning = false
                    showMessages()
                    fixedText = holdStill
                } else if (fixedText == TURN_OVER_MESSAGE) {
                    fixedText = null
                }
            }
            DocReaderAction.PROCESS_WHITE_FLASHLIGHT -> {
                // Regula turns the flashlight on only once it found the ID. On Android it sometimes reports nothing
                // earlier for a card's front.
                if (!idFoundOnThisSide) idFoundOnThisSide = true
                if (tiltStartedAtMs == null) {
                    tiltStartedAtMs = SystemClock.elapsedRealtime()
                    giveUp((LIVENESS_TIMEOUT_S + TILT_GRACE_S) * 1_000L, ScanRejection.AuthenticityTimeout)
                }
                if (!tiltChecksRunning) {
                    tiltChecksRunning = true
                    showMessages()
                    fixedText = TILT_MESSAGE
                }
                if (results != null &&
                    results.docAngleMin <= -TILT_SCREEN_DEGREES && results.docAngleMax >= TILT_SCREEN_DEGREES
                ) {
                    fixedText = holdStill
                }
            }
            DocReaderAction.MORE_PAGES_AVAILABLE -> {
                // Regula reads either side first, and an ID card's code lines are on its back
                val backRead = results?.mrzPosition.orEmpty().any { it.pageIndex == side }
                side += 1
                tiltStartedAtMs = null
                tiltStartPosition = null
                unseenSinceMs = null
                positionsOfFirstSide = results?.documentPosition.orEmpty().size
                timedOutChecksOnFirstSide = timedOutChecks(results)
                idFoundOnThisSide = false
                askForSide(if (backRead) "Now show the front of your ID card" else "Now show the back of your ID card")
                // Regula's own text for this is blocked while a fixed text shows
                fixedText = TURN_OVER_MESSAGE
                giveUp(SCAN_TIMEOUT_MS, ScanRejection.NoCleanRead)
                reader.startNewPage()
            }
            DocReaderAction.CANCEL -> finish(Result.failure(CancellationException()))
            DocReaderAction.COMPLETE, DocReaderAction.TIMEOUT, DocReaderAction.ERROR -> finish(
                when {
                    results != null -> Result.success(results)
                    error != null -> {
                        Result.failure(CameraReadException("The $document could not be read", error))
                    }
                    else -> Result.failure(CameraReadException("No passport data could be read. Try again with better lighting."))
                }
            )
            // Frames keep arriving until Regula stops
            else -> Unit
        }
    }

    // While the tilt checks run, the seconds they have left count down behind the text, as in the ZKPassport app
    private fun showFixedText() {
        statusTimer.removeCallbacksAndMessages(null)
        val now = SystemClock.elapsedRealtime()
        val heldStillForLong = fixedText == holdStill && now - fixedTextSetAtMs >= STILL_CHECKING_DELAY_MS
        val text = if (heldStillForLong) stillChecking else fixedText
        val secondsLeft = tiltStartedAtMs?.let { LIVENESS_TIMEOUT_S - (now - it) / 1_000 } ?: 0
        if (secondsLeft > 0) statusTimer.postDelayed({ showFixedText() }, 1_000)
        reader.customization().edit()
            .setStatus(if (secondsLeft > 0) "$text · ${secondsLeft}s" else text)
            .applyImmediately(activity)
    }

    // Once the ID leaves the frame, Regula ends this side's tilt checks for good, with time left, and goes on without
    // them or waits for ever
    private fun tiltCutShort(results: DocumentReaderResults?): Boolean {
        val tiltedForMs = SystemClock.elapsedRealtime() - (tiltStartedAtMs ?: return false)
        return tiltedForMs < (LIVENESS_TIMEOUT_S - TILT_CUT_SHORT_MARGIN_S) * 1_000L &&
            timedOutChecks(results) > timedOutChecksOnFirstSide
    }

    private fun timedOutChecks(results: DocumentReaderResults?): Int =
        results?.authenticityResult?.checks.orEmpty().flatMap { it.elements }
            .count { it.elementDiagnose == eCheckDiagnose.FINISHED_BY_TIMEOUT }

    // Regula never says that the ID is gone: it waits for it, or goes on with anything else it takes for one, at
    // another place. A short misread does not count.
    private fun movedAway(results: DocumentReaderResults?): Boolean {
        if (tiltStartedAtMs == null) return false
        val now = SystemClock.elapsedRealtime()
        // The side shown comes first
        val positions = results?.documentPosition.orEmpty()
        if (positions.size <= positionsOfFirstSide) {
            val unseenSince = unseenSinceMs ?: now.also { unseenSinceMs = it }
            return now - unseenSince >= MAX_UNSEEN_MS
        }
        unseenSinceMs = null
        val position = positions.first()
        val start = tiltStartPosition ?: position.also { tiltStartPosition = it }
        val turn = abs(position.angle - start.angle) % 360
        val jumped = minOf(turn, 360 - turn) > MAX_TURN_DEGREES || position.width < start.width * MIN_WIDTH_SHARE
        awaySinceMs = if (jumped) awaySinceMs ?: now else null
        return now - (awaySinceMs ?: now) >= MAX_AWAY_MS
    }

    // A page Regula can never read cleanly would keep the camera open for ever
    private fun giveUp(afterMs: Long, reason: ScanRejection) {
        timers.removeCallbacksAndMessages(null)
        timers.postDelayed({ stop(reason) }, afterMs)
    }

    // The refusal is kept before the scanner stops, so the cancel that stopping reports is ignored
    private fun stop(reason: ScanRejection) {
        finish(Result.failure(CameraReadException(listOf(reason))))
        reader.stopScanner(activity)
    }

    private fun finish(result: Result<DocumentReaderResults>) {
        timers.removeCallbacksAndMessages(null)
        statusTimer.removeCallbacksAndMessages(null)
        continuation?.resumeWith(result)
        continuation = null
    }

    private fun configureProcessing() {
        val params = reader.processParams()
        params.checkRequiredTextFields = true
        params.multipageProcessing = twoSided
        // A covered part of the page only counts against the document in strict mode
        params.strictImageQuality = true
        params.imageQA.occlusionCheck = true
        params.imageQA.occlusionCheckParams = OcclusionCheckParams().apply { maxOcclusionPart = MAX_OCCLUSION_PART }
        params.imageQA.angleThreshold = MAX_PERSPECTIVE_ANGLE
        // The scanner keeps looking until a frame passes these. Glare is left out: a reflection off the laminate
        // in one corner would keep a real passport from ever passing.
        params.imageQA.expectedPass = intArrayOf(
            eImageQualityCheckType.IQC_IMAGE_RESOLUTION, eImageQualityCheckType.IQC_IMAGE_FOCUS,
            eImageQualityCheckType.IQC_PERSPECTIVE, eImageQualityCheckType.IQC_BOUNDS, eImageQualityCheckType.IQC_OCCLUSION,
        )
        params.timeoutLiveness = LIVENESS_TIMEOUT_S.toDouble()
        // Regula's own timeouts end a scan on whatever it saw last; the give-up timer ends it instead
        params.timeout = 0.0
        params.timeoutFromFirstDetect = 0.0
        params.timeoutFromFirstDocType = 0.0
        params.checkCaptureProcessIntegrity = true
        // The ID is read on the phone: no server processes it
        params.backendProcessingConfig = null
        params.shouldReturnPackageForReprocess = false
        // Regula support's name for the check that looks for patched areas on the page
        params.customParams = JSONObject().put("checkDocLivenessNN", true)
        // The older switch for the tilt checks, kept until Regula confirms which one starts them
        params.checkHologram = true

        val authenticity = params.authenticityParams ?: AuthenticityParams.defaultParams()
        authenticity.useLivenessCheck = true
        authenticity.checkImagePatterns = true
        authenticity.checkPhotoEmbedding = true
        // Not available on a phone; off, so they can't drag the status down
        authenticity.checkExtMRZ = false
        authenticity.checkExtOCR = false
        authenticity.checkPhotoComparison = false
        authenticity.checkUVLuminiscence = false
        authenticity.checkIRB900 = false
        authenticity.checkFibers = false
        authenticity.checkIRVisibility = false
        authenticity.checkSecurityText = false
        authenticity.checkAxial = false
        val liveness = authenticity.livenessParams ?: LivenessParams.defaultParams()
        liveness.checkHolo = true
        liveness.checkOVI = true
        liveness.checkMLI = true
        liveness.checkED = true
        liveness.checkDynaprint = true
        liveness.checkGeometry = true
        liveness.checkBlackAndWhiteCopy = true
        authenticity.livenessParams = liveness
        params.authenticityParams = authenticity

        // The tilt checks need the background around the document, and at least 200 PPI on the page. A whole-screen
        // frame made Regula end every tilt on a Pixel 9a after 3 frames ("corners outside frame").
        reader.functionality().edit()
            .setCameraFrame(DocReaderFrame.DOCUMENT)
            .setCameraSize(3840, 2160)
            // When the phone turns, Regula would start over and lose a card's first side
            .setOrientation(DocReaderOrientation.PORTRAIT)
            .apply()
    }

    private fun configureCameraScreen() {
        reader.functionality().edit()
            .setShowCaptureButton(false)
            .setShowCameraSwitchButton(false)
            .setShowSkipNextPageButton(false)
            .setShowTorchButton(true)
            .setShowCloseButton(true)
            .setManualMultipageMode(false)
            .apply()

        reader.customization().edit()
            // Regula keeps it between scans
            .setStatus(null)
            .setShowStatusMessages(true)
            .setShowHelpAnimation(false)
            .setShowNextPageAnimation(twoSided)
            .setCameraPreviewBackgroundColor(NAVY)
            .setShowBackgroundMask(true)
            .setBackgroundMaskColor(NAVY)
            // The 4K picture is shorter than the screen, so a see-through mask would end in a hard edge above the navy
            .setBackgroundMaskAlpha(1f)
            // The border shows only once the scanner finds the ID. Green, as the face scan's oval when a face is right.
            .setCameraFrameShapeType(FrameShapeType.LINE)
            .setCameraFrameBorderWidth(4)
            .setCameraFrameDefaultColor(CLEAR)
            .setCameraFrameActiveColor(GREEN)
            .setStatusTextColor(WHITE)
            .setStatusBackgroundColor(NAVY_80_PERCENT)
            // Below a document held in the middle of the screen
            .setStatusPositionMultiplier(1.45f)
            .apply()

        reader.setLocalizationCallback(localization)
        askForSide(if (twoSided) "Show the front of your ID card" else "Show the photo page of your passport")
    }

    private fun askForSide(text: String) {
        sideText = text
        tiltChecksRunning = false
        showMessages()
    }

    // Regula's texts ask to fit the ID into a frame the screen does not show, to hold the phone still before the ID
    // is in view, or to come closer while it already reads the ID. It also says them for shapes that are not the ID,
    // and for the side already read shown again (there also "hold straight": its angle there is always 8 degrees).
    private fun showMessages() {
        val text = when {
            tiltChecksRunning -> TILT_MESSAGE
            idFoundOnThisSide -> holdStill
            else -> sideText
        }
        messages = regulaMessages + mapOf(
            "strLookingDocument" to text,
            "strPlaceDocumentInFrame" to text,
            "strDocumentTooSmall" to text,
            "strKeepDeviceStill" to text,
            "strPlaceDocumentCloser" to text,
            "strProcessingDocument" to text,
        ) + if (idFoundOnThisSide) emptyMap() else mapOf("strHoldDocumentStraight" to sideText)
    }
}
