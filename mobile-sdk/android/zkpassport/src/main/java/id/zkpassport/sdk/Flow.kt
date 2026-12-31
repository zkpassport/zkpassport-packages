package id.zkpassport.sdk

import android.app.Activity
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Bundle
import android.util.Log
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.zkpassport.sdk.core.AadhaarQr
import id.zkpassport.sdk.core.FaceScan
import id.zkpassport.sdk.core.FacematchMode
import id.zkpassport.sdk.core.IdData
import id.zkpassport.sdk.core.IdType
import id.zkpassport.sdk.core.MrzScan
import id.zkpassport.sdk.core.ProgressListener
import id.zkpassport.sdk.core.ProofProgress
import id.zkpassport.sdk.core.ProofResult
import id.zkpassport.sdk.core.Request
import id.zkpassport.sdk.core.ZkPassportException
import id.zkpassport.sdk.core.alternativeDocumentNumbers
import id.zkpassport.sdk.core.documentNumberShape
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.jmrtd.BACKey

/**
 * Runs the whole check on the SDK's screens: what is asked, the ID (scanned and read from its chip, or an Aadhaar QR
 * code), a face scan when needed, and the proofs. Returns the proofs for the client's server. Throws
 * `CancellationException` when the user closes it.
 * With a `cameraReader`, a request whose service accepts IDs read by camera also offers an ID without a chip.
 */
suspend fun Request.start(activity: Activity, cameraReader: CameraIdReader? = null): ProofResult {
    if (offeredIdTypes(cameraReader).isEmpty() && IdType.CAMERA_READ in acceptedIdTypes()) {
        throw ZkPassportException.InvalidRequest(
            "the request accepts no ID with a chip, and start got no cameraReader for an ID read by camera",
        )
    }
    VerificationActivity.started?.let { open ->
        // One check at a time, as on iOS. A check whose screen never opened, after a double tap for example, ends.
        if (open.isShown) throw ZkPassportException.InvalidRequest("another check is open")
        open.proofs.completeExceptionally(CancellationException("Another check started"))
    }
    val proofs = CompletableDeferred<ProofResult>()
    VerificationActivity.started = StartedVerification(this, cameraReader, proofs)
    // A screen that is opening already shows this newer check
    activity.startActivity(Intent(activity, VerificationActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP))
    return proofs.await()
}

/** The accepted ID types the flow can read. A camera read also needs the client app's camera reader. */
private fun Request.offeredIdTypes(cameraReader: CameraIdReader?): List<IdType> =
    acceptedIdTypes().filter { it != IdType.CAMERA_READ || cameraReader != null }

/** Whether an ID of this type gets a face scan. The rule looks only at the ID type, so an ID with no data answers it. */
private fun Request.scansFace(idType: IdType): Boolean {
    val emptyId = when (idType) {
        IdType.CHIP -> IdData.Chip(sod = ByteArray(0), dg1 = ByteArray(0), isTestDocument = false)
        IdType.AADHAAR -> IdData.Aadhaar(signedData = ByteArray(0), signature = ByteArray(0))
        IdType.CAMERA_READ -> IdData.CameraRead(mrz = "", portrait = ByteArray(0))
    }
    return facematchMode(emptyId) != null
}

internal class StartedVerification(
    val request: Request,
    val cameraReader: CameraIdReader?,
    val proofs: CompletableDeferred<ProofResult>,
) {
    var isShown = false
}

/** The screen of `Request.start`. A request cannot travel in an Intent, so it waits in `started`. */
internal class VerificationActivity : ComponentActivity() {
    private var verification: StartedVerification? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(SystemBarStyle.dark(AndroidColor.TRANSPARENT), SystemBarStyle.dark(AndroidColor.TRANSPARENT))
        super.onCreate(savedInstanceState)
        // The chip read and the proofs outlast a short screen timeout, and NFC stops when the screen turns off
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        // Android restarted the app while this screen was open: the request is gone
        val verification = started ?: return finish()
        verification.isShown = true
        this.verification = verification
        val chips = ChipWatcher(this)
        setContent {
            VerificationFlow(verification.request, verification.cameraReader, chips) { outcome ->
                // Cleared first: the caller can start the next check as soon as it has this outcome
                started = null
                outcome.fold(verification.proofs::complete, verification.proofs::completeExceptionally)
                finish()
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        // Android can close this screen without the flow, for example when the user opens the app again from its
        // icon. The caller still waits for an answer.
        if (!isFinishing) return
        verification?.proofs?.completeExceptionally(CancellationException("The user closed the check"))
        if (started === verification) started = null
    }

    companion object {
        var started: StartedVerification? = null
    }
}

/**
 * Keeps NFC reader mode on while the SDK's screens are open and hands each chip Android finds to the read waiting
 * for one. Android then never looks for another app for the ID, also while the proofs are made with the ID still
 * under the phone. Reader mode ends with the screen.
 */
internal class ChipWatcher(activity: Activity) {
    val nfc: NfcAdapter? = NfcAdapter.getDefaultAdapter(activity)

    /** The failure screen's text when the phone cannot read a chip now, or null when it can. */
    val whyCannotRead: String?
        get() = when {
            nfc == null -> "This phone can't read ID chips."
            !nfc.isEnabled -> "NFC is turned off. Turn it on in the phone's settings, then try again."
            else -> null
        }

    /** Called on an Android thread for each chip found; null while no read waits for a chip. */
    @Volatile
    var onChip: ((Tag) -> Unit)? = null

    init {
        // As in the ZKPassport app's reader, Android's own sound and vibration are off: they also come for a chip
        // the phone cannot connect to yet. The screen vibrates when a read starts.
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        nfc?.enableReaderMode(activity, { tag -> onChip?.invoke(tag) }, flags, null)
    }
}

/** A failure with the text for the failure screen. */
internal open class FlowException(message: String) : Exception(message)

/** A failure that another try with the same ID would only repeat. */
private val Throwable.isAboutTheId
    get() = this is ZkPassportException.UnsupportedId || this is ZkPassportException.IdNotAccepted ||
        this is ZkPassportException.RequirementsNotMet

/** The details the chip is opened with. */
private class ChipDetails(val mrz: MrzScan, val wereTyped: Boolean) {
    /** By document number. A refused number is not tried again: each wrong try slows the chip down. */
    val refusals = ConcurrentHashMap<String, KeyRefusedException>()
}

private sealed interface Step {
    data object Consent : Step
    data object ChooseIdType : Step
    data object ScanMrz : Step
    data object ScanAadhaar : Step

    /** The user types the details, or corrects the ones the chip refused. */
    data class TypeDetails(val refused: MrzScan?) : Step
    data class ReadChip(val details: ChipDetails) : Step
    data class ChipReadStopped(val details: ChipDetails) : Step
    data class ReadingByCamera(val status: String) : Step
    data class ScanFace(val document: Document, val mode: FacematchMode) : Step
    data class Proving(val status: String) : Step
    /** "Try again" goes on with [scannedId] when there is one. */
    data class Failed(val error: Throwable, val scannedId: Document? = null) : Step
}

/** Goes on when the user closes the flow: the files are kept for the next check. */
private val downloadsAhead = CoroutineScope(SupervisorJob() + Dispatchers.Default)

/** The screens of `Request.start`, one step at a time. */
@Composable
private fun VerificationFlow(
    request: Request,
    cameraReader: CameraIdReader?,
    chips: ChipWatcher,
    finish: (Result<ProofResult>) -> Unit,
) {
    var step by remember { mutableStateOf<Step>(Step.Consent) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val activity = LocalActivity.current
    val offeredIdTypes = remember { request.offeredIdTypes(cameraReader) }
    val close = { finish(Result.failure(CancellationException("The user closed the check"))) }
    BackHandler(onBack = close)

    // The face scan tries a failed download again and shows the error
    fun downloadFaceModels() {
        scope.launch {
            try {
                FaceMatcher.download(context)
            } catch (_: FlowException) {
            }
        }
    }

    fun prove(document: Document, faceScan: FaceScan?) {
        step = Step.Proving(ProofProgress.GettingReady.message())
        scope.launch {
            try {
                // The Rust core builds the inputs on the calling thread, which keeps the CPU busy
                val proofs = withContext(Dispatchers.Default) {
                    request.prove(document.id, faceScan, progress = object : ProgressListener {
                        override fun onProgress(progress: ProofProgress) {
                            scope.launch { step = Step.Proving(progress.message()) }
                        }
                    })
                }
                finish(Result.success(proofs))
            } catch (error: Exception) {
                step = Step.Failed(error, scannedId = if (error.isAboutTheId) null else document)
            }
        }
    }

    fun continueWith(document: Document) {
        try {
            request.checkRequirements(document.id)
        } catch (error: ZkPassportException) {
            step = Step.Failed(error)
            return
        }
        val faceMode = request.facematchMode(document.id)
        if (faceMode != null) step = Step.ScanFace(document, faceMode) else prove(document, faceScan = null)
    }

    // Back to the list of ID types, or to the request when the flow offers one type only
    fun backToIdChoice() {
        step = if (offeredIdTypes.size == 1) Step.Consent else Step.ChooseIdType
    }

    fun readByCamera() {
        if (cameraReader == null || activity == null) return
        step = Step.ReadingByCamera(status = "")
        scope.launch {
            try {
                val read = cameraReader.read(activity) { step = Step.ReadingByCamera(status = it) }
                continueWith(Document(read))
            } catch (_: CancellationException) {
                backToIdChoice()
            } catch (error: Exception) {
                step = Step.Failed(error)
            }
        }
    }

    fun useAadhaar(aadhaar: AadhaarQr) {
        val faceImage = aadhaar.faceImage
        if (faceImage == null) {
            step = Step.Failed(FlowException("We couldn't read the photo in this Aadhaar QR code, which the face check needs."))
            return
        }
        continueWith(Document(IdData.Aadhaar(aadhaar.signedData, aadhaar.signature), faceImage))
    }

    fun scan(idType: IdType) {
        // The models download while the ID is read, so the face scan does not wait for them
        if (request.scansFace(idType)) downloadFaceModels()
        when (idType) {
            // Before the ID scan, so the user does not scan the ID for nothing
            IdType.CHIP -> step = chips.whyCannotRead?.let { Step.Failed(FlowException(it)) } ?: Step.ScanMrz
            IdType.AADHAAR -> step = Step.ScanAadhaar
            IdType.CAMERA_READ -> readByCamera()
        }
    }

    fun scanId() {
        downloadsAhead.launch { request.downloadAhead() }
        if (IdType.CAMERA_READ in offeredIdTypes) cameraReader?.prepare(context)
        if (offeredIdTypes.size == 1) scan(offeredIdTypes.single()) else step = Step.ChooseIdType
    }

    Box(Modifier.fillMaxSize().background(Zk.navy)) {
        Box(Modifier.fillMaxSize().safeDrawingPadding()) {
            when (val current = step) {
                Step.Consent -> ConsentScreen(request.consent(), onConfirm = ::scanId, onClose = close)
                Step.ChooseIdType -> {
                    IdTypeList(offeredIdTypes, onChoose = ::scan)
                    CloseButton(close)
                }
                Step.ScanMrz -> {
                    MrzScanScreen(
                        onScan = { step = Step.ReadChip(ChipDetails(it, wereTyped = false)) },
                        onTypeDetails = { step = Step.TypeDetails(refused = null) },
                    )
                    BackButton(::backToIdChoice)
                }
                Step.ScanAadhaar -> {
                    AadhaarScanScreen(onScan = ::useAadhaar)
                    BackButton(::backToIdChoice)
                }
                is Step.TypeDetails -> {
                    DetailsScreen(
                        refused = current.refused,
                        onConfirm = { step = Step.ReadChip(ChipDetails(it, wereTyped = true)) },
                        onScanAgain = { step = Step.ScanMrz },
                    )
                    BackButton(::backToIdChoice)
                }
                // Drawn below: its popup reaches the bottom edge of the screen
                is Step.ReadChip -> Unit
                is Step.ChipReadStopped -> Message(
                    title = "Scan the chip",
                    text = "Hold your phone against your ID and keep still until it finishes.",
                ) {
                    PrimaryButton("Scan chip") { step = Step.ReadChip(current.details) }
                    SecondaryButton("Scan the ID again") { step = Step.ScanMrz }
                }
                is Step.ReadingByCamera -> Message(title = "Getting the camera ready", text = current.status, busy = true)
                is Step.ScanFace -> {
                    FaceScanScreen(current.mode, current.document) { scan ->
                        scan.fold({ prove(current.document, it) }, { step = Step.Failed(it) })
                    }
                    CloseButton(close)
                }
                is Step.Proving -> Message(title = "Making your proof", text = current.status, busy = true)
                is Step.Failed -> Message(
                    title = when (current.error) {
                        is ZkPassportException.RequirementsNotMet -> "Requirements not met"
                        else -> "Something went wrong"
                    },
                    text = (current.error as? ZkPassportException)?.message() ?: current.error.message.orEmpty(),
                ) {
                    PrimaryButton("Try again") { if (current.scannedId != null) continueWith(current.scannedId) else scanId() }
                    SecondaryButton("Close") { finish(Result.failure(current.error)) }
                }
            }
        }
        (step as? Step.ReadChip)?.let { reading ->
            ChipReadScreen(
                chips, reading.details, needsPhoto = { request.facematchMode(it) != null }, onRead = ::continueWith,
                onRefused = { step = Step.TypeDetails(refused = reading.details.mrz) },
                onFailed = { step = Step.Failed(it) },
                onCancel = { step = Step.ChipReadStopped(reading.details) },
            )
        }
    }
}

/** What the chip read popup shows. */
private sealed interface ChipRead {
    data object Waiting : ChipRead
    data class Reading(val step: ChipReader.Step) : ChipRead
    data class ConnectionLost(val times: Int) : ChipRead
    data object Refused : ChipRead
    data class Done(val document: Document) : ChipRead
}

/**
 * Waits for the user to hold the phone against the ID and reads its chip, then shows for a moment that the read
 * is done, so the user knows when to move the phone away. Android cannot tell when the ID leaves the phone during
 * a read, so a read that makes no progress asks the user to keep the phone on the ID, which is right in either case.
 */
@Composable
private fun ChipReadScreen(
    chips: ChipWatcher,
    details: ChipDetails,
    needsPhoto: (IdData) -> Boolean,
    onRead: (Document) -> Unit,
    onRefused: () -> Unit,
    onFailed: (Throwable) -> Unit,
    onCancel: () -> Unit,
) {
    val activity = LocalActivity.current ?: return
    var chipRead by remember { mutableStateOf<ChipRead>(ChipRead.Waiting) }

    DisposableEffect(details) {
        chips.whyCannotRead?.let {
            onFailed(FlowException(it))
            return@DisposableEffect onDispose {}
        }
        var isShown = true
        var lostConnections = 0
        // Android finds the chip again after each read: one read runs at a time, and none after a read succeeded
        val readIsWanted = AtomicBoolean(true)
        // The chip is read on an Android thread; the screen changes on the main thread, and not after it closed
        fun onScreen(change: () -> Unit) = activity.runOnUiThread { if (isShown) change() }

        chips.onChip = onChip@{ tag ->
            if (!readIsWanted.compareAndSet(true, false)) return@onChip
            Log.i(LOG_TAG, "Chip found")
            val outcome = runCatching {
                readChip(tag, details, needsPhoto) { step ->
                    onScreen {
                        if (chipRead !is ChipRead.Reading) {
                            activity.window.decorView.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                        }
                        chipRead = ChipRead.Reading(step)
                    }
                }
            }
            outcome.fold({ Log.i(LOG_TAG, "Chip read done") }, { Log.w(LOG_TAG, "Chip read failed", it) })
            onScreen {
                val error = outcome.exceptionOrNull()
                when {
                    error == null -> chipRead = ChipRead.Done(outcome.getOrThrow())
                    error is KeyRefusedException -> chipRead = ChipRead.Refused
                    error is FlowException -> onFailed(error)
                    // Nothing was read yet, so nothing was lost: the popup keeps waiting for the chip
                    error is ChipNotReachedException && chipRead !is ChipRead.Reading -> readIsWanted.set(true)
                    else -> {
                        // Holding the phone to the ID again starts a new read
                        lostConnections += 1
                        chipRead = ChipRead.ConnectionLost(lostConnections)
                        readIsWanted.set(true)
                    }
                }
            }
        }
        onDispose {
            isShown = false
            chips.onChip = null
        }
    }

    val current = chipRead
    var readIsSlow by remember(current) { mutableStateOf(false) }
    val view = LocalView.current
    LaunchedEffect(current) {
        when (current) {
            is ChipRead.Reading -> {
                delay(SLOW_STEP_MILLISECONDS)
                readIsSlow = true
            }
            ChipRead.Refused -> {
                view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                delay(REFUSAL_SHOWN_MILLISECONDS)
                onRefused()
            }
            is ChipRead.Done -> {
                view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                delay(DONE_SHOWN_MILLISECONDS)
                onRead(current.document)
            }
            else -> Unit
        }
    }
    BackHandler(onBack = onCancel)
    ChipReadPopup(
        title = when (current) {
            ChipRead.Waiting -> "Ready to scan"
            is ChipRead.Reading -> "Scanning"
            is ChipRead.ConnectionLost -> "Connection lost"
            ChipRead.Refused -> "Details do not match"
            is ChipRead.Done -> "ID scanned successfully"
        },
        text = when (current) {
            ChipRead.Waiting -> "Hold your phone against your ID."
            is ChipRead.Reading -> if (readIsSlow) "This takes a moment. Keep your phone on your ID." else current.step.text
            is ChipRead.ConnectionLost -> when (current.times) {
                1 -> "Place your phone back on your ID to continue"
                2 -> "Keep your phone steady on the ID"
                else -> "Hold your phone firmly on the ID."
            }
            ChipRead.Refused -> "The chip did not accept the details of your ID."
            is ChipRead.Done -> "You can move your phone away."
        },
        onCancel = onCancel,
    ) {
        when (current) {
            is ChipRead.Reading -> ReadProgress(current.step)
            ChipRead.Refused ->
                Icon(Icons.Filled.Warning, contentDescription = null, tint = Zk.goldSolid, modifier = Modifier.size(72.dp))
            is ChipRead.Done ->
                Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = Zk.goldSolid, modifier = Modifier.size(72.dp))
            else -> NfcWaves()
        }
    }
}

/** The ZKPassport app's texts for the steps of a read. */
private val ChipReader.Step.text
    get() = when (this) {
        ChipReader.Step.Unlocking -> "Hold still"
        ChipReader.Step.ReadingSecurityData -> "Reading security data..."
        ChipReader.Step.ReadingDetails -> "Reading your details..."
        ChipReader.Step.ReadingPhoto -> "Reading your photo..."
    }

internal const val LOG_TAG = "ZKPassport"
private const val DONE_SHOWN_MILLISECONDS = 1_000L

/** Long enough to read the text before the details open. */
private const val REFUSAL_SHOWN_MILLISECONDS = 3_500L

/** A step of a normal read takes under a second, except the photo. */
private const val SLOW_STEP_MILLISECONDS = 3_000L

/**
 * Reads the chip with the scanned or typed details. A refused key tries the other readings of a scanned document
 * number. The log shows only the shape of a number, so a misread character can be told from the right number.
 */
private fun readChip(
    tag: Tag,
    details: ChipDetails,
    needsPhoto: (IdData) -> Boolean,
    onStep: (ChipReader.Step) -> Unit,
): Document {
    val chip = IsoDep.get(tag) ?: error("Not an ID chip")
    val mrz = details.mrz
    // The camera may have confused characters of the document number
    val otherReadings = if (details.wereTyped) emptyList() else alternativeDocumentNumbers(mrz.documentNumber).take(2)
    val documentNumbers = listOf(mrz.documentNumber) + otherReadings
    val source = if (details.wereTyped) "typed" else "scanned"
    for ((reading, documentNumber) in documentNumbers.withIndex()) {
        if (details.refusals.containsKey(documentNumber)) continue
        val shape = documentNumberShape(documentNumber)
        Log.i(LOG_TAG, "Reading ${reading + 1} of ${documentNumbers.size} of the $source document number: $shape")
        try {
            return ChipReader.read(chip, BACKey(documentNumber, mrz.dateOfBirth, mrz.dateOfExpiry), needsPhoto, onStep)
        } catch (refusal: KeyRefusedException) {
            Log.w(LOG_TAG, "The chip refused the key", refusal)
            details.refusals[documentNumber] = refusal
            // A new connection for the next reading of the number
            runCatching { chip.close() }
        }
    }
    throw details.refusals.getValue(documentNumbers.last())
}

/** How far the read is: one part per step, so the bar moves as soon as the read starts. The check mark shows the end. */
@Composable
private fun ReadProgress(step: ChipReader.Step) {
    val shown by animateFloatAsState((step.ordinal + 1f) / (ChipReader.Step.entries.size + 1))
    LinearProgressIndicator(
        progress = { shown },
        modifier = Modifier.fillMaxWidth().height(8.dp).clip(CircleShape),
        color = Zk.goldSolid,
        trackColor = Color.White.copy(alpha = 0.15f),
        drawStopIndicator = {},
    )
}

/**
 * Android has no system popup for a chip read, so this is the ZKPassport app's own: it slides up from the
 * bottom of the screen. It slides in once; its texts and picture change in place.
 */
@Composable
private fun ChipReadPopup(title: String, text: String, onCancel: () -> Unit, picture: @Composable () -> Unit) {
    val paleGold = Color(0xFFF2DCB0)
    val slidIn = remember { MutableTransitionState(false).apply { targetState = true } }
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
        AnimatedVisibility(visibleState = slidIn, enter = slideInVertically { fullHeight -> fullHeight }) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp))
                    .background(Color(0xFF142262)).navigationBarsPadding().padding(horizontal = 16.dp).padding(bottom = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(Modifier.padding(top = 12.dp, bottom = 8.dp).size(width = 80.dp, height = 5.dp).background(Color(0xFF7483C7), CircleShape))
                Column(
                    Modifier.padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(title, color = Color.White, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
                    Text(text, color = Color.White, fontSize = 16.sp, lineHeight = 22.sp, textAlign = TextAlign.Center)
                    // A fixed height, so the popup keeps its size when the picture changes
                    Box(Modifier.padding(top = 20.dp).height(96.dp).fillMaxWidth(), contentAlignment = Alignment.Center) {
                        picture()
                    }
                }
                Box(
                    Modifier.padding(horizontal = 16.dp, vertical = 12.dp).fillMaxWidth().clip(CircleShape)
                        .background(paleGold.copy(alpha = 0.05f)).border(1.dp, paleGold, CircleShape)
                        .clickable(onClick = onCancel).padding(vertical = 16.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text("Cancel", color = paleGold, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

/** The contactless sign, pulsing while the phone waits for the chip. */
@Composable
private fun NfcWaves() {
    val pulse by rememberInfiniteTransition().animateFloat(
        initialValue = 0.35f, targetValue = 1f, animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
    )
    Canvas(Modifier.size(96.dp).alpha(pulse)) {
        val wavesStart = Offset(size.width * 0.2f, size.height / 2)
        for (wave in 1..3) {
            val radius = size.width * 0.22f * wave
            drawArc(
                color = Zk.goldSolid, startAngle = -45f, sweepAngle = 90f, useCenter = false,
                topLeft = Offset(wavesStart.x - radius, wavesStart.y - radius), size = Size(radius * 2, radius * 2),
                style = Stroke(width = 6.dp.toPx(), cap = StrokeCap.Round),
            )
        }
    }
}

/** The ID types the flow can read. The cards are the App Clip's "Choose an ID type" list, as in the iOS SDK. */
@Composable
private fun IdTypeList(offered: List<IdType>, onChoose: (IdType) -> Unit) {
    Column(Modifier.fillMaxSize().padding(horizontal = Zk.horizontalPadding), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(
            "Choose an ID type", color = Zk.textNear, fontSize = 26.sp, fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(top = 64.dp, bottom = 8.dp),
        )
        for (idType in offered) {
            when (idType) {
                IdType.CHIP -> IdTypeCard("Passport or ID card", "Scan the ID, then read its chip with your phone", passportIcon) {
                    onChoose(idType)
                }
                IdType.CAMERA_READ -> IdTypeCard(
                    "My ID has no chip", "Scan your passport or ID card with the camera, then scan your face", cameraIcon,
                ) { onChoose(idType) }
                IdType.AADHAAR -> IdTypeCard(
                    "Aadhaar", "Scan the Secure QR code on your Aadhaar card, letter or the mAadhaar app", qrCodeIcon,
                ) { onChoose(idType) }
            }
        }
    }
}

@Composable
private fun IdTypeCard(name: String, description: String, icon: ImageVector, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(idTypeCardColor).clickable(onClick = onClick)
            .padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(40.dp).background(Zk.goldSolid, CircleShape), contentAlignment = Alignment.Center) {
            Icon(icon, contentDescription = null, tint = Zk.navy, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(name, color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            Text(description, color = Zk.textSecondary, fontSize = 12.sp)
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = Zk.goldSolid)
    }
}

// The card colour of the iOS SDK's list
private val idTypeCardColor = Color(0xFF2A3771)

// Material's "book", "photo camera" and "QR code" icons, which the core icon set lacks
private val passportIcon = icon(
    "Passport", "M18,2H6C4.9,2 4,2.9 4,4v16c0,1.1 0.9,2 2,2h12c1.1,0 2,-0.9 2,-2V4C20,2.9 19.1,2 18,2zM6,4h5v8l-2.5,-1.5L6,12V4z",
)
private val cameraIcon = icon(
    "Camera",
    "M12,12m-3.2,0a3.2,3.2 0,1 1,6.4 0a3.2,3.2 0,1 1,-6.4 0",
    "M9,2L7.17,4H4C2.9,4 2,4.9 2,6v12c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V6c0,-1.1 -0.9,-2 -2,-2h-3.17L15,2H9zM12,17c-2.76,0 -5,-2.24 -5,-5s2.24,-5 5,-5 5,2.24 5,5 -2.24,5 -5,5z",
)
private val qrCodeIcon = icon(
    "QR code",
    "M3,11h8V3H3V11zM5,5h4v4H5V5zM3,21h8v-8H3V21zM5,15h4v4H5V15zM13,3v8h8V3H13zM19,9h-4V5h4V9z",
    "M19,19h2v2h-2zM13,13h2v2h-2zM15,15h2v2h-2zM13,17h2v2h-2zM15,19h2v2h-2zM17,17h2v2h-2zM17,13h2v2h-2zM19,15h2v2h-2z",
)

private fun icon(name: String, vararg paths: String): ImageVector =
    ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f)
        .apply { paths.forEach { addPath(addPathNodes(it), fill = SolidColor(Color.Black)) } }
        .build()

@Composable
private fun Message(title: String, text: String, busy: Boolean = false, actions: @Composable ColumnScope.() -> Unit = {}) {
    Column(
        Modifier.fillMaxSize().padding(horizontal = Zk.horizontalPadding).padding(bottom = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.weight(1f))
        if (busy) CircularProgressIndicator(color = Color.White, modifier = Modifier.padding(bottom = 8.dp))
        Text(title, color = Zk.textNear, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        Text(text, color = Zk.textMuted, fontSize = 16.sp, textAlign = TextAlign.Center)
        Spacer(Modifier.weight(1f))
        actions()
    }
}

@Composable
internal fun PrimaryButton(title: String, enabled: Boolean = true, onClick: () -> Unit) {
    Box(
        Modifier.fillMaxWidth().height(56.dp).alpha(if (enabled) 1f else 0.4f).clip(CircleShape).background(Zk.gold)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(title, color = Color.Black, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun SecondaryButton(title: String, onClick: () -> Unit) {
    Text(
        title, color = Zk.textSecondary, fontSize = 16.sp, fontWeight = FontWeight.Medium,
        modifier = Modifier.clip(CircleShape).clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

@Composable
private fun CloseButton(onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.padding(4.dp)) {
        Icon(Icons.Filled.Close, contentDescription = "Close", tint = Color.White)
    }
}

/** Goes back by the button and by the phone's Back. */
@Composable
private fun BackButton(onClick: () -> Unit) {
    BackHandler(onBack = onClick)
    IconButton(onClick = onClick, modifier = Modifier.padding(4.dp)) {
        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = Color.White)
    }
}
