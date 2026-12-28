package id.zkpassport.sdk.cameraread

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import com.regula.documentreader.api.DocumentReader
import com.regula.documentreader.api.enums.Scenario
import com.regula.documentreader.api.errors.DocumentReaderException
import com.regula.documentreader.api.params.DocReaderConfig
import id.zkpassport.sdk.CameraIdReader
import id.zkpassport.sdk.CameraRead
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

/**
 * Reads a passport or ID card without a chip with Regula's Document Reader, and checks that it is a real document
 * with the rules of the ZKPassport app. It changes the settings of Regula's shared reader and replaces a database the
 * app loaded for its own scans.
 *
 * `licence` is the content of our Regula licence file. Regula accepts it only in an app whose package name it lists.
 *
 * Pass `documentKind` when the app already knows it, so the first scan does not ask the user. Later scans ask, since the
 * user may want to try another ID.
 */
class RegulaCameraReader(private val licence: ByteArray, documentKind: DocumentKind? = null) : CameraIdReader {
    enum class DocumentKind { PASSPORT, ID_CARD }

    private var firstScanKind = documentKind

    override fun prepare(context: Context) {
        if (!DocumentReader.Instance().isReady) RegulaDatabase.download(context)
    }

    override suspend fun read(activity: Activity, onStatus: (String) -> Unit): CameraRead = withContext(Dispatchers.Main) {
        val twoSided = firstScanKind?.let { it == DocumentKind.ID_CARD } ?: askIfTwoSided(activity)
        firstScanKind = null
        prepareReader(activity, onStatus)
        val results = ScanSession(activity, twoSided).run()
        val rejections = results.rejections(twoSided)
        if (rejections.isNotEmpty()) {
            results.logRefusal(activity, rejections)
            throw CameraReadException(rejections)
        }
        val portrait = results.portraitField?.data ?: throw CameraReadException(listOf(ScanRejection.PortraitMissing))
        CameraRead(mrz = results.joinedMrz, portrait = portrait)
    }

    // A card has its portrait on the front and its MRZ on the back, so both sides are read
    private suspend fun askIfTwoSided(activity: Activity): Boolean = suspendCoroutine { continuation ->
        AlertDialog.Builder(activity)
            .setTitle("What do you want to scan?")
            .setItems(arrayOf("Passport", "ID card")) { _, item -> continuation.resume(item == 1) }
            .setNegativeButton("Cancel") { _, _ -> continuation.resumeWithException(CancellationException()) }
            .setOnCancelListener { continuation.resumeWithException(CancellationException()) }
            .show()
    }

    private suspend fun prepareReader(activity: Activity, onStatus: (String) -> Unit) {
        val reader = DocumentReader.Instance()
        if (!reader.isReady || reader.version?.database?.databaseID != RegulaDatabase.ID) {
            loadDatabaseAndStart(activity, onStatus)
            // Regula keeps the database it loaded first, so another one is removed before ours can load
            val loaded = reader.version?.database?.databaseID
            if (loaded != null && loaded != RegulaDatabase.ID) {
                reader.removeDatabase(activity)
                reader.deinitializeReader()
                loadDatabaseAndStart(activity, onStatus)
            }
        }
        if (reader.availableScenarios.none { it.name == Scenario.SCENARIO_FULL_AUTH }) {
            throw CameraReadException(listOf(ScanRejection.AuthenticityUnavailable))
        }
    }

    private suspend fun loadDatabaseAndStart(activity: Activity, onStatus: (String) -> Unit) {
        val reader = DocumentReader.Instance()
        onStatus("Almost ready...")
        coroutineScope {
            val showProgress = launch { RegulaDatabase.percent.filterNotNull().collect { onStatus("Loading… $it%") } }
            RegulaDatabase.download(activity).await()
            showProgress.cancel()
        }
        onStatus("Almost ready...")
        // The licence ships with the app, so there is nothing to fetch online
        val config = DocReaderConfig(licence).apply { setLicenseUpdate(false) }
        regulaStep("The document reader could not start") { done ->
            reader.initializeReader(activity, config) { succeeded, error -> done(succeeded, error) }
        }
    }
}

// Regula reports the result of a start-up step once, as a flag and its own error
internal suspend fun regulaStep(
    failure: String,
    step: (done: (Boolean, DocumentReaderException?) -> Unit) -> Unit,
) = suspendCoroutine { continuation ->
    step { succeeded, error ->
        if (succeeded) continuation.resume(Unit) else continuation.resumeWithException(CameraReadException(failure, error))
    }
}
