package id.zkpassport.sdk.cameraread

import android.content.Context
import com.regula.documentreader.api.DocumentReader
import com.regula.documentreader.api.completions.IDocumentReaderPrepareDbCompletion
import com.regula.documentreader.api.completions.model.PrepareProgress
import com.regula.documentreader.api.errors.DocumentReaderException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow

// The documents Regula can recognise, 160 MB. Used on the main thread.
internal object RegulaDatabase {
    // Every document of every country, with the authenticity checks a phone can run
    const val ID = "FullAuthLight"

    // How much of a running download is done
    val percent = MutableStateFlow<Int?>(null)

    // A download goes on when the user closes the flow that started it
    private val scope = MainScope()
    private var running: Deferred<Unit>? = null

    // Callers share one download. Regula downloads nothing when the phone already has the database.
    fun download(context: Context): Deferred<Unit> =
        running?.takeIf { it.isActive } ?: scope.async {
            regulaStep("The document database could not be loaded") { done ->
                val completion = object : IDocumentReaderPrepareDbCompletion() {
                    override fun onPrepareProgressChanged(progress: PrepareProgress) {
                        percent.value = progress.progress
                    }

                    override fun onPrepareCompleted(succeeded: Boolean, error: DocumentReaderException?) {
                        percent.value = null
                        done(succeeded, error)
                    }
                }
                DocumentReader.Instance().prepareDatabase(context.applicationContext, ID, completion)
            }
        }.also { running = it }
}
