package id.zkpassport.sdk

import android.app.ActivityManager
import android.content.Context
import android.os.Environment
import android.os.StatFs
import com.noirandroid.lib.Circuit
import com.noirandroid.lib.Noir
import id.zkpassport.sdk.core.CircuitToProve
import id.zkpassport.sdk.core.Prover
import id.zkpassport.sdk.core.ProverException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.max

/**
 * Makes the proofs the Rust core asks for, on this phone. It catches every Throwable, as the app's NoirModule does:
 * an error such as running out of memory would otherwise close the client's app.
 */
internal class NoirProver(context: Context) : Prover {
    private val deviceMemory = ActivityManager.MemoryInfo()
        .also { context.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }.totalMem

    override suspend fun setUp(srsPath: String, circuitSize: UInt) {
        setUpLock.withLock {
            // The prover keeps one setup for the whole app, and every ZKPassport object asks for it
            if (circuitSize <= circuitSizeSetUp) return
            srsPointCount = withContext(Dispatchers.Default) {
                try {
                    Noir.setup_srs(circuitSize.toInt(), srsPath)
                } catch (error: Throwable) {
                    throw ProverException.Failed(withoutInputValues(error))
                }
            }
            circuitSizeSetUp = circuitSize
        }
    }

    override suspend fun prove(circuit: CircuitToProve): ByteArray = withContext(Dispatchers.Default) {
        val noirCircuit: Circuit
        val inputs: Map<String, Any>
        try {
            noirCircuit = loadCircuit(circuit)
            noirCircuit.num_points = srsPointCount
            inputs = JSONObject(circuit.inputsJson).toProverInputs()
        } catch (error: Throwable) {
            throw ProverException.Failed(withoutInputValues(error))
        }
        try {
            noirCircuit.prove(inputs, circuit.vkey.toHex()).hexToBytes()
        } catch (error: Throwable) {
            // Inputs that cannot be solved mean the ID fails the circuit's check, not that the prover broke
            val inputsSolveTheCircuit = runCatching { noirCircuit.execute(inputs) }.isSuccess
            throw if (inputsSolveTheCircuit) {
                ProverException.Failed(withoutInputValues(error))
            } else {
                ProverException.InputsRejected(withoutInputValues(error))
            }
        }
    }

    // The ZKPassport app's rule: a large circuit, or a smaller one on a phone with little memory, keeps part of the
    // prover's memory on disk, with 1 GB of the disk left free
    private fun loadCircuit(circuit: CircuitToProve): Circuit {
        val size = circuit.size.toInt()
        val lowMemoryMode = size >= 1_048_576 ||
            (size >= 524_288 && deviceMemory < 6_000_000_000) ||
            (size >= 262_144 && deviceMemory < 4_000_000_000)
        val diskSpace =
            if (lowMemoryMode) max(0, StatFs(Environment.getDataDirectory().path).availableBytes - 1_073_741_824) else 0
        return Circuit.fromJsonManifest(circuit.packagedCircuit.decodeToString(), size, lowMemoryMode && diskSpace > 0, diskSpace)
    }

    /** The prover's error text can quote an input value, which is ID data: keep only what comes before it. */
    private fun withoutInputValues(error: Throwable): String =
        "${error.javaClass.simpleName}: ${error.message.orEmpty().substringBefore(':').substringBefore('\'')}"

    private fun JSONObject.toProverInputs(): Map<String, Any> =
        keys().asSequence().associateWith { toProverInput(get(it)) }

    private fun toProverInput(json: Any): Any = when (json) {
        is JSONObject -> json.toProverInputs()
        is JSONArray -> List(json.length()) { toProverInput(json.get(it)) }
        // noir_android reads a number only as a Double, which is how the React Native app passes it
        is Number -> json.toDouble()
        else -> json
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun String.hexToBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object {
        val setUpLock = Mutex()
        var circuitSizeSetUp = 0u
        var srsPointCount = 0
    }
}
