package id.zkpassport.sdk

import android.content.Context
import id.zkpassport.sdk.core.Bind
import id.zkpassport.sdk.core.ProofMode
import id.zkpassport.sdk.core.Query
import id.zkpassport.sdk.core.Request
import id.zkpassport.sdk.core.Service
import id.zkpassport.sdk.core.ZkPassport
import java.io.File

/**
 * Entry point of the ZKPassport SDK. Create one for the client's domain, then build requests with
 * `createRequest`. `domain` is the same as the client's server uses: proofs are bound to it. Check [isSupported]
 * first.
 */
class ZKPassport(context: Context, domain: String) {
    init {
        if (!isSupported) throw UnsupportedOperationException("ZKPassport runs on 64-bit ARM phones only")
    }

    // A folder of its own: the SDK replaces old files there by name
    private val cacheFolder = File(context.cacheDir, "zkpassport")
    private val core = ZkPassport(domain, UrlConnectionHttpClient, NoirProver(context), cacheFolder.path)

    /**
     * A proof request, built in the app. The client's server checks the proofs against its own copy of the
     * query and service. Without a `mode`, the proofs are made in fast mode.
     */
    fun createRequest(
        query: Query,
        service: Service,
        bind: Bind? = null,
        purpose: String? = null,
        mode: ProofMode? = null,
    ): Request = core.createRequest(query, service, bind, purpose, mode)

    /**
     * A request for a policy of the client's project in the ZKPassport dashboard. The policy holds the query,
     * and the app cannot change it. Without a scope in `service` the policy's id is the scope, and without a
     * `purpose` the policy's purpose is shown.
     */
    suspend fun createRequest(
        policyId: String,
        service: Service,
        bind: Bind? = null,
        purpose: String? = null,
        mode: ProofMode? = null,
    ): Request = core.createPolicyRequest(policyId, service, bind, purpose, mode)

    /**
     * A request from JSON, with the field names of the JavaScript SDK's `createRequest`:
     * `{ "query": {...}, "service": {...}, "bind": {...}, "purpose": "...", "mode": "fast" }`, or with
     * `"policyId": "..."` in place of the query.
     */
    suspend fun createRequest(json: String): Request = core.createRequestFromJson(json)

    /** Checks that the SDK can reach the ZKPassport registry. Returns the latest circuits root on Ethereum. */
    suspend fun latestCircuitsRoot(): String = core.latestCircuitsRoot()

    companion object {
        /** False on a phone or emulator that is not 64-bit ARM: the SDK's native code is built for those only. */
        val isSupported: Boolean by lazy {
            try {
                System.loadLibrary("zkpassport_mobile")
                true
            } catch (_: UnsatisfiedLinkError) {
                false
            }
        }
    }
}
