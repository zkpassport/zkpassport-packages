package id.zkpassport.sdk

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailabilityLight
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityServiceException
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.model.IntegrityErrorCode
import id.zkpassport.sdk.core.FaceScan
import id.zkpassport.sdk.core.FacematchClientData
import id.zkpassport.sdk.core.HttpException
import id.zkpassport.sdk.core.HttpRequest
import id.zkpassport.sdk.core.playIntegrityNonce
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject

/**
 * Signs a face match for the app that runs the SDK, as the ZKPassport app does: a new hardware key of the phone
 * signs the match, and Play Integrity's verdict on the app and the phone is tied to that signature.
 */
internal object FaceScanSigner {
    private const val KEY_STORE = "AndroidKeyStore"
    private const val KEY_STORE_SIGNER = "AndroidKeyStoreBCWorkaround"
    // Demo shortcut: our API opens the verdicts of the ZKPassport app only. A client's app needs its keys there.
    private const val DECRYPT_URL = "https://api.zkpassport.id/api/app-attest/android/decrypt-token"

    /** A key with an attestation challenge can be provisioned over the network on first use. */
    private const val KEY_GENERATION_TIMEOUT_MILLISECONDS = 20_000L

    /** One Play Integrity request. A slow one is tried again. */
    private const val INTEGRITY_REQUEST_TIMEOUT_MILLISECONDS = 15_000L

    /** The signature and the verdict, with all their tries. */
    private const val ATTESTATION_TIMEOUT_MILLISECONDS = 60_000L
    private const val DECRYPT_TIMEOUT_SECONDS = 30u
    private const val TRIES = 3
    private const val FIRST_RETRY_WAIT_MILLISECONDS = 1_000L

    private const val NO_INTERNET = "No internet connection. Check it and try again."
    private const val TRY_LATER = "The phone check is not available right now. Try again in a few minutes."
    private const val NOT_VERIFIED = "We couldn't verify this phone. Try again."

    private val detached = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Play Integrity needs Google Play. The screens check this before the user scans their face. */
    fun hasGooglePlay(context: Context) =
        GoogleApiAvailabilityLight.getInstance().isGooglePlayServicesAvailable(context) == ConnectionResult.SUCCESS

    suspend fun sign(context: Context, signedData: FacematchClientData): FaceScan {
        val keyId = UUID.randomUUID().toString()
        val keyAlias = "zkpassport_attestation_$keyId"
        awaitAtMost(KEY_GENERATION_TIMEOUT_MILLISECONDS) { generateKey(context, keyAlias, keyId) }
        return awaitAtMost(ATTESTATION_TIMEOUT_MILLISECONDS) { attest(context, keyAlias, signedData) }
    }

    /** A stuck keystore or network call cannot be stopped, so this ends only the wait for it. */
    private suspend fun <T : Any> awaitAtMost(milliseconds: Long, work: suspend () -> T): T {
        val running = detached.async { work() }
        try {
            return withTimeoutOrNull(milliseconds) { running.await() } ?: throw FlowException(NO_INTERNET)
        } finally {
            running.cancel()
        }
    }

    /** A hardware key that carries an attestation challenge, in StrongBox when the phone has one. */
    private fun generateKey(context: Context, alias: String, challenge: String) {
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            try {
                return generateKeyPair(alias, challenge, inStrongBox = true)
            } catch (error: Exception) {
                Log.w(LOG_TAG, "No key from StrongBox, trying without it", error)
            }
        }
        try {
            generateKeyPair(alias, challenge, inStrongBox = false)
        } catch (error: Exception) {
            Log.w(LOG_TAG, "No hardware key", error)
            throw FlowException("This phone does not have the secure hardware the face check needs.")
        }
    }

    private fun generateKeyPair(alias: String, challenge: String, inStrongBox: Boolean) {
        val keySpec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
            .setAttestationChallenge(challenge.toByteArray())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) keySpec.setIsStrongBoxBacked(inStrongBox)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEY_STORE).apply { initialize(keySpec.build()) }.generateKeyPair()
    }

    private suspend fun attest(context: Context, keyAlias: String, signedData: FacematchClientData): FaceScan {
        val keyStore = KeyStore.getInstance(KEY_STORE).apply { load(null) }
        try {
            val certificates = keyStore.getCertificateChain(keyAlias).map { it.encoded }
            // The keystore's own signer, as in the ZKPassport app: the chip reader puts another provider first
            val signature = Signature.getInstance("SHA256withECDSA", KEY_STORE_SIGNER).run {
                initSign(keyStore.getKey(keyAlias, null) as PrivateKey)
                update(signedData.hashToAttest)
                sign()
            }
            val nonce = playIntegrityNonce(signedData.hashToAttest, signature)
            val token = withRetries { integrityToken(context, nonce) }
            val verdict = withRetries { openedVerdict(token, certificates) }
            val verdictSignature = verdict.getJSONArray("signature")
            return FaceScan.PlayIntegrity(
                clientData = signedData.clientData,
                keyCertificates = certificates,
                signature = signature,
                integrityToken = Base64.decode(verdict.getString("decryptedTokenBase64"), Base64.DEFAULT),
                integrityTokenSignature = ByteArray(verdictSignature.length()) { verdictSignature.getInt(it).toByte() },
            )
        } finally {
            // The key signs one face match only
            keyStore.deleteEntry(keyAlias)
        }
    }

    /** The ZKPassport app's rule: three tries, with a wait of one second that doubles. */
    private suspend fun <T> withRetries(attempt: suspend () -> T): T {
        var wait = FIRST_RETRY_WAIT_MILLISECONDS
        repeat(TRIES - 1) {
            try {
                return attempt()
            } catch (failure: RetryableFailure) {
                delay(wait)
                wait *= 2
            }
        }
        return attempt()
    }

    private suspend fun integrityToken(context: Context, nonce: String): String =
        // Play Integrity has no time limit of its own
        withTimeoutOrNull(INTEGRITY_REQUEST_TIMEOUT_MILLISECONDS) {
            suspendCancellableCoroutine { request ->
                IntegrityManagerFactory.create(context.applicationContext)
                    .requestIntegrityToken(IntegrityTokenRequest.builder().setNonce(nonce).build())
                    .addOnSuccessListener { request.resume(it.token()) }
                    .addOnFailureListener { request.resumeWithException(integrityFailure(it)) }
            }
        } ?: throw RetryableFailure(NO_INTERNET)

    /** What the user can do about a failed Play Integrity request, sorted as in the ZKPassport app. */
    private fun integrityFailure(error: Exception): FlowException {
        val code = (error as? IntegrityServiceException)?.errorCode
        Log.w(LOG_TAG, "Play Integrity failed with code $code")
        return when (code) {
            IntegrityErrorCode.API_NOT_AVAILABLE, IntegrityErrorCode.PLAY_STORE_NOT_FOUND,
            IntegrityErrorCode.PLAY_STORE_ACCOUNT_NOT_FOUND, IntegrityErrorCode.PLAY_SERVICES_NOT_FOUND,
            IntegrityErrorCode.PLAY_STORE_VERSION_OUTDATED, IntegrityErrorCode.PLAY_SERVICES_VERSION_OUTDATED,
            -> FlowException("Update Google Play and sign in to it, then try again.")
            IntegrityErrorCode.APP_NOT_INSTALLED, IntegrityErrorCode.APP_UID_MISMATCH ->
                FlowException("Install this app from Google Play to use the face check.")
            IntegrityErrorCode.NETWORK_ERROR -> RetryableFailure(NO_INTERNET)
            IntegrityErrorCode.TOO_MANY_REQUESTS, IntegrityErrorCode.CANNOT_BIND_TO_SERVICE,
            IntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE, IntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
            IntegrityErrorCode.INTERNAL_ERROR,
            -> RetryableFailure(TRY_LATER)
            // Not an answer from Play Integrity
            null -> RetryableFailure(NOT_VERIFIED)
            else -> FlowException(NOT_VERIFIED)
        }
    }

    /** Play Integrity's verdict, opened by our API: the phone cannot read the token Google gives it. */
    private suspend fun openedVerdict(token: String, certificates: List<ByteArray>): JSONObject {
        val body = JSONObject()
            .put("token", token)
            .put("certificateChain", JSONArray(certificates.map { Base64.encodeToString(it, Base64.NO_WRAP) }))
        val reply = try {
            UrlConnectionHttpClient.send(
                HttpRequest(
                    DECRYPT_URL, mapOf("Content-Type" to "application/json", "Accept" to "application/json"),
                    body.toString().toByteArray(), DECRYPT_TIMEOUT_SECONDS,
                ),
            )
        } catch (error: HttpException) {
            throw RetryableFailure(NO_INTERNET)
        }
        val status = reply.status.toInt()
        if (status == 200) return JSONObject(reply.body.decodeToString())
        Log.w(LOG_TAG, "Our API did not open Play Integrity's verdict: status $status")
        // A status below 500 refuses this token, so sending it again cannot help
        throw if (status >= 500) RetryableFailure(TRY_LATER) else FlowException(NOT_VERIFIED)
    }
}

/** A failed step that the ZKPassport app tries again. */
private class RetryableFailure(message: String) : FlowException(message)
