package id.zkpassport.sdk

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import android.util.Log
import com.gemalto.jp2.JP2Decoder
import id.zkpassport.sdk.core.IdData
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.security.MessageDigest
import java.security.Security
import net.sf.scuba.smartcards.CardService
import net.sf.scuba.smartcards.CardServiceException
import org.jmrtd.BACKey
import org.jmrtd.CardServiceProtocolException
import org.jmrtd.PassportService
import org.jmrtd.lds.CardAccessFile
import org.jmrtd.lds.PACEInfo
import org.jmrtd.lds.SODFile
import org.jmrtd.lds.icao.DG2File
import org.spongycastle.jce.provider.BouncyCastleProvider

/** The chip refused the access key, so the scanned details it was built from are wrong. */
internal class KeyRefusedException(cause: Exception) : Exception(cause)

/** Android found the chip but could not connect to it, as when the phone is still moving towards the ID. */
internal class ChipNotReachedException(cause: Exception) : Exception(cause)

/**
 * Reads the files the proofs need from an ID's chip, and its photo for a face check, in the steps of the ZKPassport
 * app's reader.
 */
internal object ChipReader {
    private const val TIMEOUT_MILLISECONDS = 8_000

    /** A chip slowed down by failed tries needed 10 s for PACE. */
    private const val PACE_TIMEOUT_MILLISECONDS = 30_000

    /**
     * Android cannot tell that the ID left the phone during a command, only that the command got no answer in
     * time. A file read command takes 20 to 60 ms, so a short limit shows a lost chip within seconds.
     */
    private const val FILE_READ_TIMEOUT_MILLISECONDS = 2_000
    private const val READ_BLOCK_BYTES = 160

    /** The parts of a read, in the order they run. The photo is read only for a face check. */
    enum class Step { Unlocking, ReadingSecurityData, ReadingDetails, ReadingPhoto }

    /** The last PACE step, where the chip checks the key. */
    private const val PACE_KEY_CHECK_STEP = 4

    init {
        // jmrtd needs ciphers that Android's own provider lacks
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        // Keystore keys must still reach Android's own provider first
        Security.getProvider("AndroidKeyStoreBCWorkaround")?.let {
            Security.removeProvider(it.name)
            Security.insertProviderAt(it, 1)
        }
    }

    fun read(chip: IsoDep, accessKey: BACKey, needsPhoto: (IdData) -> Boolean, onStep: (Step) -> Unit): Document {
        chip.timeout = TIMEOUT_MILLISECONDS
        val cardService = CardService.getInstance(chip)
        val passportService = PassportService(
            cardService, PassportService.EXTENDED_MAX_TRANCEIVE_LENGTH, READ_BLOCK_BYTES, true, true,
        )
        try {
            try {
                cardService.open()
            } catch (error: CardServiceException) {
                throw ChipNotReachedException(error)
            }
            passportService.open()
            onStep(Step.Unlocking)
            var paceRefusal: Exception? = null
            val unlockedWithPace = try {
                unlockWithPace(passportService, chip, accessKey)
            } catch (error: Exception) {
                // A lost chip cannot be unlocked with BAC either
                if (isConnectionLost(error)) throw error
                // After this refusal some chips do not answer BAC until the time limit
                if (isRefusedByPaceKeyCheck(error)) throw KeyRefusedException(error)
                // Not final: BAC is tried next
                Log.i(LOG_TAG, "PACE did not open the chip", error)
                paceRefusal = error.takeIf(::isKeyRefused)
                false
            }
            passportService.sendSelectApplet(unlockedWithPace)
            if (!unlockedWithPace) unlockWithBac(passportService, accessKey, paceRefusal)
            chip.timeout = FILE_READ_TIMEOUT_MILLISECONDS
            onStep(Step.ReadingSecurityData)
            val sod = passportService.getInputStream(PassportService.EF_SOD, READ_BLOCK_BYTES).readBytes()
            onStep(Step.ReadingDetails)
            val dg1 = passportService.getInputStream(PassportService.EF_DG1, READ_BLOCK_BYTES).readBytes()
            val id = IdData.Chip(sod = sod, dg1 = dg1, isTestDocument = false)
            if (!needsPhoto(id)) return Document(id, faceImage = null)
            onStep(Step.ReadingPhoto)
            val dg2 = passportService.getInputStream(PassportService.EF_DG2, READ_BLOCK_BYTES).readBytes()
            return Document(id, faceImage = idPhoto(dg2, sod))
        } finally {
            runCatching { passportService.close() }
        }
    }

    /**
     * The photo in the chip's photo file as JPEG, which the face library reads. Null when the file is not the one
     * the chip's signed data names, or its photo cannot be decoded.
     */
    private fun idPhoto(dg2: ByteArray, sod: ByteArray): ByteArray? {
        try {
            val signedData = SODFile(sod.inputStream())
            val dg2Hash = MessageDigest.getInstance(signedData.digestAlgorithm).digest(dg2)
            if (!dg2Hash.contentEquals(signedData.dataGroupHashes[2])) {
                Log.w(LOG_TAG, "The chip's photo does not match its signed data")
                return null
            }
            // The same call as in the ZKPassport app's reader
            @Suppress("DEPRECATION")
            val image = DG2File(dg2.inputStream()).faceInfos.flatMap { it.faceImageInfos }.first()
            val encoded = ByteArray(image.imageLength).also { DataInputStream(image.imageInputStream).readFully(it) }
            val photo = checkNotNull(
                if (JP2Decoder.isJPEG2000(encoded)) JP2Decoder(encoded).decode() else BitmapFactory.decodeByteArray(encoded, 0, encoded.size),
            )
            return ByteArrayOutputStream().also { photo.compress(Bitmap.CompressFormat.JPEG, 100, it) }.toByteArray()
        } catch (error: Exception) {
            // The error's text can quote bytes of the chip's files, so only its kind is logged
            Log.w(LOG_TAG, "The chip's photo could not be read: ${error.javaClass.simpleName}")
            return null
        }
    }

    /** PACE is the newer way to unlock a chip. Returns false when the chip does not offer it. */
    private fun unlockWithPace(passportService: PassportService, chip: IsoDep, accessKey: BACKey): Boolean {
        val paceInfo = try {
            CardAccessFile(passportService.getInputStream(PassportService.EF_CARD_ACCESS, READ_BLOCK_BYTES))
                .securityInfos.filterIsInstance<PACEInfo>().firstOrNull()
        } catch (error: Exception) {
            if (isConnectionLost(error)) throw error
            null
        } ?: return false
        chip.timeout = PACE_TIMEOUT_MILLISECONDS
        try {
            // The same call as in the ZKPassport app's reader
            @Suppress("DEPRECATION")
            passportService.doPACE(accessKey, paceInfo.objectIdentifier, PACEInfo.toParameterSpec(paceInfo.parameterId))
            return true
        } finally {
            chip.timeout = TIMEOUT_MILLISECONDS
        }
    }

    private fun unlockWithBac(passportService: PassportService, accessKey: BACKey, paceRefusal: Exception?) {
        // Some chips let their files be read without a key
        if (runCatching { passportService.getInputStream(PassportService.EF_COM, READ_BLOCK_BYTES).read() }.isSuccess) return
        try {
            passportService.doBAC(accessKey)
        } catch (error: CardServiceException) {
            val refusal = error.takeIf(::isKeyRefusedByBac) ?: paceRefusal
            if (refusal != null) throw KeyRefusedException(refusal)
            // Without a status word the connection was lost, so the read can be tried again
            if (error.sw == CardServiceException.SW_NONE) throw error
            Log.w(LOG_TAG, "The chip opened with neither PACE nor BAC", error)
            throw FlowException("Couldn't read the chip of your ID. Please try again.")
        }
    }

    /** A chip refuses a wrong key with 6300, or with 63Cx when it counts the tries left. */
    private fun isKeyRefused(error: Exception) =
        error is CardServiceException && (error.sw == 0x6300 || error.sw in 0x63C0..0x63CF)

    /** Some chips refuse a wrong key in BAC with 6982. In PACE it means that the chip cannot run PACE. */
    private fun isKeyRefusedByBac(error: CardServiceException) = isKeyRefused(error) || error.sw == 0x6982

    /** An earlier PACE step can refuse for another reason, such as a chip without PACE for this key. */
    private fun isRefusedByPaceKeyCheck(error: Exception) =
        error is CardServiceProtocolException && error.step == PACE_KEY_CHECK_STEP && isKeyRefused(error)

    /** Android lost the chip. A chip that answers with an error, such as a missing file, is still there. */
    private fun isConnectionLost(error: Throwable) = generateSequence(error) { it.cause }.any { it is TagLostException }
}
