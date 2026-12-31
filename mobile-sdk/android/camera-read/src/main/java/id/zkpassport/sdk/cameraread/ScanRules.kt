package id.zkpassport.sdk.cameraread

import android.content.Context
import android.util.Log
import com.regula.documentreader.api.enums.eCheckDiagnose
import com.regula.documentreader.api.enums.eCheckResult
import com.regula.documentreader.api.enums.eGraphicFieldType
import com.regula.documentreader.api.enums.eImageQualityCheckType
import com.regula.documentreader.api.enums.eRPRM_Authenticity
import com.regula.documentreader.api.enums.eRPRM_ResultType
import com.regula.documentreader.api.enums.eRPRM_SecurityFeatureType
import com.regula.documentreader.api.enums.eVisualFieldType
import com.regula.documentreader.api.results.DocumentReaderGraphicField
import com.regula.documentreader.api.results.DocumentReaderResults
import com.regula.documentreader.api.results.DocumentReaderTextField
import com.regula.documentreader.api.results.authenticity.DocumentReaderAuthenticityElement
import id.zkpassport.sdk.core.cameraReadNamesAcceptedCountries
import java.time.DateTimeException
import java.time.LocalDate
import java.time.ZoneOffset

private const val LOG_TAG = "ZKPassport"

private const val OK = eCheckResult.CH_CHECK_OK
private const val ERROR = eCheckResult.CH_CHECK_ERROR

// Below this confidence, a printed value unlike the MRZ is a misreading, not a disagreement
private const val MIN_PRINTED_CONFIDENCE = 95

private val nameFields = listOf(
    eVisualFieldType.FT_SURNAME, eVisualFieldType.FT_GIVEN_NAMES, eVisualFieldType.FT_SURNAME_AND_GIVEN_NAMES,
)

private val storedFields = listOf(
    eVisualFieldType.FT_SURNAME, eVisualFieldType.FT_GIVEN_NAMES, eVisualFieldType.FT_DOCUMENT_NUMBER,
    eVisualFieldType.FT_NATIONALITY_CODE, eVisualFieldType.FT_ISSUING_STATE_CODE, eVisualFieldType.FT_DATE_OF_BIRTH,
    eVisualFieldType.FT_DATE_OF_EXPIRY, eVisualFieldType.FT_SEX, eVisualFieldType.FT_MRZ_STRINGS,
)

// The printed details that tie the MRZ to a passport's page, with the name the user sees for each
private val passportBindingFields = listOf(
    "name" to nameFields,
    "date of birth" to listOf(eVisualFieldType.FT_DATE_OF_BIRTH),
    "passport number" to listOf(eVisualFieldType.FT_DOCUMENT_NUMBER),
)

// The page is a print, not a screen or a photocopy
private val requiredSecurityElements = listOf(
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_LIVENESS_ELECTRONIC_DEVICE,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_LIVENESS_BLACK_AND_WHITE_COPY_CHECK,
)

// The checks that need the document tilted under the flash
private val dynamicSecurityElements = listOf(
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_HOLO_SIMPLE,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_HOLO_VERIFY_STATIC,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_HOLO_VERIFY_MULTI_STATIC,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_HOLO_VERIFY_DINAMIC,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_LIVENESS_OVI,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_LIVENESS_MLI,
    eRPRM_SecurityFeatureType.SECURITY_FEATURE_TYPE_LIVENESS_DYNAPRINT_CHECK,
)

// The checks only a template that knows the document's security features can run
private val templateSecurityElements = dynamicSecurityElements

// Upper case, without line breaks; empty when Regula read no MRZ
internal val DocumentReaderResults.joinedMrz: String
    get() = getTextFieldValueByType(eVisualFieldType.FT_MRZ_STRINGS).orEmpty().filterNot { it.isWhitespace() }.uppercase()

// The face is matched against this portrait, so the screen and photocopy checks must pass on its page
internal val DocumentReaderResults.portraitField: DocumentReaderGraphicField?
    get() = graphicResult?.fields?.firstOrNull { it.fieldType == eGraphicFieldType.GF_PORTRAIT }

private val DocumentReaderResults.textFields: List<DocumentReaderTextField>
    get() = textResult?.fields.orEmpty()

// The ZKPassport app's rules for a scan. Empty when the document is accepted.
internal fun DocumentReaderResults.rejections(twoSided: Boolean): List<ScanRejection> {
    val mrz = joinedMrz
    val optical = status.detailsOptical
    // Nothing recognised: whatever the checks say is about something other than the document
    if (mrz.isEmpty() && optical.docType == ERROR) return listOf(ScanRejection.NotFound)

    val reasons = mutableListOf<ScanRejection>()
    if (mrz.isEmpty()) {
        reasons += ScanRejection.MrzMissing
    } else if (!isPassportOrCard(mrz)) {
        reasons += ScanRejection.MrzFormat
    }
    if (optical.mrz != OK) reasons += ScanRejection.MrzInvalid
    // A code that no country uses would pass a request that excludes nationalities
    if (mrz.isNotEmpty() && ScanRejection.MrzFormat !in reasons && !cameraReadNamesAcceptedCountries(mrz)) {
        reasons += ScanRejection.IssuerUnsupported
    }
    if (optical.docType == ERROR) reasons += ScanRejection.DocumentType

    val failing = textFields.filter { it.status == ERROR || it.validityStatus == ERROR || it.comparisonStatus == ERROR }
    // A printed value that came out blank or garbled is a read to retry, not zones that disagree
    val disagreeing = failing.filterNot { it.printedValueUnread }
    val textFailed = optical.text == ERROR && (disagreeing.isNotEmpty() || failing.isEmpty())
    if (disagreeing.any { it.fieldType in storedFields } || textFailed) {
        reasons += ScanRejection.TextInvalid
    } else if (!twoSided) {
        val unconfirmed = passportBindingFields.filterNot { (_, types) -> isConfirmed(types) }.map { (name, _) -> name }
        if (unconfirmed.isNotEmpty()) reasons += ScanRejection.TextUnread(unconfirmed)
    }
    // Else a card's back, with the MRZ, could come from another card than the front with the portrait
    if (twoSided && mrz.isNotEmpty() && !(isConfirmed(listOf(eVisualFieldType.FT_DATE_OF_BIRTH)) && isConfirmed(nameFields))) {
        reasons += ScanRejection.SidesMismatch
    }
    if (portraitField == null) reasons += ScanRejection.PortraitMissing
    // A covered page also fails Regula's image quality verdict: one cause, one text
    if (isOccluded) {
        reasons += ScanRejection.Occluded
    } else if (optical.imageQA == ERROR) {
        reasons += ScanRejection.ImageQuality
    }
    // Regula's verdict also weighs the printed date, and a misread one made a valid passport expired
    if (mrz.isNotEmpty() && (mrzExpired(mrz) ?: (optical.expiry == ERROR))) reasons += ScanRejection.Expired
    if (status.captureProcessIntegrity == ERROR) reasons += ScanRejection.DeviceIntegrity
    securityRejection(twoSided)?.let { if (it !in reasons) reasons += it }
    return reasons
}

// Names and results of the checks only, never the document's data: the SDK runs in other companies' apps
internal fun DocumentReaderResults.logRefusal(context: Context, rejections: List<ScanRejection>) {
    Log.i(LOG_TAG, "Regula scan refused: $rejections")
    for (check in authenticityResult?.checks.orEmpty()) {
        val elements = check.elements.orEmpty().joinToString {
            "${it.getElementTypeName(context)}=${checkResultName(it.status)} (${it.getElementDiagnoseName(context)})"
        }
        Log.i(
            LOG_TAG,
            "Regula security check ${check.getTypeName(context)} page ${check.pageIndex}: ${checkResultName(check.status)} [$elements]",
        )
    }
    for (group in imageQuality.orEmpty()) {
        val qualityChecks = group.imageQualityList.orEmpty().joinToString {
            "${eImageQualityCheckType.getTranslation(context, it.type)}=${checkResultName(it.result)}"
        }
        Log.i(LOG_TAG, "Regula image quality page ${group.pageIndex}: ${checkResultName(group.result)} [$qualityChecks]")
    }
}

// Regula compared a printed value of one of these fields with the MRZ and found them equal
private fun DocumentReaderResults.isConfirmed(types: List<Int>): Boolean =
    textFields.any { it.fieldType in types && it.comparisonStatus == OK }

// Glare is left to Regula's verdict: a reflection off the laminate is normal for a real passport
private val DocumentReaderResults.isOccluded: Boolean
    get() = imageQuality.orEmpty().flatMap { it.imageQualityList.orEmpty() }
        .any { it.type == eImageQualityCheckType.IQC_OCCLUSION && it.result == ERROR }

// Read element by element: Regula's own security status counts a tilt check that ran out of time as failed
private fun DocumentReaderResults.securityRejection(twoSided: Boolean): ScanRejection? {
    val checks = authenticityResult?.checks.orEmpty()
    val elements = checks.flatMap { it.elements.orEmpty() }
    val timedOut = { element: DocumentReaderAuthenticityElement -> element.elementDiagnose == eCheckDiagnose.FINISHED_BY_TIMEOUT }
    val failed = elements.filter { it.status == ERROR && !timedOut(it) }
    if (failed.any { it.elementDiagnose == eCheckDiagnose.DOC_LIVENESS_VIRTUAL_CAMERA_DETECTED }) {
        return ScanRejection.DeviceIntegrity
    }
    // Flickering lights band the picture like a copied page does, so the user is asked to change the light
    if (failed.isNotEmpty() && failed.all { it.elementDiagnose == eCheckDiagnose.DOC_LIVENESS_DOCUMENT_NOT_LIVE }) {
        return ScanRejection.DocumentNotLive
    }
    if (failed.isNotEmpty()) return ScanRejection.AuthenticityFailed

    val portraitPage = portraitField?.pageIndex ?: 0
    val onPortraitPage = checks.filter { it.pageIndex == portraitPage }.flatMap { it.elements.orEmpty() }
    val requiredPassed = requiredSecurityElements.all { type ->
        onPortraitPage.any { it.elementType == type && it.status == OK }
    }
    if (!requiredPassed) return ScanRejection.AuthenticityFailed
    // Regula does not always run these on a card's other side. Where it did, they must have passed.
    val unfinishedOnOtherSide = checks.filter { it.pageIndex != portraitPage }.flatMap { it.elements.orEmpty() }
        .any { it.elementType in requiredSecurityElements && it.status != OK }
    if (unfinishedOnOtherSide) return ScanRejection.AuthenticityTimeout

    // One tilt check that passed is proof enough that the printed features move with the light
    val dynamic = elements.filter { it.elementType in dynamicSecurityElements }
    if (dynamic.isNotEmpty() && dynamic.none { it.status == OK }) {
        return if (dynamic.any(timedOut)) ScanRejection.AuthenticityTimeout else ScanRejection.AuthenticityFailed
    }
    if (!twoSided) return null
    // A card that only passed the checks any page gets is not taken
    val patternPassed = checks.any { it.type == eRPRM_Authenticity.IMAGE_PATTERN && it.status == OK }
    val specific = elements.filter { it.elementType in templateSecurityElements }
    if (patternPassed || specific.any { it.status == OK }) return null
    return if (specific.any(timedOut)) ScanRejection.AuthenticityTimeout else ScanRejection.AuthenticityUnchecked
}

private fun checkResultName(result: Int) = when (result) {
    OK -> "ok"
    ERROR -> "error"
    else -> "not done"
}

// The field failed only because its printed value was misread, while every other source is valid
private val DocumentReaderTextField.printedValueUnread: Boolean
    get() {
        val printed = values.orEmpty().filter { it.sourceType == eRPRM_ResultType.RPRM_RESULT_TYPE_VISUAL_OCR_EXTENDED }
        val misread = printed.isNotEmpty() && printed.all {
            val value = it.value.orEmpty().trim()
            value.isEmpty() || '?' in value || it.probability < MIN_PRINTED_CONFIDENCE
        }
        return misread && validityList.orEmpty().all {
            it.sourceType == eRPRM_ResultType.RPRM_RESULT_TYPE_VISUAL_OCR_EXTENDED || it.status != ERROR
        }
    }

private const val PASSPORT_MRZ_LENGTH = 2 * 44
private const val CARD_MRZ_LENGTH = 3 * 30

// A passport's MRZ starts with "P", a card's with "I", "A" or "C"
private fun isPassportOrCard(mrz: String): Boolean = when (mrz.length) {
    PASSPORT_MRZ_LENGTH -> mrz.startsWith("P")
    CARD_MRZ_LENGTH -> mrz.first() in "IAC"
    else -> false
}

// The MRZ's checksum covers its date of expiry. Null when the date can't be read there.
private fun mrzExpired(mrz: String): Boolean? {
    val dateStart = when (mrz.length) {
        PASSPORT_MRZ_LENGTH -> 44 + 21
        CARD_MRZ_LENGTH -> 30 + 8
        else -> return null
    }
    val date = mrz.substring(dateStart, dateStart + 6)
    if (!date.all { it in '0'..'9' }) return null
    val yymmdd = date.toInt()
    val year = yymmdd / 10_000
    val expiry = try {
        LocalDate.of((if (year < 70) 2000 else 1900) + year, yymmdd / 100 % 100, yymmdd % 100)
    } catch (_: DateTimeException) {
        return null
    }
    return expiry < LocalDate.now(ZoneOffset.UTC)
}
