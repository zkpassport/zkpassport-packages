package id.zkpassport.sdk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.zkpassport.sdk.core.MrzScan
import id.zkpassport.sdk.core.TypedDetails
import id.zkpassport.sdk.core.scanFromTypedDetails
import id.zkpassport.sdk.core.typedDetails

/**
 * The three details that open an ID's chip, for the user to type or to correct, as in the ZKPassport app's manual
 * entry. `refused` holds the details the chip did not accept; without it the fields start empty.
 */
@Composable
internal fun DetailsScreen(refused: MrzScan?, onConfirm: (MrzScan) -> Unit, onScanAgain: () -> Unit) {
    val refusedDetails = remember { refused?.let(::typedDetails) }
    var documentNumber by remember { mutableStateOf(refusedDetails?.documentNumber.orEmpty()) }
    var dateOfBirth by remember { mutableStateOf(refusedDetails?.dateOfBirth.orEmpty()) }
    var dateOfExpiry by remember { mutableStateOf(refusedDetails?.dateOfExpiry.orEmpty()) }
    val scan = scanFromTypedDetails(TypedDetails(documentNumber, dateOfBirth, dateOfExpiry))
    val eightDigits = { typed: String -> typed.filter { it in '0'..'9' }.take(8) }

    Column(
        Modifier.fillMaxSize().padding(horizontal = Zk.horizontalPadding).padding(top = 64.dp, bottom = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(
                if (refused == null) "Enter your ID details" else "Check your details",
                color = Zk.textNear, fontSize = 26.sp, fontWeight = FontWeight.SemiBold,
            )
            Text(
                if (refused == null) {
                    "Type them as they are printed on your ID."
                } else {
                    "The chip did not accept these details. Compare them with your ID and correct them."
                },
                color = Zk.textMuted, fontSize = 16.sp,
            )
            DetailField("Document number", documentNumber, documentNumberKeyboard) { typed ->
                documentNumber = typed.uppercase().filter { it in 'A'..'Z' || it in '0'..'9' }.take(24)
            }
            DateField("Date of birth", dateOfBirth) { dateOfBirth = eightDigits(it) }
            DateField("Expiry date", dateOfExpiry) { dateOfExpiry = eightDigits(it) }
        }
        PrimaryButton("Read the chip", enabled = scan != null) { scan?.let(onConfirm) }
        SecondaryButton("Scan the ID again", onClick = onScanAgain)
    }
}

private val documentNumberKeyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Characters)
private val dateKeyboard = KeyboardOptions(keyboardType = KeyboardType.Number)

/** The user types eight digits; the field shows them as DD/MM/YYYY. */
@Composable
private fun DateField(label: String, digits: String, onChange: (String) -> Unit) =
    DetailField(label, digits, dateKeyboard, placeholder = "DD/MM/YYYY", shownAs = DateWithSlashes, onChange = onChange)

/** Shows typed digits as DD/MM/YYYY. The slashes are only drawn: the typed text stays digits. */
private object DateWithSlashes : VisualTransformation {
    private fun slashesBefore(digitCount: Int) = (if (digitCount > 2) 1 else 0) + (if (digitCount > 4) 1 else 0)

    private val cursor = object : OffsetMapping {
        override fun originalToTransformed(offset: Int) = offset + slashesBefore(offset)
        override fun transformedToOriginal(offset: Int) = when {
            offset <= 2 -> offset
            offset <= 5 -> offset - 1
            else -> offset - 2
        }
    }

    override fun filter(text: AnnotatedString): TransformedText {
        val shown = text.text.mapIndexed { index, digit -> if (index == 2 || index == 4) "/$digit" else "$digit" }
        return TransformedText(AnnotatedString(shown.joinToString("")), cursor)
    }
}

@Composable
private fun DetailField(
    label: String,
    value: String,
    keyboard: KeyboardOptions,
    placeholder: String? = null,
    shownAs: VisualTransformation = VisualTransformation.None,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it) } },
        visualTransformation = shownAs,
        singleLine = true,
        keyboardOptions = keyboard,
        colors = OutlinedTextFieldDefaults.colors(
            focusedTextColor = Color.White,
            unfocusedTextColor = Color.White,
            cursorColor = Zk.goldSolid,
            focusedBorderColor = Zk.goldSolid,
            unfocusedBorderColor = Zk.textMuted,
            focusedLabelColor = Zk.goldSolid,
            unfocusedLabelColor = Zk.textMuted,
            focusedPlaceholderColor = Zk.textMuted,
            unfocusedPlaceholderColor = Zk.textMuted,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
}
