package id.zkpassport.sdk

import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** The colours of the ZKPassport request screens, the same as in the iOS SDK. */
internal object Zk {
    val navy = Color(0xFF0D1742)
    val divider = Color(0xFF27315C)
    val textNear = Color(0xFFF0F2FC)
    val textSecondary = Color(0xFFE7E7E7)
    val textMuted = Color(0xFFC7CDEA)
    val gold = Brush.verticalGradient(listOf(Color(0xFFF2DCB0), Color(0xFFF6D38F)))
    val goldSolid = Color(0xFFF6D38F)
    val horizontalPadding = 24.dp
}
