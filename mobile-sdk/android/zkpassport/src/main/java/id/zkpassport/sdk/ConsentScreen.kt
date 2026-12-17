package id.zkpassport.sdk

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.zkpassport.sdk.core.Consent
import id.zkpassport.sdk.core.ConsentCheck
import kotlin.math.roundToInt

private val card = Color(0xFF1A2655)
private val cardBorder = Color.White.copy(alpha = 0.06f)
private val highlightBorder = Color(0xFFF5D598).copy(alpha = 0.4f)
private val rowDivider = Color.White.copy(alpha = 0.07f)
private val met = Color(0xFF5CCFA1)
private val label = Color(0xFFC7CDEA)
private val muted = Color(0xFF9AA4D4)
private val sliderNavy = Color(0xFF0D1741)

/** What the request asks, before anything is scanned. The same screen as in the iOS SDK. */
@Composable
internal fun ConsentScreen(consent: Consent, onConfirm: () -> Unit, onClose: () -> Unit) {
    Column(Modifier.fillMaxSize()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState())
                .padding(horizontal = Zk.horizontalPadding).padding(bottom = 24.dp),
        ) {
            Header(consent, onClose)
            Box(Modifier.padding(vertical = 24.dp).fillMaxWidth().height(1.dp).background(Zk.divider))
            Column(verticalArrangement = Arrangement.spacedBy(28.dp)) {
                if (consent.shared.isNotEmpty()) {
                    Section("Shared with ${consent.domain}", highlighted = true) {
                        consent.shared.forEachIndexed { index, sharedField -> ValueRow(sharedField, null, first = index == 0) }
                    }
                }
                if (consent.checks.isNotEmpty()) {
                    val answer = if (consent.shared.isEmpty()) "Nothing about you is revealed, only a " else "Only a "
                    val hint = buildAnnotatedString {
                        append(answer)
                        withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append("yes or no") }
                        append(if (consent.shared.isEmpty()) " answer." else " answer is revealed.")
                    }
                    Section("Checked privately", hint) {
                        consent.checks.forEachIndexed { index, check -> CheckRow(check, first = index == 0) }
                    }
                }
                if (consent.boundTo.isNotEmpty()) {
                    Section("Only valid for") {
                        consent.boundTo.forEachIndexed { index, bound -> ValueRow(bound.label, bound.value, first = index == 0) }
                    }
                }
            }
        }
        Column(
            Modifier.padding(horizontal = 16.dp).padding(top = 12.dp, bottom = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(Icons.Filled.Lock, contentDescription = null, tint = muted, modifier = Modifier.size(14.dp))
                Text("Your ID never leaves your phone", color = muted, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            }
            SlideToConfirm(onConfirm)
        }
    }
}

@Composable
private fun Header(consent: Consent, onClose: () -> Unit) {
    Column {
        Row(Modifier.padding(top = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                consent.domain, color = Color.White, fontSize = 18.sp, fontWeight = FontWeight.SemiBold,
                maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f),
            )
            IconButton(onClick = onClose, modifier = Modifier.offset(x = 12.dp)) {
                Icon(Icons.Filled.Close, contentDescription = "Close", tint = Zk.textSecondary)
            }
        }
        consent.purpose?.let { purpose ->
            Text(
                "PURPOSE", color = Color(0xFF8E96C2), fontSize = 11.sp, fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp, modifier = Modifier.padding(top = 18.dp),
            )
            Text(purpose, color = label, fontSize = 15.sp, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 2.dp))
        }
    }
}

@Composable
private fun Section(title: String, hint: AnnotatedString? = null, highlighted: Boolean = false, rows: @Composable ColumnScope.() -> Unit) {
    Column {
        Text(title, color = Zk.textNear, fontSize = 17.sp, fontWeight = FontWeight.Bold)
        hint?.let { Text(it, color = muted, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp)) }
        Column(
            Modifier.padding(top = 12.dp).fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(card)
                .border(1.dp, if (highlighted) highlightBorder else cardBorder, RoundedCornerShape(14.dp))
                .padding(horizontal = 14.dp),
            content = rows,
        )
    }
}

@Composable
private fun RowDivider(first: Boolean) {
    if (!first) Box(Modifier.fillMaxWidth().height(1.dp).background(rowDivider))
}

@Composable
private fun ValueRow(name: String, value: String?, first: Boolean) {
    RowDivider(first)
    Row(Modifier.padding(vertical = 14.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(name, color = label, fontSize = 14.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
        value?.let {
            // A value without spaces is an address or a number: fixed-width letters
            val isPlainText = it.contains(' ')
            Text(
                it, color = Color.White, fontWeight = FontWeight.SemiBold,
                fontSize = if (isPlainText) 15.sp else 13.sp,
                fontFamily = if (isPlainText) FontFamily.Default else FontFamily.Monospace,
                maxLines = 1, overflow = TextOverflow.MiddleEllipsis, modifier = Modifier.weight(1f, fill = false),
            )
        }
    }
}

@Composable
private fun CheckRow(check: ConsentCheck, first: Boolean) {
    var isOpen by remember { mutableStateOf(false) }
    val detail = check.detail
    RowDivider(first)
    Column(
        Modifier.fillMaxWidth().clickable(enabled = detail != null) { isOpen = !isOpen }
            .animateContentSize().padding(vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.size(22.dp).background(met.copy(alpha = 0.14f), CircleShape), contentAlignment = Alignment.Center) {
                Icon(Icons.Filled.Check, contentDescription = null, tint = met, modifier = Modifier.size(13.dp))
            }
            Text(check.text, color = Zk.textNear, fontSize = 15.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
            if (detail != null) {
                Icon(
                    if (isOpen) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
                    contentDescription = null, tint = muted, modifier = Modifier.size(18.dp),
                )
            }
        }
        if (isOpen && detail != null) {
            Text(detail, color = muted, fontSize = 13.sp, modifier = Modifier.padding(start = 34.dp))
        }
    }
}

/** Gold track with a navy thumb: the user slides it to the end to agree. */
@Composable
private fun SlideToConfirm(onConfirm: () -> Unit) {
    val thumbSize = 48.dp
    val thumbInset = 3.dp
    var trackWidth by remember { mutableFloatStateOf(0f) }
    var dragged by remember { mutableFloatStateOf(0f) }
    var confirmed by remember { mutableStateOf(false) }
    val farthest = with(LocalDensity.current) { (trackWidth - (thumbSize + thumbInset * 2).toPx()).coerceAtLeast(1f) }

    Box(
        Modifier.fillMaxWidth().height(60.dp).clip(CircleShape).background(Zk.gold)
            .onSizeChanged { trackWidth = it.width.toFloat() },
    ) {
        Text(
            if (confirmed) "Verifying…" else "Slide to verify",
            color = sliderNavy, fontSize = 18.sp, fontWeight = FontWeight.SemiBold,
            modifier = Modifier.align(Alignment.Center).alpha(if (confirmed) 0.6f else 1f - dragged / farthest),
        )
        Box(
            Modifier.align(Alignment.CenterStart).padding(thumbInset).offset { IntOffset(dragged.roundToInt(), 0) }
                .size(thumbSize).background(sliderNavy, CircleShape)
                .draggable(
                    orientation = Orientation.Horizontal,
                    enabled = !confirmed,
                    state = rememberDraggableState { delta -> dragged = (dragged + delta).coerceIn(0f, farthest) },
                    onDragStopped = {
                        if (dragged > farthest * 0.85f) {
                            dragged = farthest
                            confirmed = true
                            onConfirm()
                        } else {
                            dragged = 0f
                        }
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                if (confirmed) Icons.Filled.Check else Icons.AutoMirrored.Filled.ArrowForward,
                contentDescription = "Slide to verify", tint = Zk.goldSolid,
            )
        }
    }
}
