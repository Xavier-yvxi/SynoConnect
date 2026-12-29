package com.btproximity

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.*
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toSize
import kotlin.math.roundToInt

internal class GuideLayout {
    val anchors = mutableStateMapOf<String, GuideBounds>()
}
internal data class GuidePage(val layout: GuideLayout, val scroll: ScrollState, val top: Float)
internal data class GuideBounds(val page: GuidePage, val rect: Rect)
internal val LocalGuidePage = compositionLocalOf<GuidePage?> { null }

@Composable
internal fun Modifier.guideAnchor(id: String): Modifier {
    val page = LocalGuidePage.current ?: return this
    DisposableEffect(page, id) {
        onDispose { page.layout.anchors.remove(id) }
    }
    return onGloballyPositioned {
        val pos = it.positionInRoot() + Offset(0f, page.scroll.value.toFloat())
        page.layout.anchors[id] = GuideBounds(page, Rect(pos, it.size.toSize()))
    }
}

@Composable
internal fun GuideSpotlight(layout: GuideLayout, topics: List<GuideTopic>, close: () -> Unit) {
    BackHandler { close() }
    var index by rememberSaveable { mutableIntStateOf(0) }
    val topic = topics[index]
    val anchor = layout.anchors[topic.anchor]
    LaunchedEffect(anchor) {
        if (anchor != null) {
            anchor.page.scroll.scrollTo((anchor.rect.top - anchor.page.top - 12).roundToInt().coerceAtLeast(0))
        }
    }
    val accent = MaterialTheme.colorScheme.primary
    BoxWithConstraints(Modifier.fillMaxSize()) {
        Canvas(Modifier.fillMaxSize().pointerInput(Unit) {
            awaitPointerEventScope { while (true) awaitPointerEvent().changes.forEach { it.consume() } }
        }) {
            val path = Path()
            if (anchor != null) {
                val rect = anchor.rect.translate(0f, -anchor.page.scroll.value.toFloat())
                    .intersect(Rect(0f, anchor.page.top, size.width, size.height * .5f))
                if (!rect.isEmpty) path.addRoundRect(RoundRect(rect, CornerRadius(18.dp.toPx())))
            }
            clipPath(path, ClipOp.Difference) { drawRect(Color.Black.copy(alpha = .72f)) }
            drawPath(path, accent, style = Stroke(2.dp.toPx()))
        }
        Surface(
            modifier = Modifier.align(Alignment.BottomCenter).fillMaxWidth()
                .heightIn(max = maxHeight * .5f).navigationBarsPadding().padding(12.dp),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh
        ) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                LinearProgressIndicator(progress = { (index + 1f) / topics.size }, modifier = Modifier.fillMaxWidth())
                key(index) {
                    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                        Text("${index+1} / ${topics.size}   ${topic.title}", Modifier.padding(vertical = 10.dp),
                            style = MaterialTheme.typography.titleMedium)
                        if (anchor == null) Text("该功能当前未显示，请先完成配对或检查启用条件。", color = accent)
                        Text(topic.instructions, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = close) { Text("跳过") }
                    Spacer(Modifier.weight(1f))
                    if (index > 0) TextButton(onClick = { index-- }) { Text("上一步") }
                    Button(onClick = { if (index == topics.lastIndex) close() else index++ }) {
                        Text(if (index == topics.lastIndex) "完成" else "下一步")
                    }
                }
            }
        }
    }
}
