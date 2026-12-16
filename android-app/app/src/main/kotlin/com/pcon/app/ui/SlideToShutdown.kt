package com.pcon.app.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.pcon.app.ui.theme.DeepRedAccent
import com.pcon.app.ui.theme.OrangeAccent
import com.pcon.app.ui.theme.RedAccent
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/**
 * Full-width tactile draggable "Slide to Shutdown / Force Off" track with haptic feedback and spring snap-back.
 */
@Composable
fun SlideToShutdownTrack(
    isForceMode: Boolean,
    enabled: Boolean,
    onConfirmed: () -> Unit,
    modifier: Modifier = Modifier
) {
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current

    val trackHeight = 54.dp
    val thumbSize = 46.dp
    val pad = 4.dp

    val dragOffset = remember { Animatable(0f) }
    var crossedThreshold by remember { mutableStateOf(false) }

    LaunchedEffect(isForceMode, enabled) {
        dragOffset.snapTo(0f)
        crossedThreshold = false
    }

    val trackGradient = if (isForceMode) {
        Brush.horizontalGradient(
            listOf(Color(0xFF450A0A), Color(0xFF7C1D1D))
        )
    } else {
        Brush.horizontalGradient(
            listOf(Color(0xFF330C12), Color(0xFF4C141A))
        )
    }

    val borderColor = when {
        !enabled -> Color(0xFF283244)
        isForceMode -> OrangeAccent.copy(alpha = 0.72f)
        else -> RedAccent.copy(alpha = 0.48f)
    }

    val thumbColor = if (isForceMode) DeepRedAccent else RedAccent
    val labelText = if (isForceMode) "Slide to FORCE OFF  »»" else "Slide to Shutdown  »»"

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(trackHeight)
            .alpha(if (enabled) 1f else 0.4f)
            .clip(RoundedCornerShape(27.dp))
            .background(trackGradient)
            .border(1.dp, borderColor, RoundedCornerShape(27.dp))
    ) {
        val maxDragPx = with(density) { (maxWidth - thumbSize - pad * 2).toPx().coerceAtLeast(1f) }
        val progress = (dragOffset.value / maxDragPx).coerceIn(0f, 1f)

        // Progressive highlight fill following thumb
        Box(
            modifier = Modifier
                .fillMaxHeight()
                .fillMaxWidth(fraction = ((progress * 0.85f) + 0.15f).coerceIn(0f, 1f))
                .background(
                    Brush.horizontalGradient(
                        listOf(
                            thumbColor.copy(alpha = 0.30f * progress),
                            thumbColor.copy(alpha = 0.55f * progress)
                        )
                    )
                )
        )

        // Centered prompt label that fades cleanly as thumb advances
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(start = thumbSize + 6.dp, end = 12.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = labelText,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = if (isForceMode) Color(0xFFFECACA) else Color(0xFFFEE2E2),
                modifier = Modifier.alpha((1f - progress * 1.55f).coerceIn(0f, 1f))
            )
        }

        // Draggable thumb handle
        Box(
            modifier = Modifier
                .padding(pad)
                .offset { IntOffset(dragOffset.value.roundToInt(), 0) }
                .size(thumbSize)
                .clip(CircleShape)
                .background(thumbColor)
                .border(
                    width = 1.5.dp,
                    color = Color.White.copy(alpha = if (crossedThreshold) 0.7f else 0.25f),
                    shape = CircleShape
                )
                .pointerInput(enabled, isForceMode, maxDragPx) {
                    if (!enabled) return@pointerInput
                    detectHorizontalDragGestures(
                        onDragStart = {
                            crossedThreshold = false
                            haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        },
                        onHorizontalDrag = { _, dragAmount ->
                            val next = (dragOffset.value + dragAmount).coerceIn(0f, maxDragPx)
                            val nowCrossed = next >= maxDragPx * 0.84f
                            if (nowCrossed && !crossedThreshold) {
                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                            }
                            crossedThreshold = nowCrossed
                            scope.launch { dragOffset.snapTo(next) }
                        },
                        onDragEnd = {
                            if (dragOffset.value >= maxDragPx * 0.84f) {
                                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                onConfirmed()
                            }
                            crossedThreshold = false
                            scope.launch {
                                dragOffset.animateTo(
                                    targetValue = 0f,
                                    animationSpec = spring(
                                        dampingRatio = 0.72f,
                                        stiffness = Spring.StiffnessMediumLow
                                    )
                                )
                            }
                        },
                        onDragCancel = {
                            crossedThreshold = false
                            scope.launch { dragOffset.animateTo(0f) }
                        }
                    )
                },
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = if (isForceMode) Icons.Rounded.Dangerous else Icons.Rounded.PowerSettingsNew,
                contentDescription = if (isForceMode) "Slide to force off" else "Slide to shutdown",
                tint = Color.White,
                modifier = Modifier.size(22.dp)
            )
        }
    }
}
