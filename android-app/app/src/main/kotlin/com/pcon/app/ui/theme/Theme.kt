package com.pcon.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val PconDarkScheme = darkColorScheme(
    primary = EmeraldAccent,
    onPrimary = Color(0xFF04220F),
    primaryContainer = primaryContainerDark,
    onPrimaryContainer = Color(0xFFBBF7D0),
    secondary = CyanAccent,
    onSecondary = Color(0xFF06202E),
    tertiary = AmberAccent,
    background = BgDark,
    onBackground = TextPrimaryDark,
    surface = SurfaceDark,
    onSurface = TextPrimaryDark,
    surfaceVariant = SurfaceVariantDark,
    onSurfaceVariant = TextSecondaryDark,
    error = RedAccent,
    onError = Color.White,
    outline = Color(0xFF2D3A4F)
)

@Composable
fun PCONTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = PconDarkScheme,
        typography = Typography,
        content = content
    )
}
