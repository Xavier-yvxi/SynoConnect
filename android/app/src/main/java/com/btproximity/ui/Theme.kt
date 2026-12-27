package com.btproximity.ui

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val LightScheme = lightColorScheme(
    primary = Color(0xFF1B6EF3),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE8FF),
    onPrimaryContainer = Color(0xFF062A6E),
    secondary = Color(0xFF4C5D7A),
    secondaryContainer = Color(0xFFE5ECFA),
    onSecondaryContainer = Color(0xFF162742),
    tertiaryContainer = Color(0xFFFFF1DB),
    onTertiaryContainer = Color(0xFF533300),
    surface = Color(0xFFF4F6FA),
    background = Color(0xFFF4F6FA),
    surfaceContainerLowest = Color(0xFFF4F6FA),
    surfaceContainerLow = Color(0xFFF9FAFD),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEEF2F8),
    outlineVariant = Color(0xFFE4E9F2),
    onSurface = Color(0xFF161920),
    onSurfaceVariant = Color(0xFF5E6675),
)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFFAEC7FF),
    onPrimary = Color(0xFF002D73),
    primaryContainer = Color(0xFF0D44A3),
    onPrimaryContainer = Color(0xFFD9E6FF),
    secondary = Color(0xFFB8C4DC),
    surface = Color(0xFF101319),
    background = Color(0xFF101319),
    surfaceContainerLowest = Color(0xFF101319),
    surfaceContainer = Color(0xFF1A1F29),
    surfaceContainerHigh = Color(0xFF232936),
    outlineVariant = Color(0xFF2D3545),
)

@Composable
fun BtProximityTheme(
    themeMode: String = "light",
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val systemDark = isSystemInDarkTheme()
    val darkTheme = when (themeMode) {
        "dark" -> true
        "system" -> systemDark
        else -> false
    }

    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkScheme
        else -> LightScheme
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !darkTheme
            controller.isAppearanceLightNavigationBars = !darkTheme
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}
