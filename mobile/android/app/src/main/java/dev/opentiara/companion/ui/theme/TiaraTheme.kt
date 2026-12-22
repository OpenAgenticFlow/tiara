package dev.opentiara.companion.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

object TiaraColors {
    val CanvasWhite = Color(0xFFFFFFFF)
    val SurfacePaper = Color(0xFFF6F5F1)
    val SurfacePillMuted = Color(0xFFEFECE6)
    val HairlineSubtle = Color(0xFFEAE6DE)
    val HairlineStrong = Color(0xFFD6D0C5)

    val InkObsidian = Color(0xFF141413)
    val InkSecondary = Color(0xFF6B665D)
    val InkTertiary = Color(0xFF9A948A)

    val EmeraldGuard = Color(0xFF15803D)
    val EmeraldBg = Color(0xFFEAFBF0)
    val EmeraldBorder = Color(0xFFC5F2D6)

    val AmberAction = Color(0xFFD97706)
    val AmberInk = Color(0xFFB45309)
    val AmberBg = Color(0xFFFFF6E5)
    val AmberBorder = Color(0xFFF6D7A3)

    val CrimsonAlert = Color(0xFFDC2626)
    val CrimsonBg = Color(0xFFFEF2F2)
    val CrimsonBorder = Color(0xFFFECACA)

    val BrowserPreviewSky = Color(0xFFEAF2FC)
    val BrowserPreviewSkyDeep = Color(0xFFDCEBFA)

    val VaultKeyGradStart = Color(0xFF1F2D25)
    val VaultKeyGradEnd = Color(0xFF3E5645)
    val VaultOtpGradStart = Color(0xFF4B3721)
    val VaultOtpGradEnd = Color(0xFF8B6436)
}

private val LightColorScheme = lightColorScheme(
    primary = TiaraColors.InkObsidian,
    onPrimary = TiaraColors.CanvasWhite,
    secondary = TiaraColors.SurfacePillMuted,
    onSecondary = TiaraColors.InkObsidian,
    tertiary = TiaraColors.AmberAction,
    onTertiary = TiaraColors.CanvasWhite,
    background = TiaraColors.CanvasWhite,
    onBackground = TiaraColors.InkObsidian,
    surface = TiaraColors.CanvasWhite,
    onSurface = TiaraColors.InkObsidian,
    surfaceVariant = TiaraColors.SurfacePaper,
    onSurfaceVariant = TiaraColors.InkSecondary,
    outline = TiaraColors.HairlineSubtle,
    error = TiaraColors.CrimsonAlert,
    onError = TiaraColors.CanvasWhite,
)

private val TiaraTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.4).sp,
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 22.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.3).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 22.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
    ),
)

private val TiaraShapes = Shapes(
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

@Composable
fun TiaraTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LightColorScheme,
        typography = TiaraTypography,
        shapes = TiaraShapes,
        content = content,
    )
}
