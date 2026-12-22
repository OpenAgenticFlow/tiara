package dev.opentiara.companion.ui.icons

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Lightweight, Muse-inspired custom 24dp vector icons (1.8dp rounded strokes).
 * Eliminates the ~20MB material-icons-extended dependency while keeping crisp visual craft.
 */
object TiaraIcons {
    private val StrokeBrush = SolidColor(Color.Black)

    val MenuTwoBars: ImageVector by lazy {
        ImageVector.Builder(
            name = "MenuTwoBars",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(5f, 9.2f)
                lineTo(19f, 9.2f)
                moveTo(5f, 14.8f)
                lineTo(19f, 14.8f)
            }
        }.build()
    }

    val QrCode: ImageVector by lazy {
        ImageVector.Builder(
            name = "QrCode",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Top-left square
                moveTo(4f, 4f); lineTo(10f, 4f); lineTo(10f, 10f); lineTo(4f, 10f); close()
                // Top-right square
                moveTo(14f, 4f); lineTo(20f, 4f); lineTo(20f, 10f); lineTo(14f, 10f); close()
                // Bottom-left square
                moveTo(4f, 14f); lineTo(10f, 14f); lineTo(10f, 20f); lineTo(4f, 20f); close()
                // Bottom-right corner dots
                moveTo(14f, 14f); lineTo(16.5f, 14f)
                moveTo(14f, 17.5f); lineTo(14f, 20f); lineTo(17f, 20f)
                moveTo(20f, 14f); lineTo(20f, 20f)
            }
        }.build()
    }

    val HomeInbox: ImageVector by lazy {
        ImageVector.Builder(
            name = "HomeInbox",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(4f, 10.5f)
                lineTo(12f, 4f)
                lineTo(20f, 10.5f)
                lineTo(20f, 18.5f)
                arcTo(1.5f, 1.5f, 0f, false, true, 18.5f, 20f)
                lineTo(5.5f, 20f)
                arcTo(1.5f, 1.5f, 0f, false, true, 4f, 18.5f)
                close()
                moveTo(9.5f, 20f)
                lineTo(9.5f, 14.5f)
                arcTo(1f, 1f, 0f, false, true, 10.5f, 13.5f)
                lineTo(13.5f, 13.5f)
                arcTo(1f, 1f, 0f, false, true, 14.5f, 14.5f)
                lineTo(14.5f, 20f)
            }
        }.build()
    }

    val HomeInboxFilled: ImageVector by lazy {
        ImageVector.Builder(
            name = "HomeInboxFilled",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                fill = StrokeBrush,
                pathFillType = PathFillType.EvenOdd,
            ) {
                moveTo(11.3f, 3.3f)
                arcTo(1.1f, 1.1f, 0f, false, true, 12.7f, 3.3f)
                lineTo(20.6f, 9.7f)
                arcTo(1.2f, 1.2f, 0f, false, true, 21f, 10.6f)
                lineTo(21f, 19f)
                arcTo(2f, 2f, 0f, false, true, 19f, 21f)
                lineTo(14.5f, 21f)
                lineTo(14.5f, 14.8f)
                arcTo(1.3f, 1.3f, 0f, false, false, 13.2f, 13.5f)
                lineTo(10.8f, 13.5f)
                arcTo(1.3f, 1.3f, 0f, false, false, 9.5f, 14.8f)
                lineTo(9.5f, 21f)
                lineTo(5f, 21f)
                arcTo(2f, 2f, 0f, false, true, 3f, 19f)
                lineTo(3f, 10.6f)
                arcTo(1.2f, 1.2f, 0f, false, true, 3.4f, 9.7f)
                close()
            }
        }.build()
    }

    val ActivityClock: ImageVector by lazy {
        ImageVector.Builder(
            name = "ActivityClock",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 3.5f, 12f)
                arcTo(8.5f, 8.5f, 0f, false, true, 12f, 3.5f)
                moveTo(12f, 7.5f)
                lineTo(12f, 12.2f)
                lineTo(15.2f, 14.2f)
            }
        }.build()
    }

    val ActivityClockFilled: ImageVector by lazy {
        ImageVector.Builder(
            name = "ActivityClockFilled",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                fill = StrokeBrush,
                pathFillType = PathFillType.EvenOdd,
            ) {
                moveTo(12f, 2.5f)
                arcTo(9.5f, 9.5f, 0f, true, true, 2.5f, 12f)
                arcTo(9.5f, 9.5f, 0f, false, true, 12f, 2.5f)
                close()
                // Inner clock hands cutout
                moveTo(11.1f, 7.2f)
                lineTo(11.1f, 12.4f)
                arcTo(0.9f, 0.9f, 0f, false, false, 11.6f, 13.2f)
                lineTo(15.1f, 15.1f)
                arcTo(0.9f, 0.9f, 0f, true, false, 16f, 13.5f)
                lineTo(12.9f, 11.8f)
                lineTo(12.9f, 7.2f)
                arcTo(0.9f, 0.9f, 0f, true, false, 11.1f, 7.2f)
                close()
            }
        }.build()
    }

    val ShieldGuard: ImageVector by lazy {
        ImageVector.Builder(
            name = "ShieldGuard",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3f)
                lineTo(19.5f, 6f)
                lineTo(19.5f, 11.8f)
                curveTo(19.5f, 16.3f, 16.3f, 19.8f, 12f, 21f)
                curveTo(7.7f, 19.8f, 4.5f, 16.3f, 4.5f, 11.8f)
                lineTo(4.5f, 6f)
                close()
                moveTo(9.2f, 12.2f)
                lineTo(11.2f, 14.2f)
                lineTo(15.2f, 10.0f)
            }
        }.build()
    }

    val ShieldGuardFilled: ImageVector by lazy {
        ImageVector.Builder(
            name = "ShieldGuardFilled",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                fill = StrokeBrush,
                pathFillType = PathFillType.EvenOdd,
            ) {
                moveTo(12f, 2.3f)
                lineTo(20.2f, 5.5f)
                lineTo(20.2f, 11.8f)
                curveTo(20.2f, 16.8f, 16.7f, 20.5f, 12f, 21.8f)
                curveTo(7.3f, 20.5f, 3.8f, 16.8f, 3.8f, 11.8f)
                lineTo(3.8f, 5.5f)
                close()
                moveTo(15.7f, 10.3f)
                lineTo(11.3f, 14.8f)
                arcTo(0.9f, 0.9f, 0f, false, true, 10.0f, 14.8f)
                lineTo(8.3f, 13.0f)
                arcTo(0.9f, 0.9f, 0f, true, true, 9.6f, 11.7f)
                lineTo(10.7f, 12.8f)
                lineTo(14.4f, 9.0f)
                arcTo(0.9f, 0.9f, 0f, true, true, 15.7f, 10.3f)
                close()
            }
        }.build()
    }

    val Fingerprint: ImageVector by lazy {
        ImageVector.Builder(
            name = "Fingerprint",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(12f, 11f)
                curveTo(12f, 14.5f, 11.2f, 17.5f, 9.5f, 20f)
                moveTo(8.5f, 9.2f)
                curveTo(9.4f, 7.8f, 10.6f, 7.2f, 12f, 7.2f)
                curveTo(14.6f, 7.2f, 16.5f, 9.2f, 16.5f, 12.2f)
                curveTo(16.5f, 15.2f, 15.5f, 18f, 13.8f, 20.2f)
                moveTo(5.8f, 12f)
                curveTo(5.8f, 7.6f, 8.4f, 4.2f, 12f, 4.2f)
                curveTo(15.6f, 4.2f, 18.8f, 7.0f, 19.3f, 11.2f)
                moveTo(6.2f, 16.2f)
                curveTo(7.4f, 14.8f, 8.2f, 13.0f, 8.2f, 11.0f)
            }
        }.build()
    }

    val DesktopBrowser: ImageVector by lazy {
        ImageVector.Builder(
            name = "DesktopBrowser",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(3.5f, 6f)
                arcTo(2f, 2f, 0f, false, true, 5.5f, 4f)
                lineTo(18.5f, 4f)
                arcTo(2f, 2f, 0f, false, true, 20.5f, 6f)
                lineTo(20.5f, 14.5f)
                arcTo(2f, 2f, 0f, false, true, 18.5f, 16.5f)
                lineTo(5.5f, 16.5f)
                arcTo(2f, 2f, 0f, false, true, 3.5f, 14.5f)
                close()
                moveTo(8.5f, 20f)
                lineTo(15.5f, 20f)
                moveTo(12f, 16.5f)
                lineTo(12f, 20f)
            }
        }.build()
    }

    val ArrowOutward: ImageVector by lazy {
        ImageVector.Builder(
            name = "ArrowOutward",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(7f, 17f)
                lineTo(17f, 7f)
                moveTo(9f, 7f)
                lineTo(17f, 7f)
                lineTo(17f, 15f)
            }
        }.build()
    }

    val StopCircle: ImageVector by lazy {
        ImageVector.Builder(
            name = "StopCircle",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 3.5f, 12f)
                arcTo(8.5f, 8.5f, 0f, false, true, 12f, 3.5f)
                moveTo(9.2f, 9.2f)
                lineTo(14.8f, 9.2f)
                lineTo(14.8f, 14.8f)
                lineTo(9.2f, 14.8f)
                close()
            }
        }.build()
    }

    val CheckCircle: ImageVector by lazy {
        ImageVector.Builder(
            name = "CheckCircle",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 3.5f, 12f)
                arcTo(8.5f, 8.5f, 0f, false, true, 12f, 3.5f)
                moveTo(8.6f, 12.2f)
                lineTo(10.9f, 14.5f)
                lineTo(15.6f, 9.6f)
            }
        }.build()
    }

    val LockShield: ImageVector by lazy {
        ImageVector.Builder(
            name = "LockShield",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(6.5f, 11f)
                lineTo(17.5f, 11f)
                arcTo(1.5f, 1.5f, 0f, false, true, 19f, 12.5f)
                lineTo(19f, 18.5f)
                arcTo(1.5f, 1.5f, 0f, false, true, 17.5f, 20f)
                lineTo(6.5f, 20f)
                arcTo(1.5f, 1.5f, 0f, false, true, 5f, 18.5f)
                lineTo(5f, 12.5f)
                arcTo(1.5f, 1.5f, 0f, false, true, 6.5f, 11f)
                close()
                moveTo(8.5f, 11f)
                lineTo(8.5f, 8f)
                arcTo(3.5f, 3.5f, 0f, false, true, 15.5f, 8f)
                lineTo(15.5f, 11f)
            }
        }.build()
    }

    val Refresh: ImageVector by lazy {
        ImageVector.Builder(
            name = "Refresh",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(19.2f, 11.5f)
                arcTo(7.2f, 7.2f, 0f, true, true, 17.0f, 6.8f)
                moveTo(17.2f, 3.8f)
                lineTo(17.2f, 7.4f)
                lineTo(13.6f, 7.4f)
            }
        }.build()
    }

    val Sparkles: ImageVector by lazy {
        ImageVector.Builder(
            name = "Sparkles",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3.5f)
                lineTo(13.8f, 9.2f)
                lineTo(19.5f, 11f)
                lineTo(13.8f, 12.8f)
                lineTo(12f, 18.5f)
                lineTo(10.2f, 12.8f)
                lineTo(4.5f, 11f)
                lineTo(10.2f, 9.2f)
                close()
            }
        }.build()
    }

    val CloseX: ImageVector by lazy {
        ImageVector.Builder(
            name = "CloseX",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(6.5f, 6.5f)
                lineTo(17.5f, 17.5f)
                moveTo(17.5f, 6.5f)
                lineTo(6.5f, 17.5f)
            }
        }.build()
    }

    val ChevronRight: ImageVector by lazy {
        ImageVector.Builder(
            name = "ChevronRight",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = StrokeBrush,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(9.5f, 6.5f)
                lineTo(15f, 12f)
                lineTo(9.5f, 17.5f)
            }
        }.build()
    }
}
