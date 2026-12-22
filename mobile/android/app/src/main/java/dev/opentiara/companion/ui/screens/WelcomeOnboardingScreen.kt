package dev.opentiara.companion.ui.screens

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.R
import dev.opentiara.companion.RecoveryNotice
import dev.opentiara.companion.ui.components.RecoveryNoticeCard
import dev.opentiara.companion.ui.icons.TiaraIcons
import dev.opentiara.companion.ui.theme.TiaraColors
import kotlinx.coroutines.delay

/**
 * Pickle-inspired zero-friction welcome screen:
 * Pure airy white canvas, centered floating OpenTiara mascot medallion,
 * rotating single-sentence human promise, and full-pill thumb-zone CTAs.
 */
@Composable
fun WelcomeOnboardingScreen(
    recoveryNotice: RecoveryNotice?,
    onDismissRecovery: () -> Unit,
    onScanQr: () -> Unit,
    onTryDemo: () -> Unit,
    onEnterManually: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val promises = listOf(
        stringResource(R.string.welcome_promise_1),
        stringResource(R.string.welcome_promise_2),
        stringResource(R.string.welcome_promise_3),
    )
    var promiseIndex by remember { mutableIntStateOf(0) }

    LaunchedEffect(Unit) {
        while (true) {
            delay(3600L)
            promiseIndex = (promiseIndex + 1) % promises.size
        }
    }

    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier
            .fillMaxSize()
            .background(TiaraColors.CanvasWhite)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(horizontal = 24.dp, vertical = 20.dp),
    ) {
        if (recoveryNotice != null) {
            RecoveryNoticeCard(
                notice = recoveryNotice,
                onDismiss = onDismissRecovery,
                modifier = Modifier.padding(bottom = 12.dp),
            )
        }

        Spacer(modifier = Modifier.weight(1.1f))

        // Floating Hero Mascot Medallion
        Box(
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    .size(134.dp)
                    .clip(CircleShape)
                    .background(TiaraColors.SurfacePaper),
            )
            Image(
                painter = painterResource(id = R.drawable.ic_opentiara_brand),
                contentDescription = stringResource(R.string.app_name),
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .size(112.dp)
                    .shadow(
                        elevation = 12.dp,
                        shape = CircleShape,
                        ambientColor = TiaraColors.InkObsidian.copy(alpha = 0.22f),
                        spotColor = TiaraColors.InkObsidian.copy(alpha = 0.22f),
                    )
                    .clip(CircleShape)
                    .border(3.dp, TiaraColors.CanvasWhite, CircleShape),
            )
        }

        Spacer(modifier = Modifier.height(22.dp))

        Text(
            text = stringResource(R.string.app_name),
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = TiaraColors.InkSecondary,
        )

        Spacer(modifier = Modifier.height(10.dp))

        // Rotating 1-sentence human promise (Pickle carousel pattern)
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 104.dp),
        ) {
            AnimatedContent(
                targetState = promises[promiseIndex],
                transitionSpec = {
                    (fadeIn(tween(380)) + slideInVertically { it / 4 }) togetherWith fadeOut(tween(240))
                },
                label = "welcomePromise",
            ) { text ->
                Text(
                    text = text,
                    fontSize = 21.sp,
                    lineHeight = 29.sp,
                    fontWeight = FontWeight.Bold,
                    color = TiaraColors.InkObsidian,
                    textAlign = TextAlign.Center,
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Minimal 3-dot progress indicator
        Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            promises.indices.forEach { idx ->
                val active = idx == promiseIndex
                Box(
                    modifier = Modifier
                        .height(6.dp)
                        .width(if (active) 20.dp else 6.dp)
                        .clip(CircleShape)
                        .background(if (active) TiaraColors.InkObsidian else TiaraColors.HairlineStrong),
                )
            }
        }

        Spacer(modifier = Modifier.weight(1.2f))

        // Thumb-zone pill CTA stack
        Button(
            onClick = onScanQr,
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = TiaraColors.InkObsidian,
                contentColor = TiaraColors.CanvasWhite,
            ),
            contentPadding = PaddingValues(vertical = 16.dp, horizontal = 20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
        ) {
            Icon(
                imageVector = TiaraIcons.QrCode,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = stringResource(R.string.welcome_scan_qr),
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        Button(
            onClick = onTryDemo,
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = TiaraColors.SurfacePillMuted,
                contentColor = TiaraColors.InkObsidian,
            ),
            elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
            contentPadding = PaddingValues(vertical = 15.dp, horizontal = 20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
        ) {
            Icon(
                imageVector = TiaraIcons.Sparkles,
                contentDescription = null,
                modifier = Modifier.size(19.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.welcome_try_demo),
                fontSize = 15.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        Surface(
            color = TiaraColors.CanvasWhite,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .clip(RoundedCornerShape(12.dp))
                .clickable(onClick = onEnterManually)
                .padding(horizontal = 16.dp, vertical = 10.dp),
        ) {
            Text(
                text = stringResource(R.string.welcome_manual_entry),
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = TiaraColors.InkSecondary,
            )
        }
    }
}
