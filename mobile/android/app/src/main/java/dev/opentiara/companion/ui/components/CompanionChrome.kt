package dev.opentiara.companion.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.CompanionTab
import dev.opentiara.companion.CompanionUiState
import dev.opentiara.companion.R
import dev.opentiara.companion.RecoveryNotice
import dev.opentiara.companion.ui.icons.TiaraIcons
import dev.opentiara.companion.ui.theme.TiaraColors

/**
 * Muse-inspired floating companion header with translucent white top fade,
 * centered 64dp circular OpenTiara mascot medallion + overlapping live status pill,
 * and flanking circular action buttons.
 */
@Composable
fun FloatingCompanionHeader(
    uiState: CompanionUiState,
    onMenuClick: () -> Unit,
    onMascotClick: () -> Unit,
    onRightActionClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val waitingCount = uiState.waitingTickets.size
    val statusText: String
    val statusDotColor: Color
    val statusTextColor: Color

    when {
        uiState.isDemoMode && waitingCount > 0 -> {
            statusText = "$waitingCount waiting"
            statusDotColor = TiaraColors.AmberAction
            statusTextColor = TiaraColors.AmberInk
        }
        uiState.isDemoMode -> {
            statusText = stringResource(R.string.status_demo)
            statusDotColor = TiaraColors.EmeraldGuard
            statusTextColor = TiaraColors.EmeraldGuard
        }
        !uiState.isPaired -> {
            statusText = stringResource(R.string.status_unpaired)
            statusDotColor = TiaraColors.InkTertiary
            statusTextColor = TiaraColors.InkSecondary
        }
        !uiState.isConnected -> {
            statusText = stringResource(R.string.status_offline)
            statusDotColor = TiaraColors.CrimsonAlert
            statusTextColor = TiaraColors.CrimsonAlert
        }
        waitingCount > 0 -> {
            statusText = "$waitingCount waiting"
            statusDotColor = TiaraColors.AmberAction
            statusTextColor = TiaraColors.AmberInk
        }
        else -> {
            val ms = uiState.latencyMs
            statusText = if (ms > 0L) "Protected · ${ms}ms" else stringResource(R.string.status_protected)
            statusDotColor = TiaraColors.EmeraldGuard
            statusTextColor = TiaraColors.EmeraldGuard
        }
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(
                    0.0f to TiaraColors.CanvasWhite,
                    0.78f to TiaraColors.CanvasWhite.copy(alpha = 0.96f),
                    1.0f to TiaraColors.CanvasWhite.copy(alpha = 0.0f),
                ),
            )
            .statusBarsPadding()
            .padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        // Left circular menu button
        CircleHeaderButton(
            icon = TiaraIcons.MenuTwoBars,
            contentDescription = "Open Quick Menu",
            iconTint = TiaraColors.InkObsidian,
            bgColor = TiaraColors.CanvasWhite,
            borderColor = TiaraColors.HairlineSubtle,
            onClick = onMenuClick,
            modifier = Modifier.align(Alignment.TopStart).padding(top = 8.dp),
        )

        // Center mascot medallion + overlapping live status pill
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .align(Alignment.TopCenter)
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onMascotClick,
                ),
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (waitingCount > 0) {
                    Box(
                        modifier = Modifier
                            .size(72.dp)
                            .clip(CircleShape)
                            .background(TiaraColors.AmberAction.copy(alpha = 0.18f)),
                    )
                }
                Image(
                    painter = painterResource(id = R.drawable.ic_opentiara_brand),
                    contentDescription = stringResource(R.string.app_name),
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .size(62.dp)
                        .shadow(
                            elevation = 6.dp,
                            shape = CircleShape,
                            ambientColor = TiaraColors.InkObsidian.copy(alpha = 0.18f),
                            spotColor = TiaraColors.InkObsidian.copy(alpha = 0.18f),
                        )
                        .clip(CircleShape)
                        .border(2.dp, TiaraColors.CanvasWhite, CircleShape),
                )
            }

            Surface(
                shape = CircleShape,
                color = TiaraColors.CanvasWhite,
                border = BorderStroke(1.dp, TiaraColors.HairlineSubtle),
                shadowElevation = 2.dp,
                modifier = Modifier.offset(y = (-10).dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(statusDotColor),
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text(
                        text = statusText,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = statusTextColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        // Right context-adaptive circular button
        val rightIcon: ImageVector
        val rightTint: Color
        val rightBg: Color
        val rightBorder: Color
        val rightDesc: String

        when {
            waitingCount > 0 -> {
                rightIcon = TiaraIcons.StopCircle
                rightTint = TiaraColors.CrimsonAlert
                rightBg = TiaraColors.CrimsonBg
                rightBorder = TiaraColors.CrimsonBorder
                rightDesc = "Halt All Active Agents"
            }
            uiState.isPaired && !uiState.isConnected && !uiState.isDemoMode -> {
                rightIcon = TiaraIcons.Refresh
                rightTint = TiaraColors.InkObsidian
                rightBg = TiaraColors.CanvasWhite
                rightBorder = TiaraColors.HairlineSubtle
                rightDesc = "Refresh Hub Connection"
            }
            else -> {
                rightIcon = TiaraIcons.QrCode
                rightTint = TiaraColors.InkObsidian
                rightBg = TiaraColors.CanvasWhite
                rightBorder = TiaraColors.HairlineSubtle
                rightDesc = "Scan Pairing QR"
            }
        }

        CircleHeaderButton(
            icon = rightIcon,
            contentDescription = rightDesc,
            iconTint = rightTint,
            bgColor = rightBg,
            borderColor = rightBorder,
            onClick = onRightActionClick,
            modifier = Modifier.align(Alignment.TopEnd).padding(top = 8.dp),
        )
    }
}

@Composable
private fun CircleHeaderButton(
    icon: ImageVector,
    contentDescription: String,
    iconTint: Color,
    bgColor: Color,
    borderColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        onClick = onClick,
        shape = CircleShape,
        color = bgColor,
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 1.dp,
        modifier = modifier.size(42.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = contentDescription,
                tint = iconTint,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
fun CompanionBottomBar(
    activeTab: CompanionTab,
    waitingCount: Int,
    onSelectTab: (CompanionTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = TiaraColors.CanvasWhite,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
            Row(
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            ) {
                BottomNavItem(
                    label = stringResource(R.string.tab_home),
                    selected = activeTab == CompanionTab.HOME,
                    icon = if (activeTab == CompanionTab.HOME) TiaraIcons.HomeInboxFilled else TiaraIcons.HomeInbox,
                    showBadgeDot = waitingCount > 0,
                    onClick = { onSelectTab(CompanionTab.HOME) },
                    modifier = Modifier.weight(1f),
                )
                BottomNavItem(
                    label = stringResource(R.string.tab_activity),
                    selected = activeTab == CompanionTab.ACTIVITY,
                    icon = if (activeTab == CompanionTab.ACTIVITY) TiaraIcons.ActivityClockFilled else TiaraIcons.ActivityClock,
                    showBadgeDot = false,
                    onClick = { onSelectTab(CompanionTab.ACTIVITY) },
                    modifier = Modifier.weight(1f),
                )
                BottomNavItem(
                    label = stringResource(R.string.tab_shield),
                    selected = activeTab == CompanionTab.SHIELD,
                    icon = if (activeTab == CompanionTab.SHIELD) TiaraIcons.ShieldGuardFilled else TiaraIcons.ShieldGuard,
                    showBadgeDot = false,
                    onClick = { onSelectTab(CompanionTab.SHIELD) },
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun BottomNavItem(
    label: String,
    selected: Boolean,
    icon: ImageVector,
    showBadgeDot: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tint = if (selected) TiaraColors.InkObsidian else TiaraColors.InkTertiary
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
    ) {
        Box {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = tint,
                modifier = Modifier.size(24.dp),
            )
            if (showBadgeDot) {
                Box(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .offset(x = 3.dp, y = (-2).dp)
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(TiaraColors.AmberAction)
                        .border(1.5.dp, TiaraColors.CanvasWhite, CircleShape),
                )
            }
        }
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = label,
            fontSize = 11.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = tint,
        )
    }
}

@Composable
fun RecoveryNoticeCard(
    notice: RecoveryNotice,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = TiaraColors.CrimsonBg,
        border = BorderStroke(1.dp, TiaraColors.CrimsonBorder),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = notice.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = TiaraColors.CrimsonAlert,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = TiaraIcons.CloseX,
                    contentDescription = "Dismiss",
                    tint = TiaraColors.CrimsonAlert,
                    modifier = Modifier
                        .size(20.dp)
                        .clickable(onClick = onDismiss),
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = notice.message,
                style = MaterialTheme.typography.bodyMedium,
                color = Color(0xFF7F1D1D),
            )
            Spacer(modifier = Modifier.height(12.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Button(
                    onClick = notice.primary.onClick,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TiaraColors.CrimsonAlert,
                        contentColor = TiaraColors.CanvasWhite,
                    ),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = notice.primary.label,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (notice.secondary != null) {
                    OutlinedButton(
                        onClick = notice.secondary.onClick,
                        shape = CircleShape,
                        border = BorderStroke(1.dp, TiaraColors.CrimsonBorder),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = TiaraColors.CanvasWhite,
                            contentColor = TiaraColors.CrimsonAlert,
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            text = notice.secondary.label,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}
