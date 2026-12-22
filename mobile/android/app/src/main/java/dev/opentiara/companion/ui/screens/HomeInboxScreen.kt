package dev.opentiara.companion.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.CompanionUiMapper
import dev.opentiara.companion.CompanionUiState
import dev.opentiara.companion.HandoffTicketItem
import dev.opentiara.companion.R
import dev.opentiara.companion.ui.components.ApprovalHeroCard
import dev.opentiara.companion.ui.components.BlindOtpCard
import dev.opentiara.companion.ui.components.DashedActionPill
import dev.opentiara.companion.ui.components.DesktopBrowserPreviewCard
import dev.opentiara.companion.ui.components.LiveTakeoverCard
import dev.opentiara.companion.ui.components.ReceiptRowItem
import dev.opentiara.companion.ui.components.RecoveryNoticeCard
import dev.opentiara.companion.ui.components.SoftStatusPill
import dev.opentiara.companion.ui.theme.TiaraColors

@Composable
fun HomeInboxScreen(
    uiState: CompanionUiState,
    topContentPadding: Dp,
    onDismissRecovery: () -> Unit,
    onDismissStatusBanner: () -> Unit,
    onApproveTicket: (HandoffTicketItem) -> Unit,
    onRejectTicket: (String) -> Unit,
    onDeliverOtp: (HandoffTicketItem, String) -> Unit,
    onOpenBrowser: () -> Unit,
    onOpenShieldSetup: () -> Unit,
    onViewAllActivity: () -> Unit,
    onSelectReceipt: (HandoffTicketItem) -> Unit,
    onScanQr: () -> Unit,
    onReplayDemo: () -> Unit,
    onExitDemo: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val waiting = uiState.waitingTickets
    val recentCompleted = uiState.completedReceipts.take(2)
    val hostLabel = if (uiState.isDemoMode) {
        "kyotogrand.example"
    } else {
        CompanionUiMapper.extractHostDisplay(uiState.config.hubUrl)
    }

    LazyColumn(
        contentPadding = PaddingValues(
            start = 20.dp,
            end = 20.dp,
            top = topContentPadding,
            bottom = 28.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        modifier = modifier.fillMaxSize(),
    ) {
        if (uiState.isDemoMode) {
            item(key = "demo-banner") {
                Surface(
                    shape = CircleShape,
                    color = TiaraColors.AmberBg,
                    border = BorderStroke(1.dp, TiaraColors.AmberBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    ) {
                        Text(
                            text = "Sandbox Preview · No PC needed",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = TiaraColors.AmberInk,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = "Pair",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Bold,
                            color = TiaraColors.InkObsidian,
                            modifier = Modifier
                                .clip(CircleShape)
                                .clickable(onClick = onScanQr)
                                .padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "Exit",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = TiaraColors.InkSecondary,
                            modifier = Modifier
                                .clip(CircleShape)
                                .clickable(onClick = onExitDemo)
                                .padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }

        if (uiState.recoveryNotice != null) {
            item(key = "recovery-notice") {
                RecoveryNoticeCard(
                    notice = uiState.recoveryNotice,
                    onDismiss = onDismissRecovery,
                )
            }
        }

        if (!uiState.statusBanner.isNullOrBlank()) {
            item(key = "status-toast") {
                Surface(
                    onClick = onDismissStatusBanner,
                    shape = RoundedCornerShape(16.dp),
                    color = TiaraColors.SurfacePaper,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = uiState.statusBanner,
                        fontSize = 13.sp,
                        color = TiaraColors.InkSecondary,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    )
                }
            }
        }

        if (waiting.isNotEmpty()) {
            item(key = "active-header") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                ) {
                    Text(
                        text = stringResource(R.string.home_needs_tap),
                        style = MaterialTheme.typography.displaySmall,
                        modifier = Modifier.weight(1f),
                    )
                    SoftStatusPill(
                        text = "${waiting.size} waiting",
                        bgColor = TiaraColors.AmberBg,
                        fgColor = TiaraColors.AmberInk,
                    )
                }
            }

            items(waiting, key = { it.id }) { ticket ->
                val isBusy = ticket.id in uiState.busyTicketIds
                AnimatedVisibility(visible = true) {
                    when (ticket.status) {
                        "PAUSED_FOR_HUMAN" -> ApprovalHeroCard(
                            ticket = ticket,
                            isBusy = isBusy,
                            onApprove = { onApproveTicket(ticket) },
                            onStepIn = onOpenBrowser,
                            onReject = { onRejectTicket(ticket.id) },
                        )
                        "AWAITING_OTP" -> BlindOtpCard(
                            ticket = ticket,
                            isDemoMode = uiState.isDemoMode,
                            isBusy = isBusy,
                            onDeliverOtp = { digits -> onDeliverOtp(ticket, digits) },
                        )
                        "LIVE_TAKEOVER" -> LiveTakeoverCard(
                            ticket = ticket,
                            onOpenTakeover = onOpenBrowser,
                        )
                    }
                }
            }
        } else {
            // Calm Companion Idle Home
            item(key = "idle-header") {
                Column(modifier = Modifier.fillMaxWidth().padding(top = 2.dp)) {
                    val title = when {
                        uiState.isDemoMode -> stringResource(R.string.home_demo_complete)
                        !uiState.isConnected -> stringResource(R.string.home_hub_offline)
                        else -> stringResource(R.string.home_all_clear)
                    }
                    val subtitle = when {
                        uiState.isDemoMode -> stringResource(R.string.home_demo_subtitle)
                        !uiState.isConnected -> stringResource(R.string.home_offline_subtitle)
                        else -> stringResource(R.string.home_idle_subtitle)
                    }
                    Text(
                        text = title,
                        style = MaterialTheme.typography.displaySmall,
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }

            if (uiState.isDemoMode) {
                item(key = "demo-complete-actions") {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Button(
                            onClick = onScanQr,
                            shape = CircleShape,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TiaraColors.InkObsidian,
                                contentColor = TiaraColors.CanvasWhite,
                            ),
                            modifier = Modifier.weight(1f).height(50.dp),
                        ) {
                            Text(stringResource(R.string.home_pair_pc), fontWeight = FontWeight.SemiBold)
                        }
                        Button(
                            onClick = onReplayDemo,
                            shape = CircleShape,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TiaraColors.SurfacePillMuted,
                                contentColor = TiaraColors.InkObsidian,
                            ),
                            elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                            modifier = Modifier.weight(1f).height(50.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.home_replay_demo),
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }

            item(key = "desktop-preview") {
                DesktopBrowserPreviewCard(
                    connected = uiState.isConnected,
                    cdpConnected = uiState.cdpConnected,
                    cdpTabCount = uiState.cdpTabCount,
                    hostLabel = hostLabel,
                    onOpenBrowser = onOpenBrowser,
                )
            }

            if (!uiState.isDemoMode && !uiState.smsGranted && !uiState.notifGranted) {
                item(key = "setup-nudge") {
                    DashedActionPill(
                        text = stringResource(R.string.home_nudge_2fa),
                        onClick = onOpenShieldSetup,
                    )
                }
            }
        }

        if (recentCompleted.isNotEmpty()) {
            item(key = "recent-header") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                ) {
                    Text(
                        text = stringResource(R.string.home_recent_activity),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = stringResource(R.string.home_view_all),
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TiaraColors.InkSecondary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(onClick = onViewAllActivity)
                            .padding(horizontal = 6.dp, vertical = 4.dp),
                    )
                }
            }

            items(recentCompleted, key = { "recent-${it.id}" }) { receipt ->
                ReceiptRowItem(
                    ticket = receipt,
                    onClick = { onSelectReceipt(receipt) },
                )
            }
        }
    }
}
