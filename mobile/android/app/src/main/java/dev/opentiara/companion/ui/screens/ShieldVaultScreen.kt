package dev.opentiara.companion.ui.screens

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.BuildConfig
import dev.opentiara.companion.CompanionUiMapper
import dev.opentiara.companion.CompanionUiState
import dev.opentiara.companion.R
import dev.opentiara.companion.ui.components.SoftStatusPill
import dev.opentiara.companion.ui.icons.TiaraIcons
import dev.opentiara.companion.ui.theme.TiaraColors

@Composable
fun ShieldVaultScreen(
    uiState: CompanionUiState,
    topContentPadding: Dp,
    onOpenHardwareKeySheet: () -> Unit,
    onToggleRelay: (Boolean) -> Unit,
    onToggleBiometricCritical: (Boolean) -> Unit,
    onOpenNotificationAccess: () -> Unit,
    onRequestSmsAccess: () -> Unit,
    onScanNewQr: () -> Unit,
    onEditPairing: () -> Unit,
    onRequestKillSwitch: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val keyFingerprint = uiState.deviceKeyMeta?.keyId?.take(8) ?: "Keystore"
    val hwSubtitle = if (uiState.deviceKeyMeta?.hardwareBacked == true) {
        "STRONGBOX / TEE P-256"
    } else {
        "ECDSA P-256"
    }
    val otpStatusLabel = when {
        !uiState.config.relayEnabled -> "Paused"
        uiState.smsGranted || uiState.notifGranted -> "Active"
        else -> "Setup needed"
    }
    val hostDisplay = CompanionUiMapper.extractHostDisplay(uiState.config.hubUrl).ifBlank { "Not paired" }

    LazyColumn(
        contentPadding = PaddingValues(
            start = 20.dp,
            end = 20.dp,
            top = topContentPadding,
            bottom = 28.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        modifier = modifier.fillMaxSize(),
    ) {
        item(key = "shield-title") {
            Text(
                text = stringResource(R.string.shield_title),
                style = MaterialTheme.typography.displaySmall,
                modifier = Modifier.padding(top = 2.dp),
            )
        }

        // Muse Identity-inspired 2-column signature tactile Vault gradient cards
        item(key = "vault-cards") {
            Row(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                VaultGradientCard(
                    title = stringResource(R.string.vault_hardware_key),
                    subtitle = hwSubtitle,
                    footerText = keyFingerprint,
                    icon = TiaraIcons.Fingerprint,
                    gradient = Brush.linearGradient(
                        listOf(TiaraColors.VaultKeyGradStart, TiaraColors.VaultKeyGradEnd),
                    ),
                    onClick = onOpenHardwareKeySheet,
                    modifier = Modifier.weight(1f),
                )
                VaultGradientCard(
                    title = stringResource(R.string.vault_blind_2fa),
                    subtitle = stringResource(R.string.vault_zero_bytes),
                    footerText = otpStatusLabel,
                    icon = TiaraIcons.ShieldGuard,
                    gradient = Brush.linearGradient(
                        listOf(TiaraColors.VaultOtpGradStart, TiaraColors.VaultOtpGradEnd),
                    ),
                    onClick = { onToggleRelay(!uiState.config.relayEnabled) },
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // Connected Hub Card (Muse Connectors card aesthetic)
        item(key = "hub-card") {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = stringResource(R.string.shield_connected_hub),
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.weight(1f),
                        )
                        val (badgeText, badgeBg, badgeFg) = when {
                            uiState.isDemoMode -> Triple("Demo", TiaraColors.AmberBg, TiaraColors.AmberInk)
                            uiState.isConnected -> Triple(
                                "Connected · ${uiState.latencyMs}ms",
                                TiaraColors.EmeraldBg,
                                TiaraColors.EmeraldGuard,
                            )
                            uiState.isPaired -> Triple("Offline", TiaraColors.CrimsonBg, TiaraColors.CrimsonAlert)
                            else -> Triple("Not Paired", TiaraColors.SurfacePillMuted, TiaraColors.InkSecondary)
                        }
                        SoftStatusPill(text = badgeText, bgColor = badgeBg, fgColor = badgeFg)
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = if (uiState.isDemoMode) "kyotogrand.example (Sandbox)" else hostDisplay,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TiaraColors.InkSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )

                    Spacer(modifier = Modifier.height(14.dp))
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Button(
                            onClick = onScanNewQr,
                            shape = CircleShape,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TiaraColors.InkObsidian,
                                contentColor = TiaraColors.CanvasWhite,
                            ),
                            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
                            modifier = Modifier.weight(1.3f).height(46.dp),
                        ) {
                            Icon(
                                imageVector = TiaraIcons.QrCode,
                                contentDescription = null,
                                modifier = Modifier.size(17.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.shield_scan_new_qr),
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Button(
                            onClick = onEditPairing,
                            shape = CircleShape,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TiaraColors.CanvasWhite,
                                contentColor = TiaraColors.InkObsidian,
                            ),
                            elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                            border = BorderStroke(1.dp, TiaraColors.HairlineSubtle),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                            modifier = Modifier.weight(0.75f).height(46.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.shield_edit),
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }
        }

        // Protection Controls Grouped Card
        item(key = "protection-controls") {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = stringResource(R.string.shield_protection_controls),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(bottom = 10.dp),
                )
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = TiaraColors.SurfacePaper,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        ControlSwitchRow(
                            title = stringResource(R.string.shield_auto_relay),
                            subtitle = stringResource(R.string.shield_auto_relay_desc),
                            checked = uiState.config.relayEnabled,
                            onCheckedChange = onToggleRelay,
                        )
                        HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                        ControlSwitchRow(
                            title = stringResource(R.string.shield_biometrics),
                            subtitle = stringResource(R.string.shield_biometrics_desc),
                            checked = uiState.config.biometricCritical,
                            onCheckedChange = onToggleBiometricCritical,
                        )
                        HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                        PermissionActionRow(
                            title = stringResource(R.string.shield_notif_access),
                            subtitle = "Reads 2FA notifications in RAM · 0 B logged",
                            statusText = when {
                                uiState.notifGranted && uiState.notifActive -> "Active"
                                uiState.notifGranted -> "Granted"
                                else -> "Set up"
                            },
                            granted = uiState.notifGranted,
                            onClick = onOpenNotificationAccess,
                        )
                        HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                        PermissionActionRow(
                            title = stringResource(R.string.shield_sms_access),
                            subtitle = "Matches active SMS challenges & strips PII",
                            statusText = if (uiState.smsGranted) "Granted" else "Set up",
                            granted = uiState.smsGranted,
                            onClick = onRequestSmsAccess,
                        )
                    }
                }
            }
        }

        // Emergency Kill Switch Card
        item(key = "kill-switch") {
            Surface(
                onClick = onRequestKillSwitch,
                shape = RoundedCornerShape(24.dp),
                color = TiaraColors.CrimsonBg,
                border = BorderStroke(1.dp, TiaraColors.CrimsonBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 18.dp, vertical = 16.dp),
                ) {
                    Icon(
                        imageVector = TiaraIcons.StopCircle,
                        contentDescription = null,
                        tint = TiaraColors.CrimsonAlert,
                        modifier = Modifier.size(22.dp),
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.shield_kill_switch),
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = TiaraColors.CrimsonAlert,
                        )
                        Text(
                            text = stringResource(R.string.shield_kill_switch_desc),
                            fontSize = 12.5.sp,
                            color = Color(0xFF991B1B),
                        )
                    }
                    Icon(
                        imageVector = TiaraIcons.ChevronRight,
                        contentDescription = null,
                        tint = TiaraColors.CrimsonAlert.copy(alpha = 0.6f),
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }

        // Clean technical footer
        item(key = "shield-footer") {
            Text(
                text = "OpenTiara v${BuildConfig.VERSION_NAME} · Android ${Build.VERSION.RELEASE} · Keystore AES-256-GCM",
                fontSize = 11.5.sp,
                fontFamily = FontFamily.Monospace,
                color = TiaraColors.InkTertiary,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp),
            )
        }
    }
}

@Composable
private fun VaultGradientCard(
    title: String,
    subtitle: String,
    footerText: String,
    icon: ImageVector,
    gradient: Brush,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .height(152.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(gradient)
            .clickable(onClick = onClick)
            .padding(16.dp),
    ) {
        Column(modifier = Modifier.align(Alignment.TopStart)) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = TiaraColors.CanvasWhite,
                letterSpacing = 0.4.sp,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = subtitle,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Medium,
                color = TiaraColors.CanvasWhite.copy(alpha = 0.78f),
                letterSpacing = 0.4.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.BottomStart),
        ) {
            Text(
                text = footerText,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = TiaraColors.CanvasWhite.copy(alpha = 0.9f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = TiaraColors.CanvasWhite.copy(alpha = 0.92f),
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
private fun ControlSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 14.dp),
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = TiaraColors.InkObsidian,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                fontSize = 12.5.sp,
                color = TiaraColors.InkSecondary,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = TiaraColors.CanvasWhite,
                checkedTrackColor = TiaraColors.EmeraldGuard,
                uncheckedThumbColor = TiaraColors.CanvasWhite,
                uncheckedTrackColor = TiaraColors.HairlineStrong,
                uncheckedBorderColor = Color.Transparent,
            ),
        )
    }
}

@Composable
private fun PermissionActionRow(
    title: String,
    subtitle: String,
    statusText: String,
    granted: Boolean,
    onClick: () -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = TiaraColors.InkObsidian,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                fontSize = 12.5.sp,
                color = TiaraColors.InkSecondary,
            )
        }
        SoftStatusPill(
            text = statusText,
            bgColor = if (granted) TiaraColors.EmeraldBg else TiaraColors.AmberBg,
            fgColor = if (granted) TiaraColors.EmeraldGuard else TiaraColors.AmberInk,
        )
    }
}
