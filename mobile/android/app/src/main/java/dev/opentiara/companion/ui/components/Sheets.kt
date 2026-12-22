package dev.opentiara.companion.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.opentiara.companion.CompanionConfig
import dev.opentiara.companion.CompanionUiMapper
import dev.opentiara.companion.DeviceKeyMetadata
import dev.opentiara.companion.HandoffTicketItem
import dev.opentiara.companion.R
import dev.opentiara.companion.ui.icons.TiaraIcons
import dev.opentiara.companion.ui.theme.TiaraColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ManualPairingSheet(
    initialConfig: CompanionConfig,
    onDismiss: () -> Unit,
    onSave: (hubUrl: String, pairToken: String, allowedOrigin: String) -> String?,
) {
    var hubText by remember { mutableStateOf(initialConfig.hubUrl) }
    var tokenText by remember { mutableStateOf(initialConfig.pairToken) }
    var originText by remember { mutableStateOf(initialConfig.allowedOrigin) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = stringResource(R.string.sheet_manual_title),
                style = MaterialTheme.typography.headlineMedium,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Paste your HTTPS Tailscale/Cloudflare URL or loopback adb address from `npx opentiara`.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(16.dp))

            if (!errorMsg.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = TiaraColors.CrimsonBg,
                    modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
                ) {
                    Text(
                        text = errorMsg.orEmpty(),
                        fontSize = 13.sp,
                        color = TiaraColors.CrimsonAlert,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }

            SheetFieldLabel("Hub URL")
            OutlinedTextField(
                value = hubText,
                onValueChange = { hubText = it; errorMsg = null },
                placeholder = { Text("https://hub.ts.net or http://127.0.0.1:7742", fontSize = 13.sp) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                colors = sheetInputColors(),
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(modifier = Modifier.height(12.dp))
            SheetFieldLabel("Pairing Token")
            OutlinedTextField(
                value = tokenText,
                onValueChange = { tokenText = it; errorMsg = null },
                placeholder = { Text("Paste bearer token", fontSize = 13.sp) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                shape = RoundedCornerShape(16.dp),
                colors = sheetInputColors(),
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(modifier = Modifier.height(12.dp))
            SheetFieldLabel("Origin Allowlist (optional)")
            OutlinedTextField(
                value = originText,
                onValueChange = { originText = it },
                placeholder = { Text("Blank = auto-match active challenge", fontSize = 13.sp) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                colors = sheetInputColors(),
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(modifier = Modifier.height(20.dp))

            Button(
                onClick = { errorMsg = onSave(hubText, tokenText, originText) },
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.InkObsidian,
                    contentColor = TiaraColors.CanvasWhite,
                ),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(
                    text = stringResource(R.string.sheet_save_connect),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QuickMenuSheet(
    isPaired: Boolean,
    isDemoMode: Boolean,
    hubHost: String,
    onDismiss: () -> Unit,
    onScanQr: () -> Unit,
    onManualPairing: () -> Unit,
    onOpenBrowser: () -> Unit,
    onToggleDemo: () -> Unit,
    onKillSwitch: () -> Unit,
    onUnpair: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = "OpenTiara",
                style = MaterialTheme.typography.headlineMedium,
            )
            Text(
                text = when {
                    isDemoMode -> "Interactive Sandbox Preview"
                    isPaired -> "Paired with $hubHost"
                    else -> "Not paired yet"
                },
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(16.dp))

            Surface(
                shape = RoundedCornerShape(22.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    SheetActionRow(
                        icon = TiaraIcons.QrCode,
                        title = "Scan Pairing QR",
                        subtitle = "Pair a new desktop Hub in 5 seconds",
                        onClick = { onDismiss(); onScanQr() },
                    )
                    HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                    SheetActionRow(
                        icon = TiaraIcons.DesktopBrowser,
                        title = "Open Live Browser",
                        subtitle = "View Chrome tabs & 5s touch takeover",
                        onClick = { onDismiss(); onOpenBrowser() },
                    )
                    HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                    SheetActionRow(
                        icon = TiaraIcons.Sparkles,
                        title = if (isDemoMode) "Exit Interactive Demo" else "Try Interactive Demo",
                        subtitle = if (isDemoMode) "Return to your paired Hub" else "Preview approval, 2FA & takeover offline",
                        onClick = onToggleDemo,
                    )
                    HorizontalDivider(thickness = 1.dp, color = TiaraColors.HairlineSubtle)
                    SheetActionRow(
                        icon = TiaraIcons.LockShield,
                        title = "Edit Hub Pairing Manually",
                        subtitle = "Update Hub URL, token, or origin allowlist",
                        onClick = onManualPairing,
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            Surface(
                shape = RoundedCornerShape(22.dp),
                color = TiaraColors.CrimsonBg,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    SheetActionRow(
                        icon = TiaraIcons.StopCircle,
                        title = "Halt All Active Agents",
                        subtitle = "Emergency Kill Switch",
                        tint = TiaraColors.CrimsonAlert,
                        onClick = onKillSwitch,
                    )
                    if (isPaired && !isDemoMode) {
                        HorizontalDivider(thickness = 1.dp, color = TiaraColors.CrimsonBorder)
                        SheetActionRow(
                            icon = TiaraIcons.CloseX,
                            title = "Unpair This Device",
                            subtitle = "Clear encrypted Keystore pairing token",
                            tint = TiaraColors.CrimsonAlert,
                            onClick = onUnpair,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReceiptDetailSheet(
    ticket: HandoffTicketItem,
    onDismiss: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            SoftStatusPill(
                text = CompanionUiMapper.receiptKindLabel(ticket),
                bgColor = TiaraColors.EmeraldBg,
                fgColor = TiaraColors.EmeraldGuard,
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = CompanionUiMapper.humanizeTicketTitle(ticket),
                style = MaterialTheme.typography.headlineMedium,
            )
            Spacer(modifier = Modifier.height(16.dp))

            Surface(
                shape = RoundedCornerShape(20.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(16.dp),
                ) {
                    DetailKvRow("Privacy", "0 B exposed to LLM", TiaraColors.EmeraldGuard)
                    DetailKvRow("Agent", ticket.agent.ifBlank { "agent" })
                    if (ticket.origin.isNotBlank()) DetailKvRow("Origin", ticket.origin)
                    DetailKvRow("Action", ticket.action.ifBlank { ticket.kind })
                    if (ticket.masked != null) {
                        DetailKvRow("2FA Code", "${ticket.masked} (blind)", TiaraColors.EmeraldGuard)
                    }
                    DetailKvRow(
                        "Signature",
                        if (ticket.hardwareSigned) "Verified ECDSA P-256" else "Session Authenticated",
                        if (ticket.hardwareSigned) TiaraColors.EmeraldGuard else TiaraColors.InkSecondary,
                    )
                    DetailKvRow("Ticket ID", ticket.id)
                }
            }

            Spacer(modifier = Modifier.height(18.dp))
            Button(
                onClick = onDismiss,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.SurfacePillMuted,
                    contentColor = TiaraColors.InkObsidian,
                ),
                elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Text("Done", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KillSwitchConfirmSheet(
    onDismiss: () -> Unit,
    onConfirmKill: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = stringResource(R.string.sheet_kill_title),
                style = MaterialTheme.typography.headlineMedium,
                color = TiaraColors.CrimsonAlert,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.sheet_kill_body),
                style = MaterialTheme.typography.bodyLarge,
                color = TiaraColors.InkSecondary,
            )
            Spacer(modifier = Modifier.height(20.dp))
            Button(
                onClick = onConfirmKill,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.CrimsonAlert,
                    contentColor = TiaraColors.CanvasWhite,
                ),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(
                    text = stringResource(R.string.sheet_kill_confirm),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = onDismiss,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.SurfacePillMuted,
                    contentColor = TiaraColors.InkObsidian,
                ),
                elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Text(stringResource(R.string.sheet_cancel), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RestrictedSmsGuideSheet(
    onDismiss: () -> Unit,
    onOpenAppInfo: () -> Unit,
    onOpenNotificationAccess: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = "Enable SMS 2FA on Android 13–17",
                style = MaterialTheme.typography.headlineMedium,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "For sideloaded APKs, Android requires one quick step before granting SMS permission:",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(14.dp))

            Surface(
                shape = RoundedCornerShape(20.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(16.dp),
                ) {
                    Text("1. Tap Open App Info below.", fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("2. Tap the ⋮ menu (top-right) → Allow restricted settings.", fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("3. Open Permissions → SMS → Allow.", fontSize = 14.sp, fontWeight = FontWeight.Medium)
                }
            }

            Spacer(modifier = Modifier.height(18.dp))
            Button(
                onClick = { onDismiss(); onOpenAppInfo() },
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.InkObsidian,
                    contentColor = TiaraColors.CanvasWhite,
                ),
                modifier = Modifier.fillMaxWidth().height(52.dp),
            ) {
                Text("Open App Info", fontWeight = FontWeight.SemiBold)
            }
            Spacer(modifier = Modifier.height(8.dp))
            Button(
                onClick = { onDismiss(); onOpenNotificationAccess() },
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.SurfacePillMuted,
                    contentColor = TiaraColors.InkObsidian,
                ),
                elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Text("Use Notification Access Instead", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HardwareKeySheet(
    meta: DeviceKeyMetadata?,
    registered: Boolean,
    onDismiss: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = "Hardware Approval Key",
                style = MaterialTheme.typography.headlineMedium,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Every approval tap is cryptographically signed inside Android Keystore. The private key never leaves your phone.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(16.dp))

            Surface(
                shape = RoundedCornerShape(20.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(16.dp),
                ) {
                    DetailKvRow("Algorithm", meta?.algorithm ?: "ECDSA-P256-SHA256")
                    DetailKvRow("Protocol", "HHP-APPROVE-V1")
                    DetailKvRow(
                        "Hardware",
                        if (meta?.hardwareBacked == true) "StrongBox / TEE Backed" else "Software Keystore",
                        if (meta?.hardwareBacked == true) TiaraColors.EmeraldGuard else TiaraColors.InkSecondary,
                    )
                    DetailKvRow("Key ID", meta?.keyId ?: "Generating…")
                    DetailKvRow(
                        "Hub Sync",
                        if (registered) "Registered with Hub" else "Registers on connect",
                        if (registered) TiaraColors.EmeraldGuard else TiaraColors.InkSecondary,
                    )
                }
            }

            Spacer(modifier = Modifier.height(18.dp))
            Button(
                onClick = onDismiss,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.SurfacePillMuted,
                    contentColor = TiaraColors.InkObsidian,
                ),
                elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                modifier = Modifier.fillMaxWidth().height(50.dp),
            ) {
                Text("Close", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DemoTakeoverSheet(
    selectedSlot: String,
    onSelectSlot: (String) -> Unit,
    onHandBack: () -> Unit,
    onDismiss: () -> Unit,
) {
    val slots = listOf("Thu 10:30 AM", "Thu 2:00 PM", "Fri 9:15 AM")
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = TiaraColors.CanvasWhite,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
        ) {
            SoftStatusPill(
                text = "Simulated 5s Chrome Mirror",
                bgColor = TiaraColors.BrowserPreviewSky,
                fgColor = TiaraColors.InkObsidian,
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Kyoto Grand Hotel · Check-in Slot",
                style = MaterialTheme.typography.headlineMedium,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Tap a slot as if touching your desktop Chrome tab, then hand control back to the agent.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(16.dp))

            Surface(
                shape = RoundedCornerShape(20.dp),
                color = TiaraColors.SurfacePaper,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(16.dp),
                ) {
                    Text(
                        text = "kyotogrand.example/concierge",
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TiaraColors.InkSecondary,
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        for (slot in slots) {
                            val active = slot == selectedSlot
                            Surface(
                                onClick = { onSelectSlot(slot) },
                                shape = CircleShape,
                                color = if (active) TiaraColors.InkObsidian else TiaraColors.CanvasWhite,
                                border = BorderStroke(
                                    1.dp,
                                    if (active) TiaraColors.InkObsidian else TiaraColors.HairlineSubtle,
                                ),
                                modifier = Modifier.weight(1f),
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier.padding(vertical = 12.dp, horizontal = 6.dp),
                                ) {
                                    Text(
                                        text = slot,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (active) TiaraColors.CanvasWhite else TiaraColors.InkObsidian,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(18.dp))
            Button(
                onClick = onHandBack,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.EmeraldGuard,
                    contentColor = TiaraColors.CanvasWhite,
                ),
                contentPadding = PaddingValues(vertical = 14.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(
                    text = "Hand Back to Agent",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Composable
private fun SheetFieldLabel(text: String) {
    Text(
        text = text,
        fontSize = 12.5.sp,
        fontWeight = FontWeight.SemiBold,
        color = TiaraColors.InkObsidian,
        modifier = Modifier.padding(bottom = 6.dp),
    )
}

@Composable
private fun sheetInputColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = TiaraColors.SurfacePaper,
    unfocusedContainerColor = TiaraColors.SurfacePaper,
    focusedBorderColor = TiaraColors.InkObsidian,
    unfocusedBorderColor = TiaraColors.HairlineSubtle,
)

@Composable
private fun SheetActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    tint: Color = TiaraColors.InkObsidian,
    onClick: () -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = tint,
            modifier = Modifier.size(20.dp),
        )
        Spacer(modifier = Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = tint,
            )
            Text(
                text = subtitle,
                fontSize = 12.5.sp,
                color = if (tint == TiaraColors.CrimsonAlert) Color(0xFF991B1B) else TiaraColors.InkSecondary,
            )
        }
        Icon(
            imageVector = TiaraIcons.ChevronRight,
            contentDescription = null,
            tint = tint.copy(alpha = 0.5f),
            modifier = Modifier.size(18.dp),
        )
    }
}
