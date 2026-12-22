package dev.opentiara.companion.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import dev.opentiara.companion.CompanionUiMapper
import dev.opentiara.companion.HandoffTicketItem
import dev.opentiara.companion.R
import dev.opentiara.companion.ui.icons.TiaraIcons
import dev.opentiara.companion.ui.theme.TiaraColors

@Composable
fun ApprovalHeroCard(
    ticket: HandoffTicketItem,
    isBusy: Boolean,
    onApprove: () -> Unit,
    onStepIn: () -> Unit,
    onReject: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var showTechnical by remember(ticket.id) { mutableStateOf(false) }
    val isCritical = ticket.riskLevel.equals("critical", ignoreCase = true)
    val host = CompanionUiMapper.extractHostDisplay(ticket.origin)

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = TiaraColors.SurfacePaper,
        border = BorderStroke(1.dp, if (isCritical) TiaraColors.CrimsonBorder else TiaraColors.AmberBorder),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (isCritical) TiaraColors.CrimsonAlert else TiaraColors.AmberAction),
                )
                Spacer(modifier = Modifier.width(7.dp))
                Text(
                    text = if (ticket.kind == "blind_fill") "Vault fill request" else "Approval required",
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (isCritical) TiaraColors.CrimsonAlert else TiaraColors.AmberInk,
                    modifier = Modifier.weight(1f),
                )
                SoftStatusPill(
                    text = ticket.riskLevel.replaceFirstChar { it.uppercase() },
                    bgColor = if (isCritical) TiaraColors.CrimsonBg else TiaraColors.AmberBg,
                    fgColor = if (isCritical) TiaraColors.CrimsonAlert else TiaraColors.AmberInk,
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = CompanionUiMapper.humanizeTicketTitle(ticket),
                style = MaterialTheme.typography.titleLarge,
                color = TiaraColors.InkObsidian,
            )

            Spacer(modifier = Modifier.height(10.dp))

            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (ticket.agent.isNotBlank()) {
                    MetaPill(text = ticket.agent)
                }
                if (host.isNotBlank()) {
                    MetaPill(text = host)
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { showTechnical = !showTechnical }
                    .padding(vertical = 4.dp),
            ) {
                Text(
                    text = if (showTechnical) "Hide technical details ▴" else "Technical details ▾",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = TiaraColors.InkSecondary,
                )
            }

            AnimatedVisibility(visible = showTechnical) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = TiaraColors.CanvasWhite,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp, bottom = 4.dp),
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(12.dp),
                    ) {
                        DetailKvRow("Action", ticket.action)
                        if (ticket.origin.isNotBlank()) DetailKvRow("Origin", ticket.origin)
                        if (!ticket.vaultRef.isNullOrBlank()) {
                            DetailKvRow("Vault", "${ticket.vaultRef} (0 B)", TiaraColors.EmeraldGuard)
                        }
                        DetailKvRow("Ticket", ticket.id)
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Primary full-pill CTA (exact E2E label preserved!)
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Button(
                    onClick = onApprove,
                    enabled = !isBusy,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TiaraColors.InkObsidian,
                        contentColor = TiaraColors.CanvasWhite,
                    ),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
                    modifier = Modifier
                        .weight(1.35f)
                        .height(50.dp),
                ) {
                    Text(
                        text = stringResource(R.string.cta_approve_continue),
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Button(
                    onClick = onStepIn,
                    enabled = !isBusy,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TiaraColors.SurfacePillMuted,
                        contentColor = TiaraColors.InkObsidian,
                    ),
                    elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 14.dp),
                    modifier = Modifier
                        .weight(0.95f)
                        .height(50.dp),
                ) {
                    Text(
                        text = stringResource(R.string.cta_step_in_5s),
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "✓ Hardware P-256 · 0 B to LLM",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TiaraColors.EmeraldGuard,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = stringResource(R.string.cta_reject),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TiaraColors.CrimsonAlert,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(enabled = !isBusy, onClick = onReject)
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                )
            }
        }
    }
}

@Composable
fun BlindOtpCard(
    ticket: HandoffTicketItem,
    isDemoMode: Boolean,
    isBusy: Boolean,
    onDeliverOtp: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var codeText by remember(ticket.id) { mutableStateOf("") }
    val host = CompanionUiMapper.extractHostDisplay(ticket.origin)

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = TiaraColors.SurfacePaper,
        border = BorderStroke(1.dp, TiaraColors.EmeraldBorder),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(14.dp)
                        .clip(CircleShape)
                        .background(TiaraColors.EmeraldGuard.copy(alpha = 0.2f)),
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(TiaraColors.EmeraldGuard),
                    )
                }
                Spacer(modifier = Modifier.width(7.dp))
                Text(
                    text = stringResource(R.string.otp_waiting_title),
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TiaraColors.EmeraldGuard,
                    modifier = Modifier.weight(1f),
                )
                SoftStatusPill(
                    text = "0 B to LLM",
                    bgColor = TiaraColors.EmeraldBg,
                    fgColor = TiaraColors.EmeraldGuard,
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = CompanionUiMapper.humanizeTicketTitle(ticket),
                style = MaterialTheme.typography.titleLarge,
                color = TiaraColors.InkObsidian,
            )

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = if (host.isNotBlank()) {
                    "Listening for SMS or notification code for $host. AI never sees a single digit."
                } else {
                    stringResource(R.string.otp_waiting_body)
                },
                style = MaterialTheme.typography.bodyMedium,
            )

            if (isDemoMode) {
                Spacer(modifier = Modifier.height(12.dp))
                DashedActionPill(
                    text = stringResource(R.string.cta_simulate_sms),
                    onClick = { onDeliverOtp("629418") },
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                OutlinedTextField(
                    value = codeText,
                    onValueChange = { input -> codeText = input.filter { it.isDigit() }.take(8) },
                    placeholder = {
                        Text(
                            text = stringResource(R.string.otp_input_hint),
                            color = TiaraColors.InkTertiary,
                            fontSize = 14.sp,
                        )
                    },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = TiaraColors.CanvasWhite,
                        unfocusedContainerColor = TiaraColors.CanvasWhite,
                        focusedBorderColor = TiaraColors.EmeraldGuard,
                        unfocusedBorderColor = TiaraColors.HairlineSubtle,
                    ),
                    modifier = Modifier.weight(1f),
                )

                Button(
                    onClick = {
                        val digits = codeText
                        codeText = ""
                        onDeliverOtp(digits)
                    },
                    enabled = !isBusy && codeText.length >= 4,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TiaraColors.InkObsidian,
                        contentColor = TiaraColors.CanvasWhite,
                    ),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
                    modifier = Modifier.height(52.dp),
                ) {
                    Text(
                        text = stringResource(R.string.cta_fill_blindly),
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
fun LiveTakeoverCard(
    ticket: HandoffTicketItem,
    onOpenTakeover: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = TiaraColors.BrowserPreviewSky,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(TiaraColors.InkObsidian),
                )
                Spacer(modifier = Modifier.width(7.dp))
                Text(
                    text = "5s Live Takeover",
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TiaraColors.InkObsidian,
                    modifier = Modifier.weight(1f),
                )
                if (ticket.agent.isNotBlank()) {
                    SoftStatusPill(
                        text = ticket.agent,
                        bgColor = TiaraColors.CanvasWhite,
                        fgColor = TiaraColors.InkSecondary,
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = CompanionUiMapper.humanizeTicketTitle(ticket),
                style = MaterialTheme.typography.titleLarge,
                color = TiaraColors.InkObsidian,
            )

            Spacer(modifier = Modifier.height(14.dp))

            // Exact E2E label preserved!
            Button(
                onClick = onOpenTakeover,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = TiaraColors.InkObsidian,
                    contentColor = TiaraColors.CanvasWhite,
                ),
                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
            ) {
                Text(
                    text = stringResource(R.string.cta_open_live_takeover),
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.width(6.dp))
                Icon(
                    imageVector = TiaraIcons.ArrowOutward,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

/**
 * Muse Desktop-tab inspired live miniature browser preview card with floating "Open browser ↗" pill.
 */
@Composable
fun DesktopBrowserPreviewCard(
    connected: Boolean,
    cdpConnected: Boolean,
    cdpTabCount: Int,
    hostLabel: String,
    onOpenBrowser: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val cardBg = if (connected) TiaraColors.BrowserPreviewSky else TiaraColors.SurfacePaper
    val statusCaption = when {
        !connected -> "Desktop Hub offline"
        cdpConnected -> "Chrome connected · $cdpTabCount tab${if (cdpTabCount == 1) "" else "s"}"
        else -> "Simulator browser ready"
    }

    Surface(
        onClick = onOpenBrowser,
        shape = RoundedCornerShape(26.dp),
        color = cardBg,
        modifier = modifier
            .fillMaxWidth()
            .height(212.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            // Miniature browser window centered inside the sky canvas
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = TiaraColors.CanvasWhite,
                shadowElevation = 3.dp,
                modifier = Modifier
                    .fillMaxWidth(0.84f)
                    .height(132.dp)
                    .align(Alignment.TopCenter)
                    .padding(top = 6.dp),
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    // Traffic light dots + host bar
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFFFF5F57)))
                        Spacer(Modifier.width(4.dp))
                        Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFFFEBC2E)))
                        Spacer(Modifier.width(4.dp))
                        Box(Modifier.size(7.dp).clip(CircleShape).background(Color(0xFF28C840)))
                        Spacer(Modifier.width(10.dp))
                        Surface(
                            shape = CircleShape,
                            color = TiaraColors.SurfacePaper,
                            modifier = Modifier.weight(1f).height(18.dp),
                        ) {
                            Box(
                                contentAlignment = Alignment.CenterStart,
                                modifier = Modifier.padding(horizontal = 8.dp),
                            ) {
                                Text(
                                    text = hostLabel.ifBlank { "127.0.0.1:7742" },
                                    fontSize = 9.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = TiaraColors.InkSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(18.dp))

                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.ic_opentiara_brand),
                            contentDescription = null,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape),
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = statusCaption,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = TiaraColors.InkSecondary,
                            maxLines = 1,
                        )
                    }
                }
            }

            // Floating white pill CTA in bottom-right (Muse pattern)
            Surface(
                onClick = onOpenBrowser,
                shape = CircleShape,
                color = TiaraColors.CanvasWhite,
                shadowElevation = 2.dp,
                modifier = Modifier.align(Alignment.BottomEnd),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                ) {
                    Text(
                        text = stringResource(R.string.home_open_browser),
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TiaraColors.InkObsidian,
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Icon(
                        imageVector = TiaraIcons.ArrowOutward,
                        contentDescription = null,
                        tint = TiaraColors.InkObsidian,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
    }
}

@Composable
fun ReceiptRowItem(
    ticket: HandoffTicketItem,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isRejected = ticket.status == "REJECTED" || ticket.status == "KILLED"
    val iconBg = when {
        isRejected -> TiaraColors.CrimsonBg
        ticket.kind == "blind_otp" -> TiaraColors.EmeraldBg
        ticket.kind == "takeover" -> TiaraColors.BrowserPreviewSky
        else -> TiaraColors.AmberBg
    }
    val iconTint = when {
        isRejected -> TiaraColors.CrimsonAlert
        ticket.kind == "blind_otp" -> TiaraColors.EmeraldGuard
        ticket.kind == "takeover" -> TiaraColors.InkObsidian
        else -> TiaraColors.AmberInk
    }
    val iconVec = when {
        isRejected -> TiaraIcons.StopCircle
        ticket.kind == "blind_otp" -> TiaraIcons.LockShield
        ticket.kind == "takeover" -> TiaraIcons.DesktopBrowser
        else -> TiaraIcons.CheckCircle
    }

    val host = CompanionUiMapper.extractHostDisplay(ticket.origin)
    val relTime = CompanionUiMapper.formatRelativeTime(ticket.createdAt)
    val subtitle = listOfNotNull(
        CompanionUiMapper.receiptKindLabel(ticket),
        host.takeIf { it.isNotBlank() },
    ).joinToString(" · ")

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 4.dp, vertical = 10.dp),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(42.dp)
                .clip(CircleShape)
                .background(iconBg),
        ) {
            Icon(
                imageVector = iconVec,
                contentDescription = null,
                tint = iconTint,
                modifier = Modifier.size(20.dp),
            )
        }

        Spacer(modifier = Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = CompanionUiMapper.humanizeTicketTitle(ticket),
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = TiaraColors.InkObsidian,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                fontSize = 13.sp,
                color = TiaraColors.InkSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = relTime,
                fontSize = 11.5.sp,
                color = TiaraColors.InkTertiary,
            )
        }

        Spacer(modifier = Modifier.width(8.dp))

        val proofBadge = when {
            ticket.masked != null -> ticket.masked
            ticket.hardwareSigned -> "P-256"
            else -> null
        }
        if (proofBadge != null) {
            SoftStatusPill(
                text = proofBadge,
                bgColor = TiaraColors.EmeraldBg,
                fgColor = TiaraColors.EmeraldGuard,
            )
        } else {
            Icon(
                imageVector = TiaraIcons.ChevronRight,
                contentDescription = null,
                tint = TiaraColors.InkTertiary,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
fun DashedActionPill(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val dashColor = TiaraColors.HairlineStrong
    Box(
        contentAlignment = Alignment.CenterStart,
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .drawBehind {
                drawRoundRect(
                    color = dashColor,
                    cornerRadius = CornerRadius(16.dp.toPx(), 16.dp.toPx()),
                    style = Stroke(
                        width = 1.2.dp.toPx(),
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 10f), 0f),
                    ),
                )
            }
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = text,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = TiaraColors.InkObsidian,
                modifier = Modifier.weight(1f),
            )
            Icon(
                imageVector = TiaraIcons.ChevronRight,
                contentDescription = null,
                tint = TiaraColors.InkSecondary,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
fun SoftStatusPill(
    text: String,
    bgColor: Color,
    fgColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = CircleShape,
        color = bgColor,
        modifier = modifier,
    ) {
        Text(
            text = text,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = fgColor,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
        )
    }
}

@Composable
fun MetaPill(text: String) {
    Surface(
        shape = CircleShape,
        color = TiaraColors.CanvasWhite,
    ) {
        Text(
            text = text,
            fontSize = 11.5.sp,
            fontFamily = FontFamily.Monospace,
            color = TiaraColors.InkSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

@Composable
fun DetailKvRow(
    key: String,
    value: String,
    valueColor: Color = TiaraColors.InkObsidian,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = key,
            fontSize = 12.sp,
            color = TiaraColors.InkSecondary,
            modifier = Modifier.width(74.dp),
        )
        Text(
            text = value,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
            color = valueColor,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}
