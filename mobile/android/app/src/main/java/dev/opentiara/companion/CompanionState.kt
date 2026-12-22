package dev.opentiara.companion

import java.net.URI
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

enum class CompanionTab {
    HOME,
    ACTIVITY,
    SHIELD,
}

enum class ActivityFilter {
    ALL,
    APPROVALS,
    OTP,
    TAKEOVER,
}

data class RecoveryAction(
    val label: String,
    val onClick: () -> Unit,
)

data class RecoveryNotice(
    val title: String,
    val message: String,
    val primary: RecoveryAction,
    val secondary: RecoveryAction? = null,
)

data class ReceiptDayGroup(
    val label: String,
    val items: List<HandoffTicketItem>,
)

data class CompanionUiState(
    val config: CompanionConfig = CompanionConfig(
        hubUrl = OtpConfigStore.DEFAULT_HUB_URL,
        pairToken = "",
        allowedOrigin = OtpConfigStore.DEFAULT_ALLOWED_ORIGIN,
        relayEnabled = false,
    ),
    val isDemoMode: Boolean = false,
    val activeTab: CompanionTab = CompanionTab.HOME,
    val hubStatus: HubStatusResult? = null,
    val isRefreshing: Boolean = false,
    val smsGranted: Boolean = false,
    val notifGranted: Boolean = false,
    val notifActive: Boolean = false,
    val deviceKeyMeta: DeviceKeyMetadata? = null,
    val deviceKeyRegistered: Boolean = false,
    val recoveryNotice: RecoveryNotice? = null,
    val statusBanner: String? = null,
    val activityFilter: ActivityFilter = ActivityFilter.ALL,
    val selectedReceipt: HandoffTicketItem? = null,
    val showManualPairingSheet: Boolean = false,
    val showQuickMenuSheet: Boolean = false,
    val showKillConfirmSheet: Boolean = false,
    val showRestrictedSmsSheet: Boolean = false,
    val showHardwareKeySheet: Boolean = false,
    val showDemoTakeoverSheet: Boolean = false,
    val demoTickets: List<HandoffTicketItem> = emptyList(),
    val demoCompletedReceipts: List<HandoffTicketItem> = emptyList(),
    val demoSelectedSlot: String = "Thu 10:30 AM",
    val busyTicketIds: Set<String> = emptySet(),
) {
    val isPaired: Boolean
        get() = config.pairToken.isNotBlank()

    val showWelcomeOnboarding: Boolean
        get() = !isPaired && !isDemoMode

    val effectiveTickets: List<HandoffTicketItem>
        get() = if (isDemoMode) {
            demoTickets + demoCompletedReceipts
        } else {
            hubStatus?.tickets.orEmpty()
        }

    val waitingTickets: List<HandoffTicketItem>
        get() = effectiveTickets.filter {
            it.status == "PAUSED_FOR_HUMAN" ||
                it.status == "AWAITING_OTP" ||
                it.status == "LIVE_TAKEOVER"
        }

    val completedReceipts: List<HandoffTicketItem>
        get() = effectiveTickets.filter {
            it.status == "COMPLETED" ||
                it.status == "APPROVED" ||
                it.status == "HANDED_BACK" ||
                it.status == "REJECTED" ||
                it.status == "KILLED"
        }

    val isConnected: Boolean
        get() = if (isDemoMode) true else hubStatus?.connected == true

    val cdpConnected: Boolean
        get() = if (isDemoMode) true else hubStatus?.cdpConnected == true

    val cdpTabCount: Int
        get() = if (isDemoMode) 2 else (hubStatus?.cdpTabCount ?: 0)

    val latencyMs: Long
        get() = if (isDemoMode) 8L else (hubStatus?.latencyMs ?: 0L)
}

object CompanionUiMapper {

    fun extractHostDisplay(urlOrOrigin: String): String {
        val raw = urlOrOrigin.trim()
        if (raw.isEmpty()) return ""
        return try {
            val uri = URI(raw)
            val host = uri.host ?: return raw.removePrefix("https://").removePrefix("http://").trimEnd('/')
            if (uri.port > 0 && uri.port != 80 && uri.port != 443) {
                "$host:${uri.port}"
            } else {
                host
            }
        } catch (_: Exception) {
            raw.removePrefix("https://").removePrefix("http://").trimEnd('/')
        }
    }

    fun humanizeTicketTitle(ticket: HandoffTicketItem): String {
        val host = extractHostDisplay(ticket.origin)
        if (ticket.kind == "blind_fill" && host.isNotBlank()) {
            return "Fill saved password · $host"
        }
        val raw = ticket.summary.trim().ifBlank { ticket.action.trim() }
        if (raw.isNotEmpty()) return raw
        return when (ticket.kind) {
            "blind_otp" -> if (host.isNotBlank()) "2FA verification · $host" else "2FA verification code"
            "takeover" -> "Live Chrome touch takeover"
            else -> "Agent approval requested"
        }
    }

    fun receiptKindLabel(ticket: HandoffTicketItem): String = when {
        ticket.status == "REJECTED" -> "Rejected"
        ticket.status == "KILLED" -> "Halted"
        ticket.kind == "blind_otp" -> "Blind 2FA filled"
        ticket.kind == "blind_fill" -> "Vault credential filled"
        ticket.kind == "takeover" -> "Browser handed back"
        else -> "Approved"
    }

    fun filterReceipts(
        tickets: List<HandoffTicketItem>,
        filter: ActivityFilter,
    ): List<HandoffTicketItem> = when (filter) {
        ActivityFilter.ALL -> tickets
        ActivityFilter.APPROVALS -> tickets.filter { it.kind == "approval" || it.kind == "blind_fill" }
        ActivityFilter.OTP -> tickets.filter { it.kind == "blind_otp" }
        ActivityFilter.TAKEOVER -> tickets.filter { it.kind == "takeover" }
    }

    fun formatRelativeTime(
        isoCreatedAt: String,
        nowMs: Long = System.currentTimeMillis(),
        zoneId: ZoneId = ZoneId.systemDefault(),
    ): String {
        val instant = parseInstantOrNull(isoCreatedAt) ?: return "Just now"
        val diffSec = ((nowMs - instant.toEpochMilli()) / 1000L).coerceAtLeast(0L)
        return when {
            diffSec < 45L -> "Just now"
            diffSec < 3600L -> "${(diffSec / 60L).coerceAtLeast(1L)}m ago"
            diffSec < 86400L -> {
                val fmt = DateTimeFormatter.ofPattern("h:mm a", Locale.US)
                instant.atZone(zoneId).format(fmt).lowercase(Locale.US)
            }
            else -> {
                val fmt = DateTimeFormatter.ofPattern("MMM d, h:mm a", Locale.US)
                instant.atZone(zoneId).format(fmt)
            }
        }
    }

    fun groupReceiptsByDay(
        tickets: List<HandoffTicketItem>,
        nowMs: Long = System.currentTimeMillis(),
        zoneId: ZoneId = ZoneId.systemDefault(),
    ): List<ReceiptDayGroup> {
        if (tickets.isEmpty()) return emptyList()
        val today = Instant.ofEpochMilli(nowMs).atZone(zoneId).toLocalDate()
        val yesterday = today.minusDays(1)

        val buckets = linkedMapOf<String, MutableList<HandoffTicketItem>>()
        for (item in tickets) {
            val date: LocalDate? = parseInstantOrNull(item.createdAt)?.atZone(zoneId)?.toLocalDate()
            val label = when {
                date == null || date == today -> "Today"
                date == yesterday -> "Yesterday"
                else -> "Earlier"
            }
            buckets.getOrPut(label) { mutableListOf() }.add(item)
        }

        val orderedLabels = listOf("Today", "Yesterday", "Earlier")
        return orderedLabels.mapNotNull { label ->
            buckets[label]?.takeIf { it.isNotEmpty() }?.let { ReceiptDayGroup(label, it) }
        }
    }

    private fun parseInstantOrNull(iso: String): Instant? {
        val trimmed = iso.trim()
        if (trimmed.isEmpty()) return null
        return try {
            Instant.parse(trimmed)
        } catch (_: Exception) {
            null
        }
    }
}
