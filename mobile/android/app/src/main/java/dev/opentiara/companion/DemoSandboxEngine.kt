package dev.opentiara.companion

import java.time.Instant

data class DemoSandboxSnapshot(
    val waiting: List<HandoffTicketItem>,
    val completed: List<HandoffTicketItem>,
)

/**
 * Pure in-memory Interactive Demo engine so first-time users can experience
 * OpenTiara's 3 core CUJs (Approval Gate -> Blind 2FA -> 5s Live Takeover)
 * directly on their phone with zero Hub setup and zero writes to OtpConfigStore.
 */
class DemoSandboxEngine(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private var waiting = mutableListOf<HandoffTicketItem>()
    private var completed = mutableListOf<HandoffTicketItem>()

    init {
        reset()
    }

    fun snapshot(): DemoSandboxSnapshot = DemoSandboxSnapshot(
        waiting = waiting.toList(),
        completed = completed.toList(),
    )

    fun reset(): DemoSandboxSnapshot {
        val now = clockMs()
        waiting = mutableListOf(
            HandoffTicketItem(
                id = "demo-approval-1",
                kind = "approval",
                agent = "claude-code",
                status = "PAUSED_FOR_HUMAN",
                origin = "https://kyotogrand.example",
                action = "confirm_booking",
                summary = "Confirm Kyoto Grand Hotel Stay · $0 Sandbox",
                riskLevel = "high",
                approvalNonce = "demo-nonce-1",
                createdAt = Instant.ofEpochMilli(now - 20_000L).toString(),
            ),
        )
        completed = mutableListOf(
            HandoffTicketItem(
                id = "demo-history-today",
                kind = "blind_otp",
                agent = "claude-code",
                status = "COMPLETED",
                origin = "https://airline-portal.example",
                action = "blind_otp",
                summary = "Flight check-in 2FA verification",
                riskLevel = "high",
                masked = "••••••",
                hardwareSigned = false,
                createdAt = Instant.ofEpochMilli(now - 42 * 60_000L).toString(),
            ),
            HandoffTicketItem(
                id = "demo-history-yesterday",
                kind = "blind_fill",
                agent = "cursor-agent",
                status = "COMPLETED",
                origin = "https://portal.clinic.example",
                action = "blind_fill",
                summary = "Fill saved credential · portal.clinic.example",
                riskLevel = "high",
                vaultRef = "keychain/clinic-portal",
                hardwareSigned = true,
                createdAt = Instant.ofEpochMilli(now - 26 * 3600_000L).toString(),
            ),
        )
        return snapshot()
    }

    fun approveTicket(ticketId: String): DemoSandboxSnapshot {
        val idx = waiting.indexOfFirst { it.id == ticketId }
        if (idx == -1) return snapshot()
        val item = waiting.removeAt(idx)
        val now = clockMs()
        completed.add(
            0,
            item.copy(
                status = "APPROVED",
                hardwareSigned = true,
                createdAt = Instant.ofEpochMilli(now).toString(),
            ),
        )
        if (item.id == "demo-approval-1") {
            waiting.add(
                0,
                HandoffTicketItem(
                    id = "demo-otp-2",
                    kind = "blind_otp",
                    agent = "claude-code",
                    status = "AWAITING_OTP",
                    origin = "https://kyotogrand.example",
                    action = "blind_otp",
                    summary = "Kyoto Grand Hotel · 2FA Verification",
                    riskLevel = "high",
                    createdAt = Instant.ofEpochMilli(now).toString(),
                ),
            )
        }
        return snapshot()
    }

    fun rejectTicket(ticketId: String): DemoSandboxSnapshot {
        val idx = waiting.indexOfFirst { it.id == ticketId }
        if (idx == -1) return snapshot()
        val item = waiting.removeAt(idx)
        completed.add(
            0,
            item.copy(
                status = "REJECTED",
                createdAt = Instant.ofEpochMilli(clockMs()).toString(),
            ),
        )
        return snapshot()
    }

    fun deliverOtp(ticketId: String, rawDigits: String): Pair<Boolean, DemoSandboxSnapshot> {
        val trimmed = rawDigits.filter { it.isDigit() }
        if (trimmed.length < 4) return false to snapshot()
        val idx = waiting.indexOfFirst { it.id == ticketId && it.status == "AWAITING_OTP" }
        if (idx == -1) return false to snapshot()

        val item = waiting.removeAt(idx)
        val now = clockMs()
        // Never persist raw OTP digits even in demo memory; store strictly masked dots.
        val masked = "•".repeat(trimmed.length.coerceAtMost(8))
        completed.add(
            0,
            item.copy(
                status = "COMPLETED",
                masked = masked,
                createdAt = Instant.ofEpochMilli(now).toString(),
            ),
        )
        if (item.id == "demo-otp-2") {
            waiting.add(
                0,
                HandoffTicketItem(
                    id = "demo-takeover-3",
                    kind = "takeover",
                    agent = "claude-code",
                    status = "LIVE_TAKEOVER",
                    origin = "https://kyotogrand.example",
                    action = "live_takeover",
                    summary = "Pick Thu 10:30 AM check-in slot on Chrome",
                    riskLevel = "medium",
                    createdAt = Instant.ofEpochMilli(now).toString(),
                ),
            )
        }
        return true to snapshot()
    }

    fun completeTakeover(ticketId: String, selectedSlot: String): DemoSandboxSnapshot {
        val idx = waiting.indexOfFirst { it.id == ticketId && it.status == "LIVE_TAKEOVER" }
        if (idx == -1) return snapshot()
        val item = waiting.removeAt(idx)
        completed.add(
            0,
            item.copy(
                status = "HANDED_BACK",
                summary = "Selected $selectedSlot & handed back to agent",
                actionsPerformed = 2,
                createdAt = Instant.ofEpochMilli(clockMs()).toString(),
            ),
        )
        return snapshot()
    }

    fun killAll(): DemoSandboxSnapshot {
        val nowIso = Instant.ofEpochMilli(clockMs()).toString()
        for (item in waiting) {
            completed.add(0, item.copy(status = "KILLED", createdAt = nowIso))
        }
        waiting.clear()
        return snapshot()
    }
}
