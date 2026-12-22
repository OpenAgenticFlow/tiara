package dev.opentiara.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneOffset

class CompanionUiLogicTest {

    @Test
    fun demoSandboxEngineCompletesFullThreeStepLifecycleWithZeroPlaintextOtp() {
        var nowMs = Instant.parse("2026-12-22T06:00:00Z").toEpochMilli()
        val engine = DemoSandboxEngine(clockMs = { nowMs })

        val initial = engine.snapshot()
        assertEquals(1, initial.waiting.size)
        assertEquals("PAUSED_FOR_HUMAN", initial.waiting.first().status)
        assertEquals(2, initial.completed.size)

        // Step 1: Approve -> spawns AWAITING_OTP
        nowMs += 5_000L
        val afterApprove = engine.approveTicket(initial.waiting.first().id)
        assertEquals(1, afterApprove.waiting.size)
        assertEquals("AWAITING_OTP", afterApprove.waiting.first().status)
        assertEquals("APPROVED", afterApprove.completed.first().status)
        assertTrue(afterApprove.completed.first().hardwareSigned)

        // Step 2: Deliver OTP -> masks digits, never stores raw digits, spawns LIVE_TAKEOVER
        nowMs += 5_000L
        val canaryDigits = "629418"
        val (rejectedShort, _) = engine.deliverOtp(afterApprove.waiting.first().id, "12")
        assertFalse(rejectedShort)

        val (delivered, afterOtp) = engine.deliverOtp(afterApprove.waiting.first().id, canaryDigits)
        assertTrue(delivered)
        assertEquals(1, afterOtp.waiting.size)
        assertEquals("LIVE_TAKEOVER", afterOtp.waiting.first().status)
        val otpReceipt = afterOtp.completed.first()
        assertEquals("••••••", otpReceipt.masked)
        assertFalse(otpReceipt.toString().contains(canaryDigits))

        // Step 3: Complete Takeover -> Idle All clear
        nowMs += 5_000L
        val afterTakeover = engine.completeTakeover(afterOtp.waiting.first().id, "Thu 10:30 AM")
        assertTrue(afterTakeover.waiting.isEmpty())
        assertEquals("HANDED_BACK", afterTakeover.completed.first().status)
        assertTrue(afterTakeover.completed.first().summary.contains("Thu 10:30 AM"))

        // Reset restores initial demo state cleanly
        val resetSnap = engine.reset()
        assertEquals(1, resetSnap.waiting.size)
        assertEquals("PAUSED_FOR_HUMAN", resetSnap.waiting.first().status)
    }

    @Test
    fun humanizeTicketTitleAndHostDisplayStripSchemeCleanly() {
        assertEquals("kyotogrand.example", CompanionUiMapper.extractHostDisplay("https://kyotogrand.example/login"))
        assertEquals("127.0.0.1:59149", CompanionUiMapper.extractHostDisplay("http://127.0.0.1:59149"))

        val blindFill = HandoffTicketItem(
            id = "t1",
            kind = "blind_fill",
            agent = "claude-code",
            status = "PAUSED_FOR_HUMAN",
            origin = "http://127.0.0.1:59149",
            action = "blind_fill",
            summary = "Raw summary",
            riskLevel = "high",
        )
        assertEquals("Fill saved password · 127.0.0.1:59149", CompanionUiMapper.humanizeTicketTitle(blindFill))
    }

    @Test
    fun groupReceiptsByDayAndFilterWorkPredictably() {
        val now = Instant.parse("2026-12-22T12:00:00Z").toEpochMilli()
        val todayTicket = HandoffTicketItem(
            id = "today-1",
            kind = "blind_otp",
            agent = "claude-code",
            status = "COMPLETED",
            origin = "https://hotel.example",
            action = "blind_otp",
            summary = "Hotel 2FA",
            riskLevel = "high",
            masked = "••••••",
            createdAt = "2026-12-22T11:30:00Z",
        )
        val yesterdayTicket = todayTicket.copy(
            id = "yest-1",
            kind = "approval",
            createdAt = "2026-12-21T18:00:00Z",
        )
        val earlierTicket = todayTicket.copy(
            id = "old-1",
            kind = "takeover",
            createdAt = "2026-12-18T10:00:00Z",
        )

        val all = listOf(todayTicket, yesterdayTicket, earlierTicket)
        val groups = CompanionUiMapper.groupReceiptsByDay(all, nowMs = now, zoneId = ZoneOffset.UTC)
        assertEquals(listOf("Today", "Yesterday", "Earlier"), groups.map { it.label })
        assertEquals(1, groups[0].items.size)
        assertEquals(1, groups[1].items.size)
        assertEquals(1, groups[2].items.size)

        assertEquals(1, CompanionUiMapper.filterReceipts(all, ActivityFilter.OTP).size)
        assertEquals(1, CompanionUiMapper.filterReceipts(all, ActivityFilter.APPROVALS).size)
        assertEquals(1, CompanionUiMapper.filterReceipts(all, ActivityFilter.TAKEOVER).size)
        assertEquals(3, CompanionUiMapper.filterReceipts(all, ActivityFilter.ALL).size)
    }

    @Test
    fun companionConfigDefaultsBiometricCriticalToFalse() {
        val cfg = CompanionConfig(
            hubUrl = "https://hub.example.ts.net",
            pairToken = "token123",
            allowedOrigin = "",
            relayEnabled = true,
        )
        assertFalse(cfg.biometricCritical)
    }
}
