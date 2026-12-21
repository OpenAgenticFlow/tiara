package dev.opentiara.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class OtpExtractorTest {
    @Test
    fun extractsEnglishAndKoreanOtpCodesDeterministically() {
        assertEquals("492817", OtpExtractor.extract("Your Kyoto Grand Hotel verification code is 492817"))
        assertEquals("629418", OtpExtractor.extract("[Kyoto Hotel] 인증번호 629418 를 입력해주세요."))
        assertEquals("1234", OtpExtractor.extract("PIN: 1234"))
        assertEquals("731904", OtpExtractor.extract("Login token 731904 valid 3m"))
        assertNull(OtpExtractor.extract("Thank you for your reservation!"))
    }

    @Test
    fun allowsHttpsAndLoopbackHttpAndRejectsNonLoopbackHttpIncludingTailscaleCleartext() {
        assertEquals(
            "https://demo-tunnel.trycloudflare.com",
            OtpExtractor.validateHubUrl("https://demo-tunnel.trycloudflare.com/"),
        )
        assertEquals(
            "https://macbook.tailnet-abc.ts.net",
            OtpExtractor.validateHubUrl("https://macbook.tailnet-abc.ts.net/"),
        )
        assertEquals(
            "http://127.0.0.1:7742",
            OtpExtractor.validateHubUrl("http://127.0.0.1:7742"),
        )
        assertEquals(
            "http://localhost:7742",
            OtpExtractor.validateHubUrl("http://localhost:7742/"),
        )
        assertEquals(
            "http://[::1]:7742",
            OtpExtractor.validateHubUrl("http://[::1]:7742"),
        )

        assertThrows(SecurityException::class.java) {
            OtpExtractor.validateHubUrl("http://100.101.202.5:7742")
        }
        assertThrows(SecurityException::class.java) {
            OtpExtractor.validateHubUrl("http://evil.example.com:7742")
        }
    }

    @Test
    fun dynamicallyMatchesActiveChallengesAndBlocksUnrelatedPersonalSms() {
        val hotelChallenge = ActiveOtpChallenge(
            runId = "run-hotel",
            allowedOrigin = "http://127.0.0.1:7743",
            serviceHint = "Kyoto Grand Hotel 2FA",
        )
        val githubChallenge = ActiveOtpChallenge(
            runId = "run-github",
            allowedOrigin = "https://github.com",
            serviceHint = "GitHub Login",
        )
        val bareSandbox = ActiveOtpChallenge(
            runId = "run-sandbox",
            allowedOrigin = "http://127.0.0.1:7743",
            serviceHint = "",
        )

        // 1. Empty challenges -> never relay
        assertNull(OtpExtractor.matchActiveChallenge("[Kyoto Grand Hotel] 인증번호 629418", emptyList()))

        // 2. Matches active serviceHint dynamically without hardcoded allowedOrigin
        assertEquals(
            "run-hotel",
            OtpExtractor.matchActiveChallenge(
                "[Kyoto Grand Hotel] 홍길동님 인증번호 629418",
                listOf(hotelChallenge),
            )?.runId,
        )

        // 3. Blocks unrelated personal bank SMS while Hotel challenge is active
        assertNull(
            OtpExtractor.matchActiveChallenge(
                "Shinhan Bank alert code 999888",
                listOf(hotelChallenge),
            ),
        )

        // 4. Disambiguates among multiple active challenges & fails closed on ambiguity
        assertEquals(
            "run-github",
            OtpExtractor.matchActiveChallenge(
                "Your GitHub verification code is 492817",
                listOf(hotelChallenge, githubChallenge),
            )?.runId,
        )
        assertNull(
            OtpExtractor.matchActiveChallenge(
                "Kyoto GitHub code 492817",
                listOf(hotelChallenge, githubChallenge),
            ),
        )

        // 5. Optional CSV origin allowlist filters eligible challenges
        assertNull(
            OtpExtractor.matchActiveChallenge(
                "Your GitHub verification code is 492817",
                listOf(githubChallenge),
                originFilterCsv = "https://booking.example.com, https://portal.example.com",
            ),
        )
        assertEquals(
            "run-github",
            OtpExtractor.matchActiveChallenge(
                "Your GitHub verification code is 492817",
                listOf(githubChallenge),
                originFilterCsv = "https://booking.example.com, https://github.com",
            )?.runId,
        )

        // 6. Bare loopback sandbox with empty serviceHint matches when unique
        assertEquals(
            "run-sandbox",
            OtpExtractor.matchActiveChallenge("Verification code 123456", listOf(bareSandbox))?.runId,
        )
    }
}
