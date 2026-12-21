package dev.opentiara.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
    fun allowsHttpsLoopbackAndTailscaleHubUrlsAndRejectsPublicHttp() {
        assertEquals(
            "https://demo-tunnel.trycloudflare.com",
            OtpExtractor.validateHubUrl("https://demo-tunnel.trycloudflare.com/"),
        )
        assertEquals(
            "http://127.0.0.1:7742",
            OtpExtractor.validateHubUrl("http://127.0.0.1:7742"),
        )
        assertEquals(
            "http://100.101.202.5:7742",
            OtpExtractor.validateHubUrl("http://100.101.202.5:7742"),
        )

        var blocked = false
        try {
            OtpExtractor.validateHubUrl("http://evil.example.com:7742")
        } catch (_: SecurityException) {
            blocked = true
        }
        assertEquals(true, blocked)
    }
}
