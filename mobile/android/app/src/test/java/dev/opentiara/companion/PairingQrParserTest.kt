package dev.opentiara.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingQrParserTest {
    @Test
    fun parsesHttpsAndLoopbackTerminalQrUrls() {
        val httpsResult = PairingQrParser.parse("https://demo-tunnel.trycloudflare.com/?pair=tok_abc_123")
        assertTrue(httpsResult is QrParseResult.Success)
        val httpsPayload = (httpsResult as QrParseResult.Success).payload
        assertEquals("https://demo-tunnel.trycloudflare.com", httpsPayload.hubUrl)
        assertEquals("tok_abc_123", httpsPayload.pairToken)
        assertNull(httpsPayload.allowedOrigin)

        val loopbackResult = PairingQrParser.parse("http://127.0.0.1:7742/?pair=loop_tok_999&origin=https%3A%2F%2Fhotel.example.com")
        assertTrue(loopbackResult is QrParseResult.Success)
        val loopbackPayload = (loopbackResult as QrParseResult.Success).payload
        assertEquals("http://127.0.0.1:7742", loopbackPayload.hubUrl)
        assertEquals("loop_tok_999", loopbackPayload.pairToken)
        assertEquals("https://hotel.example.com", loopbackPayload.allowedOrigin)
    }

    @Test
    fun parsesCustomOpenTiaraScheme() {
        val result = PairingQrParser.parse(
            "opentiara://pair?hub=https%3A%2F%2Fmacbook.tailnet-abc.ts.net%3A8443%2F&token=secret_xyz&origin=https%3A%2F%2Fbank.example.com",
        )
        assertTrue(result is QrParseResult.Success)
        val payload = (result as QrParseResult.Success).payload
        assertEquals("https://macbook.tailnet-abc.ts.net:8443", payload.hubUrl)
        assertEquals("secret_xyz", payload.pairToken)
        assertEquals("https://bank.example.com", payload.allowedOrigin)
    }

    @Test
    fun returnsStructuredErrorCodesForInvalidMissingTokenAndInsecureUrls() {
        val empty = PairingQrParser.parse("   ")
        assertEquals(QrErrorCode.INVALID_QR_FORMAT, (empty as QrParseResult.Failure).code)

        val randomText = PairingQrParser.parse("WIFI:S:Guest;T:WPA;P:pass;;")
        assertEquals(QrErrorCode.INVALID_QR_FORMAT, (randomText as QrParseResult.Failure).code)

        val missingToken = PairingQrParser.parse("https://demo-tunnel.trycloudflare.com/")
        assertEquals(QrErrorCode.MISSING_PAIR_TOKEN, (missingToken as QrParseResult.Failure).code)

        val customMissingToken = PairingQrParser.parse("opentiara://pair?hub=https%3A%2F%2Fhub.example.ts.net")
        assertEquals(QrErrorCode.MISSING_PAIR_TOKEN, (customMissingToken as QrParseResult.Failure).code)

        val insecureTailscale = PairingQrParser.parse("http://100.101.202.5:7742/?pair=tok_123")
        assertEquals(QrErrorCode.INSECURE_HUB_URL, (insecureTailscale as QrParseResult.Failure).code)

        val insecureCustom = PairingQrParser.parse("opentiara://pair?hub=http%3A%2F%2Fevil.example.com%3A7742&token=tok_123")
        assertEquals(QrErrorCode.INSECURE_HUB_URL, (insecureCustom as QrParseResult.Failure).code)
    }
}
