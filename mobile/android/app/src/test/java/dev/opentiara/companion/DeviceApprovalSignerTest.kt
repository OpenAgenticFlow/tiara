package dev.opentiara.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

class DeviceApprovalSignerTest {

    @Test
    fun canonicalPayloadAndEcdsaP256DerSignatureVerifyAndRejectTampering() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val keyId = ApprovalSigningPayload.computeKeyId(spki)
        assertEquals(16, keyId.length)

        val payload = ApprovalSigningPayload.build(
            ticketId = "ticket-123",
            origin = "https://bank.example.com",
            action = "confirm_booking",
            riskLevel = "critical",
            approvalNonce = "nonce-abc-123",
        )
        assertTrue(String(payload, Charsets.UTF_8).startsWith("HHP-APPROVE-V1\nticket-123\n"))

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(payload)
        val sigDer = signer.sign()
        val sigB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sigDer)

        // Verify round-trip via SPKI decoded public key
        val pubDecoded = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pubDecoded)
        verifier.update(payload)
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode(sigB64)))

        // Tampered action MUST fail verification
        val tampered = ApprovalSigningPayload.build(
            ticketId = "ticket-123",
            origin = "https://bank.example.com",
            action = "wire_transfer_99999",
            riskLevel = "critical",
            approvalNonce = "nonce-abc-123",
        )
        val v2 = Signature.getInstance("SHA256withECDSA")
        v2.initVerify(pubDecoded)
        v2.update(tampered)
        assertFalse(v2.verify(sigDer))
    }
}
