import CryptoKit
import XCTest
@testable import OpenTiaraCore

final class OpenTiaraCoreTests: XCTestCase {
    func testTransportGuardAllowsHttpsLoopbackAndTailscaleAndRejectsInsecureRemote() throws {
        XCTAssertNoThrow(try TransportGuard.validateHubURL("https://hub.example.trycloudflare.com"))
        XCTAssertNoThrow(try TransportGuard.validateHubURL("http://127.0.0.1:7742"))
        XCTAssertNoThrow(try TransportGuard.validateHubURL("http://localhost:7742"))
        XCTAssertNoThrow(try TransportGuard.validateHubURL("http://100.64.10.2:7742"))

        XCTAssertThrowsError(try TransportGuard.validateHubURL("http://192.168.1.50:7742")) { err in
            XCTAssertEqual(err as? TransportGuardError, .insecureRemoteHTTP("192.168.1.50"))
        }
        XCTAssertThrowsError(try TransportGuard.validateHubURL("http://evil.example.com")) { err in
            XCTAssertEqual(err as? TransportGuardError, .insecureRemoteHTTP("evil.example.com"))
        }
        XCTAssertThrowsError(try TransportGuard.validateHubURL("https://user:pass@hub.example.com")) { err in
            XCTAssertEqual(err as? TransportGuardError, .embeddedCredentials)
        }
    }

    func testBlindOtpFilterDropsIdleAndUnrelatedAndStripsPii() {
        let active = [
            ActiveOtpChallenge(
                runId: "run-1",
                origin: "https://booking.kyotogrand.example",
                serviceHint: "Kyoto Grand Hotel"
            )
        ]

        // 1. Idle (no active challenges) -> dropped on-device
        XCTAssertNil(
            BlindOtpFilter.matchAndStripPii(
                rawMessage: "Kyoto Grand Hotel verification code: 492817",
                activeChallenges: []
            )
        )

        // 2. Unrelated personal bank SMS -> dropped on-device
        XCTAssertNil(
            BlindOtpFilter.matchAndStripPii(
                rawMessage: "[KB Bank] Account 110-442-99182 balance $42,500 code 881234",
                activeChallenges: active
            )
        )

        // 3. Matched English & Korean SMS -> PII stripped, zero digits in description/debugDescription
        let matched = BlindOtpFilter.matchAndStripPii(
            rawMessage: "[Kyoto Grand Hotel] Dear Jin, card ending 4421, 인증번호 492817 입니다. 잔액 1,200,000원",
            activeChallenges: active,
            source: "ios_shortcut"
        )
        XCTAssertNotNil(matched)
        XCTAssertEqual(matched?.origin, "https://booking.kyotogrand.example")
        XCTAssertEqual(matched?.message, "Verification code: 492817")
        XCTAssertFalse(matched!.message.contains("Jin"))
        XCTAssertFalse(matched!.message.contains("4421"))
        XCTAssertFalse(matched!.message.contains("1,200,000"))
        XCTAssertFalse(matched!.description.contains("492817"))
        XCTAssertFalse(matched!.debugDescription.contains("492817"))
    }

    func testTiaraE2eCryptoRoundTripAndTamperedAadRejection() throws {
        let hubPriv = P256.KeyAgreement.PrivateKey()
        let hubPubRaw = hubPriv.publicKey.x963Representation
        let keyId = TiaraE2eCrypto.computeKeyId(uncompressedPubKey: hubPubRaw)
        let hubPubInfo = HubPublicKeyInfo(keyId: keyId, pub: Base64Url.encode(hubPubRaw))

        let secretJson = Data("{\"origin\":\"https://booking.example.com\",\"message\":\"Verification code: 849201\"}".utf8)
        let env = try TiaraE2eCrypto.encrypt(
            plaintextJSON: secretJson,
            method: "POST",
            pathname: "/api/otp/webhook",
            hubPubKey: hubPubInfo,
            timestampMs: 1_760_000_000_000
        )

        // Ciphertext must not contain plaintext OTP
        XCTAssertFalse(env.ct.contains("849201"))

        let decrypted = try TiaraE2eCrypto.decrypt(
            envelope: env,
            method: "POST",
            pathname: "/api/otp/webhook",
            privateKey: hubPriv,
            keyId: keyId
        )
        XCTAssertEqual(decrypted, secretJson)

        // Tampered pathname (AAD mismatch) must fail decryption
        XCTAssertThrowsError(
            try TiaraE2eCrypto.decrypt(
                envelope: env,
                method: "POST",
                pathname: "/api/other/route",
                privateKey: hubPriv,
                keyId: keyId
            )
        ) { err in
            XCTAssertEqual(err as? TiaraCryptoError, .decryptionFailed)
        }
    }

    func testHhpApproveV1SigningAndPairingConfigRedaction() throws {
        let key = P256.Signing.PrivateKey()
        let sig = try TiaraApprovalSigner.signApproval(
            privateKey: key,
            ticketId: "tkt-101",
            origin: "https://bank.example.com",
            action: "confirm_booking",
            riskLevel: "critical",
            approvalNonce: "nonce-abc-123"
        )
        XCTAssertTrue(
            TiaraApprovalSigner.verifyApproval(
                publicKey: key.publicKey,
                signatureBase64Url: sig,
                ticketId: "tkt-101",
                origin: "https://bank.example.com",
                action: "confirm_booking",
                riskLevel: "critical",
                approvalNonce: "nonce-abc-123"
            )
        )
        XCTAssertFalse(
            TiaraApprovalSigner.verifyApproval(
                publicKey: key.publicKey,
                signatureBase64Url: sig,
                ticketId: "tkt-101",
                origin: "https://bank.example.com",
                action: "wire_funds",
                riskLevel: "critical",
                approvalNonce: "nonce-abc-123"
            )
        )

        let cfg = try PairingConfig(hubURLString: "https://hub.example.trycloudflare.com", token: "SUPER_SECRET_TOKEN_99")
        XCTAssertFalse(cfg.description.contains("SUPER_SECRET_TOKEN_99"))
        XCTAssertFalse(cfg.debugDescription.contains("SUPER_SECRET_TOKEN_99"))
    }
}
