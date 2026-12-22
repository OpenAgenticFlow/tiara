import CryptoKit
import Foundation

public enum TiaraCryptoError: Error, Equatable {
    case invalidBase64Url
    case invalidPublicKey
    case invalidEnvelope
    case keyMismatch
    case decryptionFailed
}

public struct HubPublicKeyInfo: Codable, Equatable, Sendable {
    public let `protocol`: String
    public let curve: String
    public let keyId: String
    public let pub: String

    public init(protocol proto: String = "tiara-e2e-v1", curve: String = "P-256", keyId: String, pub: String) {
        self.`protocol` = proto
        self.curve = curve
        self.keyId = keyId
        self.pub = pub
    }
}

public struct E2eEnvelope: Codable, Equatable, Sendable {
    public let v: String
    public let keyId: String
    public let epk: String
    public let salt: String
    public let iv: String
    public let ts: Int64
    public let ct: String
    public let tag: String

    public init(v: String, keyId: String, epk: String, salt: String, iv: String, ts: Int64, ct: String, tag: String) {
        self.v = v
        self.keyId = keyId
        self.epk = epk
        self.salt = salt
        self.iv = iv
        self.ts = ts
        self.ct = ct
        self.tag = tag
    }
}

public enum Base64Url {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ raw: String) throws -> Data {
        var b64 = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64 += String(repeating: "=", count: 4 - rem)
        }
        guard let data = Data(base64Encoded: b64) else {
            throw TiaraCryptoError.invalidBase64Url
        }
        return data
    }
}

/// Application-layer `tiara-e2e-v1` implementation (spec/HHP-1.0.md Section 5):
/// Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with context-bound AAD.
public enum TiaraE2eCrypto {
    public static let protocolVersion = "tiara-e2e-v1"
    public static let contentType = "application/vnd.opentiara.e2e+json"

    public static func computeKeyId(uncompressedPubKey: Data) -> String {
        let digest = SHA256.hash(data: uncompressedPubKey)
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public static func buildAad(method: String, pathname: String, ts: Int64, keyId: String) -> Data {
        let aad = "\(protocolVersion)|\(method.uppercased())|\(pathname)|\(ts)|\(keyId)"
        return Data(aad.utf8)
    }

    public static func encrypt(
        plaintextJSON: Data,
        method: String,
        pathname: String,
        hubPubKey: HubPublicKeyInfo,
        timestampMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) throws -> E2eEnvelope {
        let hubPubRaw = try Base64Url.decode(hubPubKey.pub)
        guard hubPubRaw.count == 65, hubPubRaw.first == 0x04 else {
            throw TiaraCryptoError.invalidPublicKey
        }
        let remoteKey = try P256.KeyAgreement.PublicKey(x963Representation: hubPubRaw)

        let ephPrivate = P256.KeyAgreement.PrivateKey()
        let ephPubRaw = ephPrivate.publicKey.x963Representation
        let shared = try ephPrivate.sharedSecretFromKeyAgreement(with: remoteKey)

        var saltBytes = [UInt8](repeating: 0, count: 16)
        var ivBytes = [UInt8](repeating: 0, count: 12)
        for i in saltBytes.indices { saltBytes[i] = UInt8.random(in: 0...255) }
        for i in ivBytes.indices { ivBytes[i] = UInt8.random(in: 0...255) }
        let salt = Data(saltBytes)
        let iv = Data(ivBytes)

        let info = Data("\(protocolVersion):aes-256-gcm:\(hubPubKey.keyId)".utf8)
        let symKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: 32
        )
        let nonce = try AES.GCM.Nonce(data: iv)
        let aad = buildAad(method: method, pathname: pathname, ts: timestampMs, keyId: hubPubKey.keyId)
        let sealed = try AES.GCM.seal(plaintextJSON, using: symKey, nonce: nonce, authenticating: aad)

        return E2eEnvelope(
            v: protocolVersion,
            keyId: hubPubKey.keyId,
            epk: Base64Url.encode(ephPubRaw),
            salt: Base64Url.encode(salt),
            iv: Base64Url.encode(iv),
            ts: timestampMs,
            ct: Base64Url.encode(sealed.ciphertext),
            tag: Base64Url.encode(sealed.tag)
        )
    }

    public static func decrypt(
        envelope: E2eEnvelope,
        method: String,
        pathname: String,
        privateKey: P256.KeyAgreement.PrivateKey,
        keyId: String
    ) throws -> Data {
        guard envelope.v == protocolVersion else {
            throw TiaraCryptoError.invalidEnvelope
        }
        guard envelope.keyId == keyId else {
            throw TiaraCryptoError.keyMismatch
        }
        let epkRaw = try Base64Url.decode(envelope.epk)
        let salt = try Base64Url.decode(envelope.salt)
        let iv = try Base64Url.decode(envelope.iv)
        let ct = try Base64Url.decode(envelope.ct)
        let tag = try Base64Url.decode(envelope.tag)

        let remoteKey = try P256.KeyAgreement.PublicKey(x963Representation: epkRaw)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: remoteKey)
        let info = Data("\(protocolVersion):aes-256-gcm:\(keyId)".utf8)
        let symKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: 32
        )
        let nonce = try AES.GCM.Nonce(data: iv)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        let aad = buildAad(method: method, pathname: pathname, ts: envelope.ts, keyId: keyId)
        do {
            return try AES.GCM.open(box, using: symKey, authenticating: aad)
        } catch {
            throw TiaraCryptoError.decryptionFailed
        }
    }
}

/// Hardware/Device ECDSA P-256 approval signer conforming to `HHP-APPROVE-V1`.
public enum TiaraApprovalSigner {
    public static func canonicalPayload(
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String
    ) -> String {
        ["HHP-APPROVE-V1", ticketId, origin, action, riskLevel, approvalNonce].joined(separator: "\n")
    }

    public static func signApproval(
        privateKey: P256.Signing.PrivateKey,
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String
    ) throws -> String {
        let payload = canonicalPayload(
            ticketId: ticketId,
            origin: origin,
            action: action,
            riskLevel: riskLevel,
            approvalNonce: approvalNonce
        )
        let signature = try privateKey.signature(for: Data(payload.utf8))
        return Base64Url.encode(signature.derRepresentation)
    }

    public static func verifyApproval(
        publicKey: P256.Signing.PublicKey,
        signatureBase64Url: String,
        ticketId: String,
        origin: String,
        action: String,
        riskLevel: String,
        approvalNonce: String
    ) -> Bool {
        guard let der = try? Base64Url.decode(signatureBase64Url),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: der)
        else {
            return false
        }
        let payload = canonicalPayload(
            ticketId: ticketId,
            origin: origin,
            action: action,
            riskLevel: riskLevel,
            approvalNonce: approvalNonce
        )
        return publicKey.isValidSignature(sig, for: Data(payload.utf8))
    }
}
