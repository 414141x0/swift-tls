// TLS13Types.swift — RFC 8446 cipher suites, errors, SHA-256/SHA-384 transcript,
// key schedule derivation, and AEAD record protection.

public import CryptoCore

// MARK: - TLS13Error

/// Typed error domain for RFC 8446 TLS 1.3 and HTTP/1.1 operations.
public enum TLS13Error: Error, Equatable, Hashable, Sendable {
    case invalidURL
    case connectFailed
    case ioError
    case unexpectedEOF
    case unsupportedVersion
    case unsupportedCipherSuite
    case handshakeProtocolError
    case certificateVerificationFailed
    case certificateVerifySignatureFailed
    case finishedMACMismatch
    case decryptionFailed
    case serverAlert(level: UInt8, description: UInt8)
    case httpProtocolError
    case tooManyRedirects

    /// Human-readable error identifier usable in Embedded Swift without reflection.
    public var label: String {
        switch self {
        case .invalidURL: "invalidURL"
        case .connectFailed: "connectFailed"
        case .ioError: "ioError"
        case .unexpectedEOF: "unexpectedEOF"
        case .unsupportedVersion: "unsupportedVersion"
        case .unsupportedCipherSuite: "unsupportedCipherSuite"
        case .handshakeProtocolError: "handshakeProtocolError"
        case .certificateVerificationFailed: "certificateVerificationFailed"
        case .certificateVerifySignatureFailed: "certificateVerifySignatureFailed"
        case .finishedMACMismatch: "finishedMACMismatch"
        case .decryptionFailed: "decryptionFailed"
        case .serverAlert(let l, let d): "serverAlert(\(l),\(d))"
        case .httpProtocolError: "httpProtocolError"
        case .tooManyRedirects: "tooManyRedirects"
        }
    }
}

// MARK: - Cipher Suites (RFC 8446 §B.4)

/// TLS 1.3 AEAD cipher suites supported by ``TLS13Client``.
public enum TLS13CipherSuite: UInt16, Equatable, Sendable {
    /// `TLS_AES_128_GCM_SHA256` (0x1301)
    case aes128GCMSHA256 = 0x1301
    /// `TLS_AES_256_GCM_SHA384` (0x1302)
    case aes256GCMSHA384 = 0x1302
    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
    case chacha20Poly1305SHA256 = 0x1303

    public var keyLength: Int {
        switch self {
        case .aes128GCMSHA256: 16
        case .aes256GCMSHA384: 32
        case .chacha20Poly1305SHA256: 32
        }
    }

    public var hashLength: Int {
        switch self {
        case .aes256GCMSHA384: 48
        case .aes128GCMSHA256, .chacha20Poly1305SHA256: 32
        }
    }

    public var usesSHA384: Bool { self == .aes256GCMSHA384 }
}

// MARK: - Dual-Hash Handshake Transcript (SHA-256 + SHA-384)

/// Maintains both SHA-256 and SHA-384 running transcripts until `ServerHello` selects the cipher suite.
struct TLS13Transcript: Sendable {
    private var sha256 = SHA256()
    private var sha384 = SHA384()
    var usesSHA384: Bool = false

    mutating func update(_ bytes: borrowing Span<UInt8>) {
        sha256.update(data: bytes)
        sha384.update(data: bytes)
    }

    /// Replaces the transcript with `message_hash` synthetic handshake message per RFC 8446 §4.4.1 (HelloRetryRequest).
    mutating func applyHelloRetrySyntheticHash() {
        let h256 = sha256.snapshot()
        let h384 = sha384.snapshot()

        var s256 = SHA256()
        let hdr256: InlineArray<4, UInt8> = [254, 0, 0, 32]
        s256.update(data: hdr256.span)
        s256.update(data: h256.span)
        sha256 = s256

        var s384 = SHA384()
        let hdr384: InlineArray<4, UInt8> = [254, 0, 0, 48]
        s384.update(data: hdr384.span)
        s384.update(data: h384.span)
        sha384 = s384
    }

    func currentHash() -> [UInt8] {
        var out: [UInt8] = []
        if usesSHA384 {
            sha384.snapshot().copyBytes(into: &out)
        } else {
            sha256.snapshot().copyBytes(into: &out)
        }
        return out
    }

    func emptyHash() -> [UInt8] {
        let empty: [UInt8] = []
        var out: [UInt8] = []
        if usesSHA384 {
            SHA384.hash(data: empty.span).copyBytes(into: &out)
        } else {
            SHA256.hash(data: empty.span).copyBytes(into: &out)
        }
        return out
    }
}

// MARK: - RFC 8446 §7.1 Key Schedule Helpers

enum TLS13KeySchedule {
    static func hkdfExtract(usesSHA384: Bool, salt: borrowing Span<UInt8>, ikm: borrowing Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        if usesSHA384 {
            HKDF<SHA384>.extract(inputKeyMaterial: ikm, salt: salt).copyBytes(into: &out)
        } else {
            HKDF<SHA256>.extract(inputKeyMaterial: ikm, salt: salt).copyBytes(into: &out)
        }
        return out
    }

    static func hkdfExpandLabel(
        usesSHA384: Bool,
        secret: borrowing Span<UInt8>,
        label: String,
        context: borrowing Span<UInt8>,
        length: Int
    ) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: length)
        var ms = out.mutableSpan
        if usesSHA384 {
            HKDF<SHA384>.expandLabel(secret: secret, label: label, context: context, into: &ms)
        } else {
            HKDF<SHA256>.expandLabel(secret: secret, label: label, context: context, into: &ms)
        }
        return out
    }

    static func deriveSecret(
        usesSHA384: Bool,
        secret: borrowing Span<UInt8>,
        label: String,
        transcriptHash: borrowing Span<UInt8>
    ) -> [UInt8] {
        hkdfExpandLabel(
            usesSHA384: usesSHA384,
            secret: secret,
            label: label,
            context: transcriptHash,
            length: usesSHA384 ? 48 : 32
        )
    }

    static func hmac(usesSHA384: Bool, key: borrowing Span<UInt8>, data: borrowing Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        if usesSHA384 {
            HMAC<SHA384>.authenticationCode(for: data, using: key).copyBytes(into: &out)
        } else {
            HMAC<SHA256>.authenticationCode(for: data, using: key).copyBytes(into: &out)
        }
        return out
    }
}

// MARK: - RFC 8446 §5.2–5.3 Encrypted Record Traffic State

struct TLS13TrafficState: ~Copyable {
    let suite: TLS13CipherSuite
    var trafficSecret: [UInt8]
    var key: [UInt8]
    var iv: InlineArray<12, UInt8>
    var sequenceNumber: UInt64 = 0

    init(suite: TLS13CipherSuite, secret: [UInt8]) {
        self.suite = suite
        self.trafficSecret = secret
        let empty: [UInt8] = []
        self.key = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret.span,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        let ivBytes = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret.span,
            label: "iv",
            context: empty.span,
            length: 12
        )
        var ivArr = InlineArray<12, UInt8>(repeating: 0)
        for i in 0..<12 { ivArr[i] = ivBytes[i] }
        self.iv = ivArr
    }

    /// Rekeys traffic keys in place per RFC 8446 §7.2 (`KeyUpdate`).
    mutating func updateKeys() {
        let empty: [UInt8] = []
        let nextSecret = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: trafficSecret.span,
            label: "traffic upd",
            context: empty.span,
            length: suite.hashLength
        )
        trafficSecret = nextSecret
        key = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: nextSecret.span,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        let ivBytes = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: nextSecret.span,
            label: "iv",
            context: empty.span,
            length: 12
        )
        for i in 0..<12 { iv[i] = ivBytes[i] }
        sequenceNumber = 0
    }

    private func computeNonce(seq: UInt64) -> InlineArray<12, UInt8> {
        var nonce = iv
        for i in 0..<8 {
            nonce[4 &+ i] ^= UInt8(truncatingIfNeeded: seq &>> UInt64(56 &- i &* 8))
        }
        return nonce
    }

    /// Encrypts an inner TLS plaintext + contentType into a full 5-byte-framed `TLSCiphertext` record.
    mutating func sealRecord(contentType: UInt8, plaintext: borrowing Span<UInt8>) throws(TLS13Error) -> [UInt8] {
        var inner = [UInt8](capacity: plaintext.count &+ 1) { out in
            for i in 0..<plaintext.count { out.append(plaintext[i]) }
            out.append(contentType)
        }
        let ctLen = inner.count &+ 16
        let aad: InlineArray<5, UInt8> = [
            0x17, 0x03, 0x03,
            UInt8((ctLen >> 8) & 0xFF),
            UInt8(ctLen & 0xFF),
        ]
        let nonce = computeNonce(seq: sequenceNumber)
        sequenceNumber &+= 1

        let ct: [UInt8]
        let tag: InlineArray<16, UInt8>
        do {
            switch suite {
            case .chacha20Poly1305SHA256:
                (ct, tag) = try ChaCha20Poly1305.seal(plaintext: inner.span, using: key.span, nonce: nonce.span, authenticating: aad.span)
            case .aes128GCMSHA256, .aes256GCMSHA384:
                (ct, tag) = try AESGCM.seal(plaintext: inner.span, using: key.span, nonce: nonce.span, authenticating: aad.span)
            }
        } catch {
            throw .decryptionFailed
        }
        var ims = inner.mutableSpan
        secureZero(&ims)

        let record = [UInt8](capacity: 5 &+ ct.count &+ 16) { out in
            for i in 0..<5 { out.append(aad[i]) }
            for i in 0..<ct.count { out.append(ct[i]) }
            for i in 0..<16 { out.append(tag[i]) }
        }
        return record
    }

    /// Decrypts a `TLSCiphertext` payload (header `aad5` + body) and strips trailing RFC 8446 §5.4 zero padding.
    mutating func openRecord(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLS13Error) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard payload.count >= 17 else { throw .decryptionFailed }
        let ctLen = payload.count &- 16
        let ctSpan = payload.extracting(0..<ctLen)
        let tagSpan = payload.extracting(ctLen..<payload.count)
        let nonce = computeNonce(seq: sequenceNumber)
        sequenceNumber &+= 1

        var inner: [UInt8]
        do {
            switch suite {
            case .chacha20Poly1305SHA256:
                inner = try ChaCha20Poly1305.open(ciphertext: ctSpan, tag: tagSpan, using: key.span, nonce: nonce.span, authenticating: aad5)
            case .aes128GCMSHA256, .aes256GCMSHA384:
                inner = try AESGCM.open(ciphertext: ctSpan, tag: tagSpan, using: key.span, nonce: nonce.span, authenticating: aad5)
            }
        } catch {
            throw .decryptionFailed
        }

        // Strip trailing zero padding bytes to locate the real inner content type
        var end = inner.count
        while end > 0 && inner[end &- 1] == 0 { end &-= 1 }
        guard end > 0 else { throw .decryptionFailed }
        let contentType = inner[end &- 1]
        inner.removeLast(inner.count &- (end &- 1))
        return (contentType, inner)
    }

    mutating func wipe() {
        var kms = key.mutableSpan
        secureZero(&kms)
        var sms = trafficSecret.mutableSpan
        secureZero(&sms)
        var ims = iv.mutableSpan
        secureZero(&ims)
    }
}
