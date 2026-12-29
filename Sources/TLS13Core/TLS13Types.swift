// TLS13Types.swift — Pure sans-I/O RFC 8446 TLS 1.3 types, configuration, state events,
// dual-hash handshake transcript, key schedule, and AEAD record protection.
// Depends strictly on `CryptoCore` and `CryptoX509` (zero sockets, zero file I/O, zero unsafe).

public import CryptoCore
public import CryptoX509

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
    case sequenceNumberOverflow
    case recordTooLarge
    case invalidState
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
        case .sequenceNumberOverflow: "sequenceNumberOverflow"
        case .recordTooLarge: "recordTooLarge"
        case .invalidState: "invalidState"
        case .serverAlert(let l, let d): "serverAlert(\(l),\(d))"
        case .httpProtocolError: "httpProtocolError"
        case .tooManyRedirects: "tooManyRedirects"
        }
    }
}

// MARK: - Cipher Suites & Named Groups (RFC 8446 §B.4 / §4.2.7)

/// TLS 1.3 AEAD cipher suites supported by ``TLSClientSession``.
public enum TLS13CipherSuite: UInt16, Equatable, Hashable, Sendable {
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

/// Elliptic-curve Diffie-Hellman named groups supported by ``TLSClientSession``.
public enum TLSKeyExchangeGroup: UInt16, Equatable, Hashable, Sendable {
    case x25519 = 0x001D
    case secp256r1 = 0x0017
    case secp384r1 = 0x0018
}

// MARK: - Declarative Session Configuration & Negotiated Metadata

/// Declarative configuration for a sans-I/O ``TLSClientSession``.
public struct TLSConfiguration: Sendable {
    /// Server Name Indication (SNI) hostname.
    public var hostname: String
    /// Ordered Application-Layer Protocol Negotiation (ALPN) identifiers offered in `ClientHello`.
    public var alpnProtocols: [String]
    /// Root CA trust anchor bundle used to validate the peer's certificate chain.
    public var trustStore: X509TrustStore
    /// Declarative certificate validation policy (hostname, validity epoch, CA constraints, SPKI pins).
    public var trustPolicy: CertificateTrustPolicy
    /// Ordered TLS 1.3 cipher suite preference list offered in `ClientHello`.
    public var cipherSuites: [TLS13CipherSuite]
    /// Whether to emit an RFC 8446 Appendix D.4 middlebox-compatibility `ChangeCipherSpec` record before `Finished`.
    public var sendMiddleboxCCS: Bool

    public init(
        hostname: String,
        trustStore: X509TrustStore,
        trustPolicy: CertificateTrustPolicy? = nil,
        alpnProtocols: [String] = ["http/1.1"],
        cipherSuites: [TLS13CipherSuite] = [.chacha20Poly1305SHA256, .aes128GCMSHA256, .aes256GCMSHA384],
        sendMiddleboxCCS: Bool = true
    ) {
        self.hostname = hostname
        self.trustStore = trustStore
        self.trustPolicy = trustPolicy ?? .tlsServer(hostname: hostname)
        self.alpnProtocols = alpnProtocols
        self.cipherSuites = cipherSuites.isEmpty ? [.chacha20Poly1305SHA256, .aes128GCMSHA256, .aes256GCMSHA384] : cipherSuites
        self.sendMiddleboxCCS = sendMiddleboxCCS
    }
}

/// Negotiated session parameters available once ``TLSClientSession`` reaches ``TLSHandshakeState/connected``.
public struct TLSConnectionInfo: Equatable, Sendable {
    public let cipherSuite: TLS13CipherSuite
    public let hostname: String
    public let alpnProtocol: String?
    public let keyExchangeGroup: TLSKeyExchangeGroup
    public let peerCertificateCount: Int

    public init(
        cipherSuite: TLS13CipherSuite,
        hostname: String,
        alpnProtocol: String?,
        keyExchangeGroup: TLSKeyExchangeGroup,
        peerCertificateCount: Int
    ) {
        self.cipherSuite = cipherSuite
        self.hostname = hostname
        self.alpnProtocol = alpnProtocol
        self.keyExchangeGroup = keyExchangeGroup
        self.peerCertificateCount = peerCertificateCount
    }
}

/// Protocol state of a ``TLSClientSession``.
public enum TLSHandshakeState: UInt8, Equatable, Sendable {
    case awaitingServerHello = 0
    case awaitingHelloRetryServerHello = 1
    case awaitingEncryptedExtensions = 2
    case awaitingCertificate = 3
    case awaitingCertificateVerify = 4
    case awaitingServerFinished = 5
    case connected = 6
    case closed = 7
    case failed = 8
}

/// Event emitted by ``TLSClientSession/step()`` as inbound wire bytes are processed.
public enum TLSInboundEvent: Sendable {
    /// Additional inbound bytes from the transport are required before the next record can be processed.
    case needMoreData
    /// Handshake progressed (the caller should flush any newly queued outbound bytes).
    case handshakeProgress
    /// The TLS 1.3 handshake completed; client `Finished` is queued in the outbound buffer.
    case handshakeComplete(TLSConnectionInfo)
    /// Decrypted application-layer payload bytes.
    case applicationData([UInt8])
    /// Peer sent an authenticated `close_notify` alert.
    case closeNotify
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

// MARK: - RFC 8446 §7.1 Key Schedule Helpers (Zeroizing SymmetricKey Outputs)

enum TLS13KeySchedule {
    static func hkdfExtract(usesSHA384: Bool, salt: borrowing Span<UInt8>, ikm: borrowing Span<UInt8>) -> SymmetricKey {
        if usesSHA384 {
            let d = HKDF<SHA384>.extract(inputKeyMaterial: ikm, salt: salt)
            return SymmetricKey(data: d.span)
        } else {
            let d = HKDF<SHA256>.extract(inputKeyMaterial: ikm, salt: salt)
            return SymmetricKey(data: d.span)
        }
    }

    static func hkdfExpandLabel(
        usesSHA384: Bool,
        secret: borrowing SymmetricKey,
        label: String,
        context: borrowing Span<UInt8>,
        length: Int
    ) -> SymmetricKey {
        var out = SymmetricKey(zeroByteCount: length)
        let secSpan = secret.span
        out.withMutableSpan { ms in
            if usesSHA384 {
                HKDF<SHA384>.expandLabel(secret: secSpan, label: label, context: context, into: &ms)
            } else {
                HKDF<SHA256>.expandLabel(secret: secSpan, label: label, context: context, into: &ms)
            }
        }
        return out
    }

    static func deriveSecret(
        usesSHA384: Bool,
        secret: borrowing SymmetricKey,
        label: String,
        transcriptHash: borrowing Span<UInt8>
    ) -> SymmetricKey {
        hkdfExpandLabel(
            usesSHA384: usesSHA384,
            secret: secret,
            label: label,
            context: transcriptHash,
            length: usesSHA384 ? 48 : 32
        )
    }

    static func hmac(usesSHA384: Bool, key: borrowing SymmetricKey, data: borrowing Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        if usesSHA384 {
            HMAC<SHA384>.authenticationCode(for: data, using: key.span).copyBytes(into: &out)
        } else {
            HMAC<SHA256>.authenticationCode(for: data, using: key.span).copyBytes(into: &out)
        }
        return out
    }
}

// MARK: - RFC 8446 §5.2–5.3 Encrypted Record Traffic State

/// Single-owner AEAD traffic key/IV state with automatic `memset_s` zeroization via ``SymmetricKey``
/// and strict RFC 8446 §5.2 record-length & §5.3 sequence-number overflow enforcement.
struct TLS13TrafficState: ~Copyable {
    static let maxPlaintextLength = 16384
    static let maxInnerPlaintextLength = 16384 + 256
    static let maxCiphertextPayloadLength = 16384 + 256 + 16

    let suite: TLS13CipherSuite
    var trafficSecret: SymmetricKey
    var key: SymmetricKey
    var iv: SymmetricKey
    var sequenceNumber: UInt64 = 0

    init(suite: TLS13CipherSuite, secret: consuming SymmetricKey) {
        self.suite = suite
        let empty = InlineArray<0, UInt8>(repeating: 0)
        self.key = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        self.iv = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret,
            label: "iv",
            context: empty.span,
            length: 12
        )
        self.trafficSecret = secret
    }

    /// Rekeys traffic keys in place per RFC 8446 §7.2 (`KeyUpdate`).
    mutating func updateKeys() {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        let nextSecret = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: trafficSecret,
            label: "traffic upd",
            context: empty.span,
            length: suite.hashLength
        )
        key = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: nextSecret,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        iv = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: nextSecret,
            label: "iv",
            context: empty.span,
            length: 12
        )
        trafficSecret = nextSecret
        sequenceNumber = 0
    }

    private func computeNonce(seq: UInt64) -> InlineArray<12, UInt8> {
        var nonce = InlineArray<12, UInt8>(repeating: 0)
        let ivSpan = iv.span
        for i in 0..<12 { nonce[i] = ivSpan[i] }
        for i in 0..<8 {
            nonce[4 &+ i] ^= UInt8(truncatingIfNeeded: seq &>> UInt64(56 &- i &* 8))
        }
        return nonce
    }

    /// Encrypts an inner TLS plaintext + contentType into a full 5-byte-framed `TLSCiphertext` record.
    mutating func sealRecord(contentType: UInt8, plaintext: borrowing Span<UInt8>) throws(TLS13Error) -> [UInt8] {
        guard plaintext.count <= Self.maxPlaintextLength else { throw .recordTooLarge }
        guard sequenceNumber < UInt64.max else { throw .sequenceNumberOverflow }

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
            var ims = inner.mutableSpan
            secureZero(&ims)
            throw .decryptionFailed
        }
        var ims = inner.mutableSpan
        secureZero(&ims)

        return [UInt8](capacity: 5 &+ ct.count &+ 16) { out in
            for i in 0..<5 { out.append(aad[i]) }
            for i in 0..<ct.count { out.append(ct[i]) }
            for i in 0..<16 { out.append(tag[i]) }
        }
    }

    /// Decrypts a `TLSCiphertext` payload (header `aad5` + body) and strips trailing RFC 8446 §5.4 zero padding.
    mutating func openRecord(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLS13Error) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard payload.count <= Self.maxCiphertextPayloadLength else { throw .recordTooLarge }
        guard payload.count >= 17 else { throw .decryptionFailed }
        guard sequenceNumber < UInt64.max else { throw .sequenceNumberOverflow }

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
        guard inner.count <= Self.maxPlaintextLength else { throw .recordTooLarge }
        return (contentType, inner)
    }

    mutating func wipe() {
        key.zeroize()
        trafficSecret.zeroize()
        iv.zeroize()
    }
}
