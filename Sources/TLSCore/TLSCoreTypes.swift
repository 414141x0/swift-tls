// TLSCoreTypes.swift — Pure sans-I/O RFC 8446 TLS 1.3 core types, record sizing contracts,
// single-buffer borrowed TLSOutput, capability suspension, resumption tickets, transcript,
// key schedule, and zero-allocation AEAD record traffic state.

public import CryptoCore
public import CryptoX509
public import TLSTypes

// MARK: - TLSError

/// Typed error domain for RFC 8446 TLS 1.3 and HTTP/1.1 operations.
public enum TLSError: Error, Equatable, Hashable, Sendable {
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
    case bufferTooSmall
    case invalidState
    case invalidCapabilityToken
    case serverAlert(level: UInt8, alert: TLSAlert, rawCode: UInt8)
    case httpProtocolError
    case tooManyRedirects
    /// A name or a value has something that can't be sent, such as a line break.
    case invalidRequest
    case responseTooLarge

    /// Convenience constructor mapping a wire alert byte to a typed ``TLSAlert``.
    public static func alert(level: UInt8, code: UInt8) -> TLSError {
        .serverAlert(level: level, alert: TLSAlert(rawValue: code) ?? .internalError, rawCode: code)
    }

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
        case .bufferTooSmall: "bufferTooSmall"
        case .invalidState: "invalidState"
        case .invalidCapabilityToken: "invalidCapabilityToken"
        case .serverAlert(let l, let a, let raw): "serverAlert(\(l),\(a.name)#\(raw))"
        case .httpProtocolError: "httpProtocolError"
        case .tooManyRedirects: "tooManyRedirects"
        case .invalidRequest: "invalidRequest"
        case .responseTooLarge: "responseTooLarge"
        }
    }
}

// MARK: - Exact Caller-Owned Buffer Size Contracts (TLSRecordSizing)

/// Deterministic RFC 8446 §5.2 record sizing contracts for zero-allocation caller-owned buffers.
public enum TLSRecordSizing {
    public static let recordHeaderByteCount = 5
    public static let authenticationTagByteCount = 16
    public static let innerContentTypeByteCount = 1
    public static let maximumApplicationDataByteCount = 16384
    public static let maximumInnerPlaintextByteCount = 16384 + 256
    public static let maximumCiphertextByteCount = 16384 + 256 + 16
    public static let maximumRecordByteCount = recordHeaderByteCount + maximumCiphertextByteCount
    public static let closeNotifyRecordByteCount = recordHeaderByteCount + 2 + innerContentTypeByteCount + authenticationTagByteCount

    /// Exact encrypted record byte count needed to seal `plaintextByteCount` bytes of application data.
    public static func encryptedApplicationRecordByteCount(plaintextByteCount: Int) throws(TLSError) -> Int {
        guard plaintextByteCount >= 0, plaintextByteCount <= maximumApplicationDataByteCount else {
            throw .recordTooLarge
        }
        return recordHeaderByteCount &+ plaintextByteCount &+ innerContentTypeByteCount &+ authenticationTagByteCount
    }

    /// Upper bound on decrypted plaintext bytes produced by opening a complete framed `record`.
    public static func plaintextDestinationByteCount(forRecord record: borrowing Span<UInt8>) throws(TLSError) -> Int {
        guard record.count >= recordHeaderByteCount else { throw .handshakeProtocolError }
        let declared = (Int(record[3]) &<< 8) | Int(record[4])
        guard declared == record.count &- recordHeaderByteCount else { throw .handshakeProtocolError }
        guard record.count <= maximumRecordByteCount else { throw .recordTooLarge }
        guard record[0] == 0x17 else { return 0 }
        let overhead = recordHeaderByteCount &+ authenticationTagByteCount &+ innerContentTypeByteCount
        guard record.count >= overhead else { throw .decryptionFailed }
        return record.count &- overhead
    }
}

// MARK: - Single-Buffer Borrowed TLSOutput

/// Zero-copy-friendly batch output retaining one contiguous byte buffer and typed slice ranges.
///
/// Transport adapters should borrow slices directly via ``forEachOutbound(_:)`` and
/// ``forEachApplicationData(_:)`` rather than materializing intermediate `[UInt8]` arrays.
public struct TLSOutput: Sendable {
    private var storage: [UInt8]
    private var outboundRanges: [Range<Int>]
    private var appRanges: [Range<Int>]

    public let outboundByteCount: Int
    public let applicationDataByteCount: Int
    public let handshakeComplete: Bool
    public let peerClosed: Bool

    public init() {
        self.storage = []
        self.outboundRanges = []
        self.appRanges = []
        self.outboundByteCount = 0
        self.applicationDataByteCount = 0
        self.handshakeComplete = false
        self.peerClosed = false
    }

    init(
        storage: [UInt8],
        outboundRanges: [Range<Int>],
        appRanges: [Range<Int>],
        handshakeComplete: Bool = false,
        peerClosed: Bool = false
    ) {
        self.storage = storage
        self.outboundRanges = outboundRanges
        self.appRanges = appRanges
        var ob = 0; for r in outboundRanges { ob &+= r.count }
        var ab = 0; for r in appRanges { ab &+= r.count }
        self.outboundByteCount = ob
        self.applicationDataByteCount = ab
        self.handshakeComplete = handshakeComplete
        self.peerClosed = peerClosed
    }

    /// Borrows each outbound ciphertext range synchronously without copying.
    public borrowing func forEachOutbound<E: Error>(_ body: (borrowing Span<UInt8>) throws(E) -> Void) throws(E) {
        let s = storage.span
        for r in outboundRanges {
            try body(s.extracting(r))
        }
    }

    /// Borrows each decrypted application-data range synchronously without copying.
    public borrowing func forEachApplicationData<E: Error>(_ body: (borrowing Span<UInt8>) throws(E) -> Void) throws(E) {
        let s = storage.span
        for r in appRanges {
            try body(s.extracting(r))
        }
    }

    /// Convenience copy of all outbound bytes.
    public var outboundBytes: [UInt8] {
        [UInt8](capacity: outboundByteCount) { out in
            for r in outboundRanges {
                for i in r { out.append(storage[i]) }
            }
        }
    }

    /// Convenience copy of all decrypted application bytes.
    public var applicationDataBytes: [UInt8] {
        [UInt8](capacity: applicationDataByteCount) { out in
            for r in appRanges {
                for i in r { out.append(storage[i]) }
            }
        }
    }
}

// MARK: - Capability Suspension (External Async Trust & Signing Hooks)

/// Correlates a suspended ``TLSCapabilityRequest`` with its matching ``TLSCapabilityResponse``.
@frozen
public struct TLSCapabilityToken: Equatable, Hashable, Sendable {
    public let rawValue: UInt64
    public init(_ rawValue: UInt64) { self.rawValue = rawValue }
}

/// Request emitted when a session suspends for external trust evaluation or cryptographic signing.
public enum TLSCapabilityRequest: Sendable {
    /// Peer certificate chain awaiting external trust/OCSP/policy evaluation.
    case verifyPeerTrust(token: TLSCapabilityToken, hostname: String, certificates: [X509Certificate])
    /// Handshake transcript payload (`64×0x20 || context || 0x00 || hash`) awaiting external private-key signature.
    case signCertificateVerify(token: TLSCapabilityToken, scheme: UInt16, contentToSign: [UInt8])
}

/// Caller's answer resuming a suspended TLS handshake transition.
public enum TLSCapabilityResponse: Sendable {
    case peerTrust(token: TLSCapabilityToken, result: TrustEvaluationResult)
    case signature(token: TLSCapabilityToken, scheme: UInt16, signatureBytes: [UInt8])
}

// MARK: - Resumption Ticket (RFC 8446 §4.6.1 NewSessionTicket)

/// Single-owner TLS 1.3 session resumption ticket + auto-zeroizing PSK (`~Copyable`).
public struct TLSResumptionTicket: ~Copyable, Sendable {
    public let cipherSuite: TLSCipherSuite
    public let ticketLifetime: UInt32
    public let ticketAgeAdd: UInt32
    public let ticket: [UInt8]
    public let psk: SymmetricKey

    public init(
        cipherSuite: TLSCipherSuite,
        ticketLifetime: UInt32,
        ticketAgeAdd: UInt32,
        ticket: [UInt8],
        psk: consuming SymmetricKey
    ) {
        self.cipherSuite = cipherSuite
        self.ticketLifetime = ticketLifetime
        self.ticketAgeAdd = ticketAgeAdd
        self.ticket = ticket
        self.psk = psk
    }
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
    public var cipherSuites: [TLSCipherSuite]
    /// When `true`, offers hybrid post-quantum `X25519MLKEM768` (`0x11EC`) alongside classical `x25519` in `ClientHello`.
    public var enablePostQuantumHybrid: Bool
    /// When `true`, suspends on `Certificate` with `.capabilityRequired(.verifyPeerTrust(...))` instead of validating inline.
    public var deferTrustEvaluation: Bool
    /// Whether to emit an RFC 8446 Appendix D.4 middlebox-compatibility `ChangeCipherSpec` record before `Finished`.
    public var sendMiddleboxCCS: Bool

    public init(
        hostname: String,
        trustStore: X509TrustStore,
        trustPolicy: CertificateTrustPolicy? = nil,
        alpnProtocols: [String] = ["http/1.1"],
        cipherSuites: [TLSCipherSuite] = [.aes128GCMSHA256, .aes256GCMSHA384, .chacha20Poly1305SHA256],
        enablePostQuantumHybrid: Bool = false,
        deferTrustEvaluation: Bool = false,
        sendMiddleboxCCS: Bool = true
    ) {
        self.hostname = hostname
        self.trustStore = trustStore
        self.trustPolicy = trustPolicy ?? .tlsServer(hostname: hostname)
        self.alpnProtocols = alpnProtocols
        self.cipherSuites = cipherSuites.isEmpty ? [.aes128GCMSHA256, .aes256GCMSHA384, .chacha20Poly1305SHA256] : cipherSuites
        self.enablePostQuantumHybrid = enablePostQuantumHybrid
        self.deferTrustEvaluation = deferTrustEvaluation
        self.sendMiddleboxCCS = sendMiddleboxCCS
    }
}

/// Negotiated session parameters available once ``TLSClientSession`` reaches ``TLSHandshakeState/connected``.
public struct TLSConnectionInfo: Equatable, Sendable {
    public let cipherSuite: TLSCipherSuite
    public let hostname: String
    public let alpnProtocol: String?
    public let keyExchangeGroup: TLSKeyExchangeGroup
    public let peerCertificateCount: Int

    public init(
        cipherSuite: TLSCipherSuite,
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
    case awaitingPeerTrustCapability = 4
    case awaitingCertificateVerify = 5
    case awaitingServerFinished = 6
    case connected = 7
    case closed = 8
    case failed = 9
}

/// Event emitted by ``TLSClientSession/step()`` as inbound wire bytes are processed.
public enum TLSInboundEvent: Sendable {
    /// Additional inbound bytes from the transport are required before the next record can be processed.
    case needMoreData
    /// Handshake progressed (the caller should flush any newly queued outbound bytes).
    case handshakeProgress
    /// Session suspended awaiting an external capability response via ``TLSClientSession/resume(_:)``.
    case capabilityRequired(TLSCapabilityRequest)
    /// The TLS 1.3 handshake completed; client `Finished` is queued in the outbound buffer.
    case handshakeComplete(TLSConnectionInfo)
    /// Decrypted application-layer payload bytes.
    case applicationData([UInt8])
    /// Peer sent an authenticated `close_notify` alert.
    case closeNotify
}

// MARK: - Dual-Hash Handshake Transcript (SHA-256 + SHA-384)

/// Maintains both SHA-256 and SHA-384 running transcripts until `ServerHello` selects the cipher suite.
struct TLSTranscript: Sendable {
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

enum TLSKeySchedule {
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

// MARK: - Zero-Allocation RFC 8446 §5.2–5.3 Encrypted Record Traffic State

/// Single-owner AEAD traffic state with automatic `memset_s` zeroization, reusable scratch buffer
/// (0 per-record heap allocations on `sealInto`/`openInto`), and strict RFC 8446 §5.2–5.3 checks.
struct TLSTrafficState: ~Copyable {
    static let maxPlaintextLength = TLSRecordSizing.maximumApplicationDataByteCount
    static let maxCiphertextPayloadLength = TLSRecordSizing.maximumCiphertextByteCount

    let suite: TLSCipherSuite
    var trafficSecret: SymmetricKey
    var key: SymmetricKey
    var preparedAES: AESGCM.PreparedKey?
    var iv: SymmetricKey
    var sequenceNumber: UInt64 = 0
    /// Reusable scratch buffer eliminating per-record mallocs on the zero-alloc `MutableSpan` hot path.
    private var scratch: [UInt8]

    init(suite: TLSCipherSuite, secret: consuming SymmetricKey) {
        self.suite = suite
        let empty = InlineArray<0, UInt8>(repeating: 0)
        let k = TLSKeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        let prep: AESGCM.PreparedKey?
        if suite == .aes128GCMSHA256 || suite == .aes256GCMSHA384 {
            prep = try? AESGCM.PreparedKey(key: k)
        } else {
            prep = nil
        }
        self.key = consume k
        self.preparedAES = consume prep
        self.iv = TLSKeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: secret,
            label: "iv",
            context: empty.span,
            length: 12
        )
        self.trafficSecret = secret
        self.scratch = []
    }

    /// Rekeys traffic keys in place per RFC 8446 §7.2 (`KeyUpdate`).
    mutating func updateKeys() {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        let nextSecret = TLSKeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: trafficSecret,
            label: "traffic upd",
            context: empty.span,
            length: suite.hashLength
        )
        let nextKey = TLSKeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: nextSecret,
            label: "key",
            context: empty.span,
            length: suite.keyLength
        )
        if suite == .aes128GCMSHA256 || suite == .aes256GCMSHA384 {
            preparedAES = try? AESGCM.PreparedKey(key: nextKey)
        }
        key = consume nextKey
        iv = TLSKeySchedule.hkdfExpandLabel(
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

    /// Zero-allocation record seal directly into caller-owned `output` (`count >= plaintext.count + 22`).
    mutating func sealRecord(
        contentType: UInt8,
        plaintext: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) throws(TLSError) -> Int {
        guard plaintext.count <= Self.maxPlaintextLength else { throw .recordTooLarge }
        let innerLen = plaintext.count &+ 1
        let totalLen = 5 &+ innerLen &+ 16
        guard output.count >= totalLen else { throw .bufferTooSmall }
        guard sequenceNumber < UInt64.max else { throw .sequenceNumberOverflow }

        if scratch.count < innerLen {
            scratch = [UInt8](repeating: 0, count: max(innerLen, 16385))
        }
        do {
            let srcRaw = plaintext.bytes
            var dstMS = scratch.mutableSpan
            var dstRaw = dstMS.mutableBytes
            var i = 0
            while i &+ 64 <= plaintext.count {
                let v = srcRaw.load(fromByteOffset: i, as: SIMD64<UInt8>.self)
                dstRaw.storeBytes(of: v, toByteOffset: i, as: SIMD64<UInt8>.self)
                i &+= 64
            }
            while i < plaintext.count {
                dstRaw.storeBytes(of: plaintext[i], toByteOffset: i, as: UInt8.self)
                i &+= 1
            }
            dstRaw.storeBytes(of: contentType, toByteOffset: plaintext.count, as: UInt8.self)
        }

        let ctLen = innerLen &+ 16
        let aad: InlineArray<5, UInt8> = [
            0x17, 0x03, 0x03,
            UInt8((ctLen >> 8) & 0xFF),
            UInt8(ctLen & 0xFF),
        ]
        for i in 0..<5 { output[i] = aad[i] }

        let nonce = computeNonce(seq: sequenceNumber)
        sequenceNumber &+= 1

        var tagBuf = InlineArray<16, UInt8>(repeating: 0)
        do {
            var ctDest = output._mutatingExtracting(5..<(5 &+ innerLen))
            var tagDest = tagBuf.mutableSpan
            let innerSpan = scratch.span.extracting(first: innerLen)
            switch suite {
            case .chacha20Poly1305SHA256:
                try ChaCha20Poly1305.seal(plaintext: innerSpan, into: &ctDest, tag: &tagDest, using: key.span, nonce: nonce.span, authenticating: aad.span)
            case .aes128GCMSHA256, .aes256GCMSHA384:
                switch preparedAES {
                case .some(let prep):
                    try prep.seal(plaintext: innerSpan, into: &ctDest, tag: &tagDest, nonce: nonce.span, authenticating: aad.span)
                case .none:
                    try AESGCM.seal(plaintext: innerSpan, into: &ctDest, tag: &tagDest, using: key.span, nonce: nonce.span, authenticating: aad.span)
                }
            }
        } catch {
            var sms = scratch.mutableSpan
            secureZero(&sms)
            throw .decryptionFailed
        }
        let tagOff = 5 &+ innerLen
        for i in 0..<16 { output[tagOff &+ i] = tagBuf[i] }
        return totalLen
    }

    /// Zero-allocation authenticate-then-decrypt directly into caller-owned `plaintext`.
    mutating func openRecord(
        aad5: borrowing Span<UInt8>,
        payload: borrowing Span<UInt8>,
        into plaintext: inout MutableSpan<UInt8>
    ) throws(TLSError) -> (contentType: UInt8, byteCount: Int) {
        guard payload.count <= Self.maxCiphertextPayloadLength else { throw .recordTooLarge }
        guard payload.count >= 17 else { throw .decryptionFailed }
        guard sequenceNumber < UInt64.max else { throw .sequenceNumberOverflow }

        let ctLen = payload.count &- 16
        let ctSpan = payload.extracting(0..<ctLen)
        let tagSpan = payload.extracting(ctLen..<payload.count)
        let nonce = computeNonce(seq: sequenceNumber)
        sequenceNumber &+= 1

        // Fast path: decrypt directly into caller's output buffer with zero intermediate copy
        if plaintext.count >= ctLen {
            do {
                var ptDest = plaintext._mutatingExtracting(0..<ctLen)
                switch suite {
                case .chacha20Poly1305SHA256:
                    try ChaCha20Poly1305.open(ciphertext: ctSpan, tag: tagSpan, into: &ptDest, using: key.span, nonce: nonce.span, authenticating: aad5)
                case .aes128GCMSHA256, .aes256GCMSHA384:
                    switch preparedAES {
                    case .some(let prep):
                        try prep.open(ciphertext: ctSpan, tag: tagSpan, into: &ptDest, nonce: nonce.span, authenticating: aad5)
                    case .none:
                        try AESGCM.open(ciphertext: ctSpan, tag: tagSpan, into: &ptDest, using: key.span, nonce: nonce.span, authenticating: aad5)
                    }
                }
            } catch {
                throw .decryptionFailed
            }
            var end = ctLen
            while end > 0 && plaintext[end &- 1] == 0 { end &-= 1 }
            guard end > 0 else { throw .decryptionFailed }
            let contentType = plaintext[end &- 1]
            let ptLen = end &- 1
            guard ptLen <= Self.maxPlaintextLength else { throw .recordTooLarge }
            return (contentType, ptLen)
        }

        if scratch.count < ctLen {
            scratch = [UInt8](repeating: 0, count: max(ctLen, 16640))
        }
        do {
            var sms = scratch.mutableSpan
            var ptScratch = sms._mutatingExtracting(0..<ctLen)
            switch suite {
            case .chacha20Poly1305SHA256:
                try ChaCha20Poly1305.open(ciphertext: ctSpan, tag: tagSpan, into: &ptScratch, using: key.span, nonce: nonce.span, authenticating: aad5)
            case .aes128GCMSHA256, .aes256GCMSHA384:
                switch preparedAES {
                case .some(let prep):
                    try prep.open(ciphertext: ctSpan, tag: tagSpan, into: &ptScratch, nonce: nonce.span, authenticating: aad5)
                case .none:
                    try AESGCM.open(ciphertext: ctSpan, tag: tagSpan, into: &ptScratch, using: key.span, nonce: nonce.span, authenticating: aad5)
                }
            }
        } catch {
            throw .decryptionFailed
        }

        // Strip trailing RFC 8446 §5.4 zero padding
        var end = ctLen
        while end > 0 && scratch[end &- 1] == 0 { end &-= 1 }
        guard end > 0 else { throw .decryptionFailed }
        let contentType = scratch[end &- 1]
        let ptLen = end &- 1
        guard ptLen <= Self.maxPlaintextLength else { throw .recordTooLarge }
        guard plaintext.count >= ptLen else { throw .bufferTooSmall }
        for i in 0..<ptLen { plaintext[i] = scratch[i] }
        return (contentType, ptLen)
    }

    /// Convenience allocating wrapper for handshake records.
    mutating func sealRecord(contentType: UInt8, plaintext: borrowing Span<UInt8>) throws(TLSError) -> [UInt8] {
        guard plaintext.count <= Self.maxPlaintextLength else { throw .recordTooLarge }
        var out = [UInt8](repeating: 0, count: 5 &+ plaintext.count &+ 1 &+ 16)
        var ms = out.mutableSpan
        _ = try sealRecord(contentType: contentType, plaintext: plaintext, into: &ms)
        return out
    }

    /// Convenience allocating wrapper for handshake / buffered records.
    mutating func openRecord(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLSError) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard payload.count >= 17 else { throw .decryptionFailed }
        guard payload.count <= Self.maxCiphertextPayloadLength else { throw .recordTooLarge }
        var out = [UInt8](repeating: 0, count: payload.count &- 16)
        var ms = out.mutableSpan
        let (ct, n) = try openRecord(aad5: aad5, payload: payload, into: &ms)
        if n < out.count { out.removeLast(out.count &- n) }
        return (ct, out)
    }

    mutating func wipe() {
        key.zeroize()
        preparedAES = nil
        trafficSecret.zeroize()
        iv.zeroize()
        if !scratch.isEmpty {
            var sms = scratch.mutableSpan
            secureZero(&sms)
        }
    }
}
