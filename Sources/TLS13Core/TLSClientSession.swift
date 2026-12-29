// TLSClientSession.swift — Pure sans-I/O RFC 8446 TLS 1.3 client protocol state machine.
// Zero sockets, zero file I/O, zero Apple frameworks, zero unsafe.
// Driven over any byte transport (POSIX TCP, QUIC, kqueue/io_uring, or in-memory test harness).

public import CryptoCore
public import CryptoX509

/// Pure sans-I/O RFC 8446 TLS 1.3 client state machine (`~Copyable`).
///
/// `TLSClientSession` owns all handshake transcripts, ephemeral keypairs, AEAD traffic states,
/// and record framing buffers without performing any network I/O itself. Callers drive the
/// session by draining queued outbound ciphertext (``drainOutbound(into:)``), feeding received
/// wire bytes (``feedInbound(_:)``), and stepping through decoded events (``step()``).
///
/// All ephemeral private keys, handshake traffic secrets, and application traffic keys are stored
/// in `~Copyable` zeroizing containers and automatically wiped via `memset_s` when the session
/// transitions, errors, or is dropped.
public struct TLSClientSession: ~Copyable {
    /// Immutable session configuration.
    public let configuration: TLSConfiguration

    /// Current RFC 8446 handshake / connection state.
    public private(set) var state: TLSHandshakeState = .awaitingServerHello

    /// Negotiated connection metadata once ``state`` reaches ``TLSHandshakeState/connected``.
    public private(set) var connectionInfo: TLSConnectionInfo? = nil

    /// Most recent certificate trust evaluation result (populated upon receiving server `Certificate`).
    public private(set) var lastTrustResult: TrustEvaluationResult? = nil

    // Outbound & inbound sans-I/O byte queues
    private var outboundBuffer: [UInt8] = []
    private var outboundOffset: Int = 0
    private var inboundBuffer: [UInt8] = []
    private var inboundOffset: Int = 0
    private var plaintextHSBuffer: [UInt8] = []
    private var decryptedHSBuffer: [UInt8] = []

    // Ephemeral handshake state
    private let clientRandom: [UInt8]
    private let legacySessionID: [UInt8]
    private var x25519Private: Curve25519.KeyAgreement.PrivateKey?
    private var p256Private: P256.KeyAgreement.PrivateKey? = nil
    private var p384Private: P384.KeyAgreement.PrivateKey? = nil
    private var activeGroup: TLSKeyExchangeGroup = .x25519
    private var negotiatedSuite: TLS13CipherSuite = .chacha20Poly1305SHA256
    private var negotiatedALPN: String? = nil
    private var serverCerts: [X509Certificate] = []
    private var transcript = TLS13Transcript()

    // Zeroizing secret & traffic states (auto-wiped via SymmetricKey.deinit on drop)
    private var handshakeSecret: SymmetricKey? = nil
    private var clientHSSecret: SymmetricKey? = nil
    private var serverHSSecret: SymmetricKey? = nil
    private var clientHS: TLS13TrafficState? = nil
    private var serverHS: TLS13TrafficState? = nil
    private var clientApp: TLS13TrafficState? = nil
    private var serverApp: TLS13TrafficState? = nil

    // RFC 8446 §4.1.3 HelloRetryRequest magic random value
    private static let hrrRandom: InlineArray<32, UInt8> = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]

    /// Creates a new TLS 1.3 client session and immediately queues the initial `ClientHello` record.
    public init(configuration: TLSConfiguration) {
        self.configuration = configuration
        let cr = secureRandomBytes(count: 32)
        let sid = secureRandomBytes(count: 32)
        let xPriv = Curve25519.KeyAgreement.PrivateKey()
        let xPub = xPriv.publicKey

        self.clientRandom = cr
        self.legacySessionID = sid
        self.x25519Private = consume xPriv

        let chHandshake = Self.buildClientHello(
            configuration: configuration,
            clientRandom: cr,
            sessionID: sid,
            keyShareGroup: .x25519,
            keySharePublicKey: xPub.span
        )
        self.transcript.update(chHandshake.span)
        Self.appendPlaintextRecord(contentType: 0x16, payload: chHandshake.span, into: &self.outboundBuffer)
    }

    // MARK: - Outbound Buffer Draining

    /// Number of unsent wire bytes currently buffered for the transport.
    public var pendingOutboundCount: Int { outboundBuffer.count &- outboundOffset }

    /// Whether outbound wire bytes are waiting to be transmitted.
    public var hasPendingOutbound: Bool { outboundOffset < outboundBuffer.count }

    /// Appends all pending outbound wire bytes into `out` and clears the outbound queue.
    @discardableResult
    public mutating func drainOutbound(into out: inout [UInt8]) -> Int {
        let avail = pendingOutboundCount
        guard avail > 0 else { return 0 }
        out.reserveCapacity(out.count &+ avail)
        for i in outboundOffset..<outboundBuffer.count {
            out.append(outboundBuffer[i])
        }
        outboundBuffer.removeAll(keepingCapacity: true)
        outboundOffset = 0
        return avail
    }

    /// Copies up to `out.freeCapacity` pending outbound wire bytes directly into an `OutputSpan<UInt8>` with zero extra allocation.
    @discardableResult
    public mutating func drainOutbound(into out: inout OutputSpan<UInt8>) -> Int {
        let avail = pendingOutboundCount
        guard avail > 0, out.freeCapacity > 0 else { return 0 }
        let take = min(avail, out.freeCapacity)
        for i in 0..<take {
            out.append(outboundBuffer[outboundOffset &+ i])
        }
        outboundOffset &+= take
        if outboundOffset >= outboundBuffer.count {
            outboundBuffer.removeAll(keepingCapacity: true)
            outboundOffset = 0
        }
        return take
    }

    // MARK: - Inbound Feeding & Stepping

    /// Appends raw wire bytes received from the underlying transport into the session's inbound buffer.
    public mutating func feedInbound(_ bytes: borrowing Span<UInt8>) {
        guard bytes.count > 0 else { return }
        compactInboundIfNeeded()
        inboundBuffer.reserveCapacity(inboundBuffer.count &+ bytes.count)
        for i in 0..<bytes.count {
            inboundBuffer.append(bytes[i])
        }
    }

    /// Convenience helper combining ``feedInbound(_:)`` and a single ``step()``.
    public mutating func feedAndStep(_ bytes: borrowing Span<UInt8>) throws(TLS13Error) -> TLSInboundEvent {
        feedInbound(bytes)
        return try step()
    }

    /// Advances the TLS 1.3 state machine by processing the next complete record or buffered handshake message.
    ///
    /// Call repeatedly in a loop until `.needMoreData` or `.closeNotify` is returned, flushing any newly queued
    /// outbound bytes whenever ``hasPendingOutbound`` becomes `true`.
    public mutating func step() throws(TLS13Error) -> TLSInboundEvent {
        do {
            return try stepInternal()
        } catch {
            failSession()
            throw error
        }
    }

    private mutating func stepInternal() throws(TLS13Error) -> TLSInboundEvent {
        switch state {
        case .closed:
            return .closeNotify
        case .failed:
            throw .invalidState
        case .awaitingServerHello, .awaitingHelloRetryServerHello:
            return try stepServerHello()
        case .awaitingEncryptedExtensions, .awaitingCertificate, .awaitingCertificateVerify, .awaitingServerFinished:
            return try stepEncryptedHandshake()
        case .connected:
            return try stepConnected()
        }
    }

    // MARK: - Outbound Application Data, KeyUpdate & Close

    /// Encrypts `plaintext` into one or more RFC 8446 `TLSCiphertext` records (`<= 16384` bytes each)
    /// and queues them in the outbound buffer.
    public mutating func writeApplicationData(_ plaintext: borrowing Span<UInt8>) throws(TLS13Error) {
        guard state == .connected else { throw .invalidState }
        let maxChunk = TLS13TrafficState.maxPlaintextLength
        var pos = 0
        while pos < plaintext.count {
            let n = min(maxChunk, plaintext.count &- pos)
            let chunk = plaintext.extracting(pos..<(pos &+ n))
            let record = try sealClientApp(contentType: 0x17, plaintext: chunk)
            outboundBuffer += record
            pos &+= n
        }
    }

    /// Queues an RFC 8446 §4.6.3 `KeyUpdate` handshake message and immediately rotates the client's application traffic keys.
    public mutating func initiateKeyUpdate(requestPeerUpdate: Bool = false) throws(TLS13Error) {
        guard state == .connected else { throw .invalidState }
        let msg: InlineArray<5, UInt8> = [0x18, 0x00, 0x00, 0x01, requestPeerUpdate ? 0x01 : 0x00]
        let record = try sealClientApp(contentType: 0x16, plaintext: msg.span)
        outboundBuffer += record
        updateClientAppKeys()
    }

    /// Queues an encrypted `close_notify` alert (if connected), marks the session closed, and wipes all keys.
    public mutating func queueCloseNotify() {
        if state == .connected {
            let alert: InlineArray<2, UInt8> = [0x01, 0x00]
            if let rec = try? sealClientApp(contentType: 0x15, plaintext: alert.span) {
                outboundBuffer += rec
            }
        }
        state = .closed
        wipeAllSecrets()
    }

    // MARK: - State Machine Transitions

    private mutating func stepServerHello() throws(TLS13Error) -> TLSInboundEvent {
        while true {
            if let msg = Self.popHandshakeMessage(from: &plaintextHSBuffer) {
                guard msg.msgType == 0x02 else { throw .handshakeProtocolError }
                let parsedSH = try Self.parseServerHello(msg.body.span)

                if parsedSH.isHelloRetryRequest {
                    guard state == .awaitingServerHello else { throw .handshakeProtocolError }
                    transcript.applyHelloRetrySyntheticHash()
                    transcript.update(msg.fullMessage.span)

                    let requestedRaw = parsedSH.selectedGroup != 0 ? parsedSH.selectedGroup : TLSKeyExchangeGroup.x25519.rawValue
                    guard let requestedGroup = TLSKeyExchangeGroup(rawValue: requestedRaw) else {
                        throw .handshakeProtocolError
                    }
                    activeGroup = requestedGroup

                    var nextPubBytes: [UInt8] = []
                    switch requestedGroup {
                    case .x25519:
                        guard let xPriv = x25519Private.take() else { throw .handshakeProtocolError }
                        let xPub = xPriv.publicKey
                        nextPubBytes = [UInt8](capacity: 32) { out in
                            for i in 0..<32 { out.append(xPub.span[i]) }
                        }
                        x25519Private = consume xPriv
                    case .secp256r1:
                        let kp = P256.KeyAgreement.PrivateKey()
                        nextPubBytes = kp.publicKeySEC1
                        p256Private = consume kp
                    case .secp384r1:
                        let kp = P384.KeyAgreement.PrivateKey()
                        nextPubBytes = kp.publicKeySEC1
                        p384Private = consume kp
                    }

                    let pubConst = nextPubBytes
                    let ch2 = Self.buildClientHello(
                        configuration: configuration,
                        clientRandom: clientRandom,
                        sessionID: legacySessionID,
                        keyShareGroup: requestedGroup,
                        keySharePublicKey: pubConst.span,
                        cookie: parsedSH.cookie
                    )
                    transcript.update(ch2.span)
                    if configuration.sendMiddleboxCCS {
                        let ccs: InlineArray<1, UInt8> = [0x01]
                        Self.appendPlaintextRecord(contentType: 0x14, payload: ccs.span, into: &outboundBuffer)
                    }
                    Self.appendPlaintextRecord(contentType: 0x16, payload: ch2.span, into: &outboundBuffer)
                    state = .awaitingHelloRetryServerHello
                    return .handshakeProgress
                }

                // Real ServerHello
                transcript.update(msg.fullMessage.span)
                let suite = parsedSH.cipherSuite
                guard configuration.cipherSuites.contains(suite) else { throw .unsupportedCipherSuite }
                negotiatedSuite = suite
                transcript.usesSHA384 = suite.usesSHA384

                let sharedSecret = try computeSharedSecret(
                    serverGroupRaw: parsedSH.selectedGroup,
                    serverKeyShare: parsedSH.serverKeyShare.span
                )
                // Destroy all ephemeral private keys immediately after ECDHE
                x25519Private = nil
                p256Private = nil
                p384Private = nil

                let hashLen = suite.hashLength
                let zeros = [UInt8](repeating: 0, count: hashLen)
                let emptyHash = transcript.emptyHash()
                let earlySecret = TLS13KeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: zeros.span, ikm: zeros.span)
                let derivedEarly = TLS13KeySchedule.deriveSecret(
                    usesSHA384: suite.usesSHA384,
                    secret: earlySecret,
                    label: "derived",
                    transcriptHash: emptyHash.span
                )
                let hsSecret = TLS13KeySchedule.hkdfExtract(
                    usesSHA384: suite.usesSHA384,
                    salt: derivedEarly.span,
                    ikm: sharedSecret.span
                )

                let shTranscriptHash = transcript.currentHash()
                let cHS = TLS13KeySchedule.deriveSecret(
                    usesSHA384: suite.usesSHA384,
                    secret: hsSecret,
                    label: "c hs traffic",
                    transcriptHash: shTranscriptHash.span
                )
                let sHS = TLS13KeySchedule.deriveSecret(
                    usesSHA384: suite.usesSHA384,
                    secret: hsSecret,
                    label: "s hs traffic",
                    transcriptHash: shTranscriptHash.span
                )

                let cHSCopy = Self.cloneKey(cHS)
                let sHSCopy = Self.cloneKey(sHS)
                self.handshakeSecret = consume hsSecret
                self.clientHSSecret = consume cHSCopy
                self.serverHSSecret = consume sHSCopy
                self.clientHS = TLS13TrafficState(suite: suite, secret: consume cHS)
                self.serverHS = TLS13TrafficState(suite: suite, secret: consume sHS)
                self.state = .awaitingEncryptedExtensions
                return .handshakeProgress
            }

            guard let rec = try popRawRecord(maxBodyLen: TLS13TrafficState.maxPlaintextLength) else {
                return .needMoreData
            }
            if rec.contentType == 0x14 { continue } // ignore middlebox CCS
            if rec.contentType == 0x15 {
                throw .serverAlert(level: rec.body.first ?? 2, description: rec.body.count > 1 ? rec.body[1] : 0)
            }
            guard rec.contentType == 0x16 else { throw .handshakeProtocolError }
            plaintextHSBuffer += rec.body
        }
    }

    private mutating func stepEncryptedHandshake() throws(TLS13Error) -> TLSInboundEvent {
        while true {
            if let msg = Self.popHandshakeMessage(from: &decryptedHSBuffer) {
                switch msg.msgType {
                case 0x08: // EncryptedExtensions
                    guard state == .awaitingEncryptedExtensions else { throw .handshakeProtocolError }
                    negotiatedALPN = try Self.parseEncryptedExtensionsALPN(msg.body.span)
                    transcript.update(msg.fullMessage.span)
                    state = .awaitingCertificate
                    return .handshakeProgress

                case 0x0D: // CertificateRequest (optional; update transcript)
                    guard state == .awaitingCertificate else { throw .handshakeProtocolError }
                    transcript.update(msg.fullMessage.span)
                    return .handshakeProgress

                case 0x0B: // Certificate
                    guard state == .awaitingCertificate else { throw .handshakeProtocolError }
                    let certs = try Self.parseCertificateMessage(msg.body.span)
                    let eval = configuration.trustStore.evaluate(certs, policy: configuration.trustPolicy)
                    self.lastTrustResult = eval
                    guard eval.isTrusted else {
                        throw .certificateVerificationFailed
                    }
                    self.serverCerts = certs
                    transcript.update(msg.fullMessage.span)
                    state = .awaitingCertificateVerify
                    return .handshakeProgress

                case 0x0F: // CertificateVerify
                    guard state == .awaitingCertificateVerify, let leaf = serverCerts.first else {
                        throw .handshakeProtocolError
                    }
                    let preVerifyHash = transcript.currentHash()
                    try Self.verifyCertificateVerify(
                        body: msg.body.span,
                        transcriptHash: preVerifyHash.span,
                        leafPublicKey: leaf.publicKey
                    )
                    transcript.update(msg.fullMessage.span)
                    state = .awaitingServerFinished
                    return .handshakeProgress

                case 0x14: // Server Finished
                    guard state == .awaitingServerFinished else { throw .handshakeProtocolError }
                    guard let sHSSecret = serverHSSecret.take(),
                          let cHSSecret = clientHSSecret.take(),
                          let hsSec = handshakeSecret.take()
                    else { throw .invalidState }

                    let suite = negotiatedSuite
                    let hashLen = suite.hashLength
                    let empty = InlineArray<0, UInt8>(repeating: 0)
                    let finishedKey = TLS13KeySchedule.hkdfExpandLabel(
                        usesSHA384: suite.usesSHA384,
                        secret: sHSSecret,
                        label: "finished",
                        context: empty.span,
                        length: hashLen
                    )
                    let preFinHash = transcript.currentHash()
                    let expectedVerify = TLS13KeySchedule.hmac(
                        usesSHA384: suite.usesSHA384,
                        key: finishedKey,
                        data: preFinHash.span
                    )
                    guard constantTimeEqual(expectedVerify.span, msg.body.span) else {
                        throw .finishedMACMismatch
                    }
                    transcript.update(msg.fullMessage.span)

                    // Derive Application Traffic Keys (RFC 8446 §7.1)
                    let serverFinHash = transcript.currentHash()
                    let emptyHash = transcript.emptyHash()
                    let zeros = [UInt8](repeating: 0, count: hashLen)
                    let derivedHS = TLS13KeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: hsSec,
                        label: "derived",
                        transcriptHash: emptyHash.span
                    )
                    let masterSecret = TLS13KeySchedule.hkdfExtract(
                        usesSHA384: suite.usesSHA384,
                        salt: derivedHS.span,
                        ikm: zeros.span
                    )
                    let cAppSecret = TLS13KeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: masterSecret,
                        label: "c ap traffic",
                        transcriptHash: serverFinHash.span
                    )
                    let sAppSecret = TLS13KeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: masterSecret,
                        label: "s ap traffic",
                        transcriptHash: serverFinHash.span
                    )

                    // Queue optional CCS + encrypted Client Finished
                    let clientFinKey = TLS13KeySchedule.hkdfExpandLabel(
                        usesSHA384: suite.usesSHA384,
                        secret: cHSSecret,
                        label: "finished",
                        context: empty.span,
                        length: hashLen
                    )
                    let clientVerify = TLS13KeySchedule.hmac(
                        usesSHA384: suite.usesSHA384,
                        key: clientFinKey,
                        data: serverFinHash.span
                    )
                    let clientFinMsg = [UInt8](capacity: 4 &+ clientVerify.count) { out in
                        out.append(0x14)
                        out.append(0x00)
                        out.append(UInt8((clientVerify.count >> 8) & 0xFF))
                        out.append(UInt8(clientVerify.count & 0xFF))
                        for i in 0..<clientVerify.count { out.append(clientVerify[i]) }
                    }

                    if configuration.sendMiddleboxCCS {
                        let ccs: InlineArray<1, UInt8> = [0x01]
                        Self.appendPlaintextRecord(contentType: 0x14, payload: ccs.span, into: &outboundBuffer)
                    }
                    guard var cHS = clientHS.take() else { throw .invalidState }
                    let finRecord = try cHS.sealRecord(contentType: 0x16, plaintext: clientFinMsg.span)
                    outboundBuffer += finRecord

                    // Drop & zeroize all handshake traffic states
                    cHS.wipe()
                    serverHS = nil

                    // Install application traffic states
                    clientApp = TLS13TrafficState(suite: suite, secret: cAppSecret)
                    serverApp = TLS13TrafficState(suite: suite, secret: sAppSecret)

                    let info = TLSConnectionInfo(
                        cipherSuite: suite,
                        hostname: configuration.hostname,
                        alpnProtocol: negotiatedALPN,
                        keyExchangeGroup: activeGroup,
                        peerCertificateCount: serverCerts.count
                    )
                    self.connectionInfo = info
                    self.state = .connected
                    return .handshakeComplete(info)

                default:
                    throw .handshakeProtocolError
                }
            }

            guard let rec = try popRawRecord(maxBodyLen: TLS13TrafficState.maxCiphertextPayloadLength) else {
                return .needMoreData
            }
            if rec.contentType == 0x14 { continue } // ignore middlebox CCS
            if rec.contentType == 0x15 {
                throw .serverAlert(level: rec.body.first ?? 2, description: rec.body.count > 1 ? rec.body[1] : 0)
            }
            guard rec.contentType == 0x17 else { throw .handshakeProtocolError }

            let (innerType, pt) = try openServerHS(aad5: rec.header.span, payload: rec.body.span)
            if innerType == 0x15 {
                throw .serverAlert(level: pt.first ?? 2, description: pt.count > 1 ? pt[1] : 0)
            }
            guard innerType == 0x16 else { throw .handshakeProtocolError }
            decryptedHSBuffer += pt
        }
    }

    private mutating func stepConnected() throws(TLS13Error) -> TLSInboundEvent {
        while true {
            guard let rec = try popRawRecord(maxBodyLen: TLS13TrafficState.maxCiphertextPayloadLength) else {
                return .needMoreData
            }
            if rec.contentType == 0x14 { continue } // ignore late CCS
            if rec.contentType == 0x15 {
                if rec.body.count >= 2 && rec.body[1] == 0 {
                    state = .closed
                    wipeAllSecrets()
                    return .closeNotify
                }
                throw .serverAlert(level: rec.body.first ?? 2, description: rec.body.count > 1 ? rec.body[1] : 0)
            }
            guard rec.contentType == 0x17 else { throw .handshakeProtocolError }

            let (innerType, pt) = try openServerApp(aad5: rec.header.span, payload: rec.body.span)
            switch innerType {
            case 0x17: // Application Data
                if !pt.isEmpty { return .applicationData(pt) }
            case 0x16: // Post-handshake message (NewSessionTicket / KeyUpdate)
                try handlePostHandshake(pt.span)
            case 0x15: // Encrypted Alert
                if pt.count >= 2 && pt[1] == 0 {
                    state = .closed
                    wipeAllSecrets()
                    return .closeNotify
                }
                throw .serverAlert(level: pt.first ?? 2, description: pt.count > 1 ? pt[1] : 0)
            default:
                throw .handshakeProtocolError
            }
        }
    }

    private mutating func handlePostHandshake(_ bytes: borrowing Span<UInt8>) throws(TLS13Error) {
        var pos = 0
        while pos &+ 4 <= bytes.count {
            let msgType = bytes[pos]
            let msgLen = (Int(bytes[pos &+ 1]) &<< 16) | (Int(bytes[pos &+ 2]) &<< 8) | Int(bytes[pos &+ 3])
            guard pos &+ 4 &+ msgLen <= bytes.count else { break }
            if msgType == 0x18 && msgLen == 1 { // KeyUpdate (RFC 8446 §4.6.3)
                let req = bytes[pos &+ 4]
                guard req == 0 || req == 1 else { throw .handshakeProtocolError }
                updateServerAppKeys()
                if req == 1 {
                    let reply: InlineArray<5, UInt8> = [0x18, 0x00, 0x00, 0x01, 0x00]
                    let rec = try sealClientApp(contentType: 0x16, plaintext: reply.span)
                    outboundBuffer += rec
                    updateClientAppKeys()
                }
            }
            pos &+= 4 &+ msgLen
        }
    }

    // MARK: - Noncopyable Optional Traffic Helpers

    private mutating func openServerHS(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLS13Error) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard var st = serverHS.take() else { throw .invalidState }
        let res = try st.openRecord(aad5: aad5, payload: payload)
        serverHS = consume st
        return res
    }

    private mutating func openServerApp(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLS13Error) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard var st = serverApp.take() else { throw .invalidState }
        let res = try st.openRecord(aad5: aad5, payload: payload)
        serverApp = consume st
        return res
    }

    private mutating func sealClientApp(contentType: UInt8, plaintext: borrowing Span<UInt8>) throws(TLS13Error) -> [UInt8] {
        guard var st = clientApp.take() else { throw .invalidState }
        let res = try st.sealRecord(contentType: contentType, plaintext: plaintext)
        clientApp = consume st
        return res
    }

    private mutating func updateClientAppKeys() {
        if var st = clientApp.take() {
            st.updateKeys()
            clientApp = consume st
        }
    }

    private mutating func updateServerAppKeys() {
        if var st = serverApp.take() {
            st.updateKeys()
            serverApp = consume st
        }
    }

    private mutating func computeSharedSecret(serverGroupRaw: UInt16, serverKeyShare: borrowing Span<UInt8>) throws(TLS13Error) -> SharedSecret {
        switch (serverGroupRaw, activeGroup) {
        case (TLSKeyExchangeGroup.x25519.rawValue, .x25519):
            guard let priv = x25519Private.take(),
                  let serverPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverKeyShare)
            else { throw .handshakeProtocolError }
            do {
                return try priv.sharedSecretFromKeyAgreement(with: serverPub)
            } catch {
                throw .handshakeProtocolError
            }
        case (TLSKeyExchangeGroup.secp256r1.rawValue, .secp256r1):
            guard let priv = p256Private.take() else { throw .handshakeProtocolError }
            do {
                return try priv.sharedSecret(withPeerSEC1: serverKeyShare)
            } catch {
                throw .handshakeProtocolError
            }
        case (TLSKeyExchangeGroup.secp384r1.rawValue, .secp384r1):
            guard let priv = p384Private.take() else { throw .handshakeProtocolError }
            do {
                return try priv.sharedSecret(withPeerSEC1: serverKeyShare)
            } catch {
                throw .handshakeProtocolError
            }
        default:
            throw .handshakeProtocolError
        }
    }

    private mutating func failSession() {
        state = .failed
        wipeAllSecrets()
    }

    private mutating func wipeAllSecrets() {
        x25519Private = nil
        p256Private = nil
        p384Private = nil
        handshakeSecret = nil
        clientHSSecret = nil
        serverHSSecret = nil
        clientHS = nil
        serverHS = nil
        clientApp = nil
        serverApp = nil
    }

    // MARK: - Record & Handshake Framing Helpers

    private struct RawRecord {
        let contentType: UInt8
        let header: InlineArray<5, UInt8>
        let body: [UInt8]
    }

    private mutating func compactInboundIfNeeded() {
        if inboundOffset > 0 && (inboundOffset >= inboundBuffer.count || inboundOffset >= 16384) {
            if inboundOffset >= inboundBuffer.count {
                inboundBuffer.removeAll(keepingCapacity: true)
            } else {
                inboundBuffer.removeFirst(inboundOffset)
            }
            inboundOffset = 0
        }
    }

    private mutating func popRawRecord(maxBodyLen: Int) throws(TLS13Error) -> RawRecord? {
        let avail = inboundBuffer.count &- inboundOffset
        guard avail >= 5 else { return nil }
        let recType = inboundBuffer[inboundOffset]
        let recLen = (Int(inboundBuffer[inboundOffset &+ 3]) &<< 8) | Int(inboundBuffer[inboundOffset &+ 4])
        guard recLen <= maxBodyLen else { throw .recordTooLarge }
        guard avail >= 5 &+ recLen else { return nil }

        let header: InlineArray<5, UInt8> = [
            inboundBuffer[inboundOffset],
            inboundBuffer[inboundOffset &+ 1],
            inboundBuffer[inboundOffset &+ 2],
            inboundBuffer[inboundOffset &+ 3],
            inboundBuffer[inboundOffset &+ 4],
        ]
        let bodyStart = inboundOffset &+ 5
        let body = [UInt8](capacity: recLen) { out in
            for i in 0..<recLen { out.append(inboundBuffer[bodyStart &+ i]) }
        }
        inboundOffset = bodyStart &+ recLen
        compactInboundIfNeeded()
        return RawRecord(contentType: recType, header: header, body: body)
    }

    private struct HandshakeMessage {
        let msgType: UInt8
        let body: [UInt8]
        let fullMessage: [UInt8]
    }

    private static func cloneKey(_ key: borrowing SymmetricKey) -> SymmetricKey {
        SymmetricKey(data: key.span)
    }

    private static func popHandshakeMessage(from buffer: inout [UInt8]) -> HandshakeMessage? {
        guard buffer.count >= 4 else { return nil }
        let len = (Int(buffer[1]) &<< 16) | (Int(buffer[2]) &<< 8) | Int(buffer[3])
        guard buffer.count >= 4 &+ len else { return nil }
        let full = Array(buffer[0..<(4 &+ len)])
        let body = Array(buffer[4..<(4 &+ len)])
        let msgType = buffer[0]
        buffer.removeFirst(4 &+ len)
        return HandshakeMessage(msgType: msgType, body: body, fullMessage: full)
    }

    private static func appendPlaintextRecord(contentType: UInt8, payload: borrowing Span<UInt8>, into out: inout [UInt8]) {
        out.reserveCapacity(out.count &+ 5 &+ payload.count)
        out.append(contentType)
        out.append(0x03)
        out.append(0x03)
        out.append(UInt8((payload.count >> 8) & 0xFF))
        out.append(UInt8(payload.count & 0xFF))
        for i in 0..<payload.count { out.append(payload[i]) }
    }

    private static func appendU16(_ v: UInt16, to out: inout [UInt8]) {
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    }

    private static func buildClientHello(
        configuration: TLSConfiguration,
        clientRandom: [UInt8],
        sessionID: [UInt8],
        keyShareGroup: TLSKeyExchangeGroup,
        keySharePublicKey: borrowing Span<UInt8>,
        cookie: [UInt8]? = nil
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.reserveCapacity(384)
        body.append(0x03); body.append(0x03) // legacy_version = TLS 1.2
        body += clientRandom
        body.append(UInt8(sessionID.count))
        body += sessionID

        appendU16(UInt16(configuration.cipherSuites.count &* 2), to: &body)
        for suite in configuration.cipherSuites {
            appendU16(suite.rawValue, to: &body)
        }
        body.append(0x01); body.append(0x00) // legacy_compression_methods = [0]

        var exts: [UInt8] = []

        // 1. SNI (server_name = 0x0000)
        if !configuration.hostname.isEmpty {
            let hostBytes = [UInt8](configuration.hostname.utf8)
            appendU16(0x0000, to: &exts)
            appendU16(UInt16(hostBytes.count &+ 5), to: &exts)
            appendU16(UInt16(hostBytes.count &+ 3), to: &exts)
            exts.append(0x00)
            appendU16(UInt16(hostBytes.count), to: &exts)
            exts += hostBytes
        }

        // 2. supported_versions (0x002B): [0x0304] (TLS 1.3 only)
        appendU16(0x002B, to: &exts)
        appendU16(3, to: &exts)
        exts.append(2)
        appendU16(0x0304, to: &exts)

        // 3. supported_groups (0x000A): [x25519, secp256r1, secp384r1]
        appendU16(0x000A, to: &exts)
        appendU16(8, to: &exts)
        appendU16(6, to: &exts)
        appendU16(TLSKeyExchangeGroup.x25519.rawValue, to: &exts)
        appendU16(TLSKeyExchangeGroup.secp256r1.rawValue, to: &exts)
        appendU16(TLSKeyExchangeGroup.secp384r1.rawValue, to: &exts)

        // 4. key_share (0x0033)
        let ksEntryLen = 4 &+ keySharePublicKey.count
        appendU16(0x0033, to: &exts)
        appendU16(UInt16(2 &+ ksEntryLen), to: &exts)
        appendU16(UInt16(ksEntryLen), to: &exts)
        appendU16(keyShareGroup.rawValue, to: &exts)
        appendU16(UInt16(keySharePublicKey.count), to: &exts)
        for i in 0..<keySharePublicKey.count { exts.append(keySharePublicKey[i]) }

        // 5. signature_algorithms (0x000D)
        let sigAlgs: [UInt16] = [
            0x0403, // ecdsa_secp256r1_sha256
            0x0503, // ecdsa_secp384r1_sha384
            0x0807, // ed25519
            0x0804, // rsa_pss_rsae_sha256
            0x0805, // rsa_pss_rsae_sha384
            0x0806, // rsa_pss_rsae_sha512
            0x0401, // rsa_pkcs1_sha256
            0x0501, // rsa_pkcs1_sha384
            0x0601, // rsa_pkcs1_sha512
        ]
        appendU16(0x000D, to: &exts)
        appendU16(UInt16(2 &+ sigAlgs.count &* 2), to: &exts)
        appendU16(UInt16(sigAlgs.count &* 2), to: &exts)
        for alg in sigAlgs { appendU16(alg, to: &exts) }

        // 6. ALPN (0x0010)
        if !configuration.alpnProtocols.isEmpty {
            var alpnList: [UInt8] = []
            for proto in configuration.alpnProtocols {
                let pb = [UInt8](proto.utf8)
                guard !pb.isEmpty && pb.count <= 255 else { continue }
                alpnList.append(UInt8(pb.count))
                alpnList += pb
            }
            if !alpnList.isEmpty {
                appendU16(0x0010, to: &exts)
                appendU16(UInt16(2 &+ alpnList.count), to: &exts)
                appendU16(UInt16(alpnList.count), to: &exts)
                exts += alpnList
            }
        }

        // 7. Optional cookie from HelloRetryRequest (0x002C)
        if let cookie, !cookie.isEmpty {
            appendU16(0x002C, to: &exts)
            appendU16(UInt16(2 &+ cookie.count), to: &exts)
            appendU16(UInt16(cookie.count), to: &exts)
            exts += cookie
        }

        appendU16(UInt16(exts.count), to: &body)
        body += exts

        var msg: [UInt8] = [
            0x01,
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF),
        ]
        msg += body
        return msg
    }

    private struct ParsedServerHello {
        let isHelloRetryRequest: Bool
        let cipherSuite: TLS13CipherSuite
        let selectedGroup: UInt16
        let serverKeyShare: [UInt8]
        let cookie: [UInt8]?
    }

    private static func parseServerHello(_ b: borrowing Span<UInt8>) throws(TLS13Error) -> ParsedServerHello {
        guard b.count >= 38 else { throw .handshakeProtocolError }
        let randomSpan = b.extracting(2..<34)
        let isHRR = constantTimeEqual(randomSpan, hrrRandom.span)

        let sessLen = Int(b[34])
        var pos = 35 &+ sessLen
        guard pos &+ 5 <= b.count else { throw .handshakeProtocolError }
        let csRaw = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
        guard let suite = TLS13CipherSuite(rawValue: csRaw) else { throw .unsupportedCipherSuite }
        pos &+= 3

        let extTotal = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
        pos &+= 2
        let extEnd = pos &+ extTotal
        guard extEnd <= b.count else { throw .handshakeProtocolError }

        var isTLS13 = false
        var selectedGroup: UInt16 = 0
        var serverPub: [UInt8] = []
        var cookie: [UInt8]? = nil

        while pos &+ 4 <= extEnd {
            let extType = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
            let extLen = (Int(b[pos &+ 2]) &<< 8) | Int(b[pos &+ 3])
            pos &+= 4
            guard pos &+ extLen <= extEnd else { throw .handshakeProtocolError }

            if extType == 0x002B && extLen == 2 {
                let ver = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
                isTLS13 = (ver == 0x0304)
            } else if extType == 0x0033 {
                if isHRR && extLen == 2 {
                    selectedGroup = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
                } else if !isHRR && extLen >= 4 {
                    selectedGroup = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
                    let kLen = (Int(b[pos &+ 2]) &<< 8) | Int(b[pos &+ 3])
                    if 4 &+ kLen <= extLen {
                        serverPub = [UInt8](capacity: kLen) { out in
                            for i in 0..<kLen { out.append(b[pos &+ 4 &+ i]) }
                        }
                    }
                }
            } else if extType == 0x002C && extLen >= 2 {
                let cLen = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
                if 2 &+ cLen <= extLen {
                    cookie = [UInt8](capacity: cLen) { out in
                        for i in 0..<cLen { out.append(b[pos &+ 2 &+ i]) }
                    }
                }
            }
            pos &+= extLen
        }

        guard isTLS13 else { throw .unsupportedVersion }
        if !isHRR { guard !serverPub.isEmpty else { throw .handshakeProtocolError } }
        return ParsedServerHello(
            isHelloRetryRequest: isHRR,
            cipherSuite: suite,
            selectedGroup: selectedGroup,
            serverKeyShare: serverPub,
            cookie: cookie
        )
    }

    private static func parseEncryptedExtensionsALPN(_ b: borrowing Span<UInt8>) throws(TLS13Error) -> String? {
        guard b.count >= 2 else { throw .handshakeProtocolError }
        let extTotal = (Int(b[0]) &<< 8) | Int(b[1])
        guard 2 &+ extTotal <= b.count else { throw .handshakeProtocolError }
        var pos = 2
        let end = 2 &+ extTotal
        while pos &+ 4 <= end {
            let extType = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
            let extLen = (Int(b[pos &+ 2]) &<< 8) | Int(b[pos &+ 3])
            pos &+= 4
            guard pos &+ extLen <= end else { throw .handshakeProtocolError }
            if extType == 0x0010 && extLen >= 3 {
                let listLen = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
                if 2 &+ listLen <= extLen && listLen >= 2 {
                    let protoLen = Int(b[pos &+ 2])
                    if 3 &+ protoLen <= extLen {
                        let protoBytes = [UInt8](capacity: protoLen) { out in
                            for i in 0..<protoLen { out.append(b[pos &+ 3 &+ i]) }
                        }
                        return String(decoding: protoBytes, as: UTF8.self)
                    }
                }
            }
            pos &+= extLen
        }
        return nil
    }

    private static func parseCertificateMessage(_ b: borrowing Span<UInt8>) throws(TLS13Error) -> [X509Certificate] {
        guard b.count >= 4 else { throw .handshakeProtocolError }
        let ctxLen = Int(b[0])
        var pos = 1 &+ ctxLen
        guard pos &+ 3 <= b.count else { throw .handshakeProtocolError }
        let listLen = (Int(b[pos]) &<< 16) | (Int(b[pos &+ 1]) &<< 8) | Int(b[pos &+ 2])
        pos &+= 3
        let listEnd = pos &+ listLen
        guard listEnd <= b.count else { throw .handshakeProtocolError }

        var certs: [X509Certificate] = []
        while pos &+ 3 <= listEnd {
            let certLen = (Int(b[pos]) &<< 16) | (Int(b[pos &+ 1]) &<< 8) | Int(b[pos &+ 2])
            pos &+= 3
            guard pos &+ certLen &+ 2 <= listEnd else { throw .handshakeProtocolError }
            let certDER = b.extracting(pos..<(pos &+ certLen))
            if let parsed = X509Certificate(der: certDER) {
                certs.append(parsed)
            }
            pos &+= certLen
            let extLen = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
            pos &+= 2 &+ extLen
        }
        guard !certs.isEmpty else { throw .certificateVerificationFailed }
        return certs
    }

    private static func verifyCertificateVerify(
        body b: borrowing Span<UInt8>,
        transcriptHash: borrowing Span<UInt8>,
        leafPublicKey: X509PublicKey
    ) throws(TLS13Error) {
        guard b.count >= 4 else { throw .handshakeProtocolError }
        let scheme = (UInt16(b[0]) &<< 8) | UInt16(b[1])
        let sigLen = (Int(b[2]) &<< 8) | Int(b[3])
        guard 4 &+ sigLen <= b.count else { throw .handshakeProtocolError }
        let sig = b.extracting(4..<(4 &+ sigLen))

        let ctxLiteral = "TLS 1.3, server CertificateVerify"
        let ctxStr = ctxLiteral.utf8Span.span
        let content = [UInt8](capacity: 64 &+ ctxStr.count &+ 1 &+ transcriptHash.count) { out in
            for _ in 0..<64 { out.append(0x20) }
            for i in 0..<ctxStr.count { out.append(ctxStr[i]) }
            out.append(0x00)
            for i in 0..<transcriptHash.count { out.append(transcriptHash[i]) }
        }

        let valid: Bool
        switch (scheme, leafPublicKey) {
        case (0x0403, .ecP256(let sec1)):
            valid = P256.verifyDER(signature: sig, message: content.span, publicKeySEC1: sec1.span)
        case (0x0503, .ecP384(let sec1)):
            valid = P384.verifyDER(signature: sig, message: content.span, publicKeySEC1: sec1.span)
        case (0x0807, .ed25519(let raw32)):
            valid = Ed25519.verify(signature: sig, message: content.span, publicKey: raw32.span)
        case (0x0804, .rsa(let der)):
            valid = RSA.verifyPSS(signature: sig, message: content.span, publicKeyDER: der.span, hash: .sha256)
        case (0x0805, .rsa(let der)):
            valid = RSA.verifyPSS(signature: sig, message: content.span, publicKeyDER: der.span, hash: .sha384)
        case (0x0806, .rsa(let der)):
            valid = RSA.verifyPSS(signature: sig, message: content.span, publicKeyDER: der.span, hash: .sha512)
        default:
            valid = false
        }
        guard valid else { throw .certificateVerifySignatureFailed }
    }
}
