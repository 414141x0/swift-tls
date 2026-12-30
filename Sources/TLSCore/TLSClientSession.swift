// TLSClientSession.swift — Pure sans-I/O RFC 8446 TLS 1.3 client protocol state machine.
// Supports X25519MLKEM768 (0x11EC) hybrid post-quantum & X25519/P-256/P-384 ECDHE,
// zero-allocation MutableSpan record sealing/opening, single-buffer borrowed TLSOutput,
// external capability suspension (verifyPeerTrust), and RFC 8446 NewSessionTicket resumption.
// Zero sockets, zero file I/O, zero Apple frameworks, zero unsafe.

public import CryptoCore
public import CryptoX509
import NetTypes
public import TLSTypes

/// Pure sans-I/O RFC 8446 TLS 1.3 client state machine (`~Copyable`).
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
    private var pqHybridPrivate: X25519MLKEM768.ClientPrivateKey? = nil
    private var activeGroup: TLSKeyExchangeGroup = .x25519
    private var negotiatedSuite: TLSCipherSuite = .aes128GCMSHA256
    private var negotiatedALPN: String? = nil
    private var clientRecords = 0
    private var retrySuite: TLSCipherSuite? = nil
    private var serverCerts: [X509Certificate] = []
    private var pendingCertFullMsg: [UInt8] = []
    private var pendingCapabilityToken: TLSCapabilityToken? = nil
    private var nextTokenCounter: UInt64 = 1
    private var transcript = TLSTranscript()

    // Zeroizing secret & traffic states (auto-wiped via SymmetricKey.deinit on drop)
    private var handshakeSecret: SymmetricKey? = nil
    private var clientHSSecret: SymmetricKey? = nil
    private var serverHSSecret: SymmetricKey? = nil
    private var resumptionMasterSecret: SymmetricKey? = nil
    private var clientHS: TLSTrafficState? = nil
    private var serverHS: TLSTrafficState? = nil
    private var clientApp: TLSTrafficState? = nil
    private var serverApp: TLSTrafficState? = nil
    private var pendingResumptionTicket: TLSResumptionTicket? = nil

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

        var pqShare: [UInt8]? = nil
        if configuration.enablePostQuantumHybrid {
            let pqPriv = X25519MLKEM768.ClientPrivateKey()
            pqShare = pqPriv.clientKeyShare
            self.pqHybridPrivate = consume pqPriv
        }

        let chHandshake = Self.buildClientHello(
            configuration: configuration,
            clientRandom: cr,
            sessionID: sid,
            primaryGroup: .x25519,
            primaryPublicKey: xPub.span,
            hybridPQShare: pqShare
        )
        self.transcript.update(chHandshake.span)
        Self.appendPlaintextRecord(contentType: 0x16, payload: chHandshake.span, into: &self.outboundBuffer)
    }

    // MARK: - Outbound Buffer Draining

    public var pendingOutboundCount: Int { outboundBuffer.count &- outboundOffset }
    public var hasPendingOutbound: Bool { outboundOffset < outboundBuffer.count }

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

    /// Copies up to `out.freeCapacity` pending outbound wire bytes directly into an `OutputSpan<UInt8>`.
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

    /// Takes the most recently received RFC 8446 `NewSessionTicket` + PSK exactly once.
    public mutating func takeResumptionTicket() -> TLSResumptionTicket? {
        pendingResumptionTicket.take()
    }

    // MARK: - Inbound Feeding, Stepping, Resuming & Single-Buffer TLSOutput

    public mutating func feedInbound(_ bytes: borrowing Span<UInt8>) {
        guard bytes.count > 0 else { return }
        compactInboundIfNeeded()
        inboundBuffer.reserveCapacity(inboundBuffer.count &+ bytes.count)
        for i in 0..<bytes.count {
            inboundBuffer.append(bytes[i])
        }
    }

    public mutating func feedAndStep(_ bytes: borrowing Span<UInt8>) throws(TLSError) -> TLSInboundEvent {
        feedInbound(bytes)
        return try step()
    }

    /// Feeds `bytes` and drains all available progress/application data into a single-buffer borrowed ``TLSOutput``.
    public mutating func processInbound(_ bytes: borrowing Span<UInt8>) throws(TLSError) -> TLSOutput {
        feedInbound(bytes)
        var storage: [UInt8] = []
        var outboundRanges: [Range<Int>] = []
        var appRanges: [Range<Int>] = []
        var completed = false
        var closed = false

        while true {
            let ev = try step()
            if hasPendingOutbound {
                let start = storage.count
                drainOutbound(into: &storage)
                outboundRanges.append(start..<storage.count)
            }
            switch ev {
            case .needMoreData:
                return TLSOutput(storage: storage, outboundRanges: outboundRanges, appRanges: appRanges, handshakeComplete: completed, peerClosed: closed)
            case .handshakeProgress:
                continue
            case .capabilityRequired:
                return TLSOutput(storage: storage, outboundRanges: outboundRanges, appRanges: appRanges, handshakeComplete: completed, peerClosed: closed)
            case .handshakeComplete:
                completed = true
            case .applicationData(let pt):
                let start = storage.count
                storage += pt
                appRanges.append(start..<storage.count)
            case .closeNotify:
                closed = true
                return TLSOutput(storage: storage, outboundRanges: outboundRanges, appRanges: appRanges, handshakeComplete: completed, peerClosed: closed)
            }
        }
    }

    /// Resumes a handshake transition suspended at `.capabilityRequired(.verifyPeerTrust(...))`.
    public mutating func resume(_ response: TLSCapabilityResponse) throws(TLSError) -> TLSInboundEvent {
        guard state == .awaitingPeerTrustCapability, let expectedToken = pendingCapabilityToken else {
            throw .invalidState
        }
        switch response {
        case .peerTrust(let token, let result):
            guard token == expectedToken else { throw .invalidCapabilityToken }
            pendingCapabilityToken = nil
            lastTrustResult = result
            guard result.isTrusted else {
                failSession()
                throw .certificateVerificationFailed
            }
            transcript.update(pendingCertFullMsg.span)
            pendingCertFullMsg.removeAll(keepingCapacity: false)
            state = .awaitingCertificateVerify
            return .handshakeProgress
        case .signature:
            throw .invalidState
        }
    }

    /// Advances the TLS 1.3 state machine by processing the next complete record or buffered handshake message.
    public mutating func step() throws(TLSError) -> TLSInboundEvent {
        do {
            return try stepInternal()
        } catch {
            failSession()
            throw error
        }
    }

    private mutating func stepInternal() throws(TLSError) -> TLSInboundEvent {
        switch state {
        case .closed:
            return .closeNotify
        case .failed:
            throw .invalidState
        case .awaitingPeerTrustCapability:
            return .needMoreData
        case .awaitingServerHello, .awaitingHelloRetryServerHello:
            return try stepServerHello()
        case .awaitingEncryptedExtensions, .awaitingCertificate, .awaitingCertificateVerify, .awaitingServerFinished:
            return try stepEncryptedHandshake()
        case .connected:
            return try stepConnected()
        }
    }

    // MARK: - Zero-Allocation Caller-Owned Application Data APIs

    /// Zero-allocation seal of a single application-data chunk (`<= 16384` bytes) directly into caller-owned `output`.
    /// Use ``TLSRecordSizing/encryptedApplicationRecordByteCount(plaintextByteCount:)`` to size `output`.
    public mutating func sealApplicationData(
        _ plaintext: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) throws(TLSError) -> Int {
        guard state == .connected else { throw .invalidState }
        guard var st = clientApp.take() else { throw .invalidState }
        let n = try st.sealRecord(contentType: 0x17, plaintext: plaintext, into: &output)
        clientApp = consume st
        return n
    }

    /// Zero-allocation decrypt of one complete framed `TLSCiphertext` application record directly into caller-owned `output`.
    /// Returns the number of decrypted application-data bytes (or `0` for post-handshake records).
    public mutating func openApplicationRecord(
        _ record: borrowing Span<UInt8>,
        into output: inout MutableSpan<UInt8>
    ) throws(TLSError) -> Int {
        guard state == .connected else { throw .invalidState }
        guard record.count >= 5 else { throw .handshakeProtocolError }
        let recType = record[0]
        let recLen = (Int(record[3]) &<< 8) | Int(record[4])
        guard recLen == record.count &- 5 else { throw .handshakeProtocolError }
        guard recType == 0x17 else { throw .handshakeProtocolError }

        let aad5 = record.extracting(0..<5)
        let payload = record.extracting(5..<record.count)
        guard var st = serverApp.take() else { throw .invalidState }
        let (innerType, byteCount) = try st.openRecord(aad5: aad5, payload: payload, into: &output)
        serverApp = consume st

        switch innerType {
        case 0x17:
            return byteCount
        case 0x16:
            try handlePostHandshake(output.span.extracting(first: byteCount))
            return 0
        case 0x15:
            if byteCount >= 2 && output[1] == 0 {
                state = .closed
                wipeAllSecrets()
                return 0
            }
            throw .alert(level: byteCount >= 1 ? output[0] : 2, code: byteCount >= 2 ? output[1] : 0)
        default:
            throw .handshakeProtocolError
        }
    }

    /// Zero-allocation `close_notify` record emission directly into caller-owned `output` (`count >= 24`).
    public mutating func sealCloseNotify(into output: inout MutableSpan<UInt8>) throws(TLSError) -> Int {
        guard state == .connected, var st = clientApp.take() else { throw .invalidState }
        let alert: InlineArray<2, UInt8> = [0x01, 0x00]
        let n = try st.sealRecord(contentType: 0x15, plaintext: alert.span, into: &output)
        st.wipe()
        state = .closed
        wipeAllSecrets()
        return n
    }

    // MARK: - Buffered Application Data, KeyUpdate & Close

    public mutating func writeApplicationData(_ plaintext: borrowing Span<UInt8>) throws(TLSError) {
        guard state == .connected else { throw .invalidState }
        let maxChunk = TLSTrafficState.maxPlaintextLength
        var pos = 0
        while pos < plaintext.count {
            let n = min(maxChunk, plaintext.count &- pos)
            let chunk = plaintext.extracting(pos..<(pos &+ n))
            // AES-GCM is for some 24 million records with one key.
            clientRecords &+= 1
            if clientRecords & 0xFF_FFFF == 0 { try initiateKeyUpdate() }
            let record = try sealClientApp(contentType: 0x17, plaintext: chunk)
            outboundBuffer += record
            pos &+= n
        }
    }

    public mutating func initiateKeyUpdate(requestPeerUpdate: Bool = false) throws(TLSError) {
        guard state == .connected else { throw .invalidState }
        let msg: InlineArray<5, UInt8> = [0x18, 0x00, 0x00, 0x01, requestPeerUpdate ? 0x01 : 0x00]
        let record = try sealClientApp(contentType: 0x16, plaintext: msg.span)
        outboundBuffer += record
        updateClientAppKeys()
    }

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

    private mutating func stepServerHello() throws(TLSError) -> TLSInboundEvent {
        while true {
            if let msg = try Self.popHandshakeMessage(from: &plaintextHSBuffer) {
                guard msg.msgType == 0x02 else { throw .handshakeProtocolError }
                let parsedSH = try Self.parseServerHello(msg.body.span, sessionID: legacySessionID)

                if parsedSH.isHelloRetryRequest {
                    guard state == .awaitingServerHello else { throw .handshakeProtocolError }
                    transcript.applyHelloRetrySyntheticHash()
                    transcript.update(msg.fullMessage.span)

                    // It has to change something: ask for a group that was offered but not sent, or give a cookie.
                    guard configuration.cipherSuites.contains(parsedSH.cipherSuite) else { throw .unsupportedCipherSuite }
                    let isGroupAsked = parsedSH.selectedGroup != 0
                    guard isGroupAsked || parsedSH.cookie != nil,
                          let requestedGroup = isGroupAsked ? TLSKeyExchangeGroup(rawValue: parsedSH.selectedGroup) : .x25519,
                          !isGroupAsked || requestedGroup == .secp256r1 || requestedGroup == .secp384r1
                    else { throw .handshakeProtocolError }
                    activeGroup = requestedGroup
                    retrySuite = parsedSH.cipherSuite
                    pqHybridPrivate = nil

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
                    case .x25519MLKEM768:
                        let kp = X25519MLKEM768.ClientPrivateKey()
                        nextPubBytes = kp.clientKeyShare
                        pqHybridPrivate = consume kp
                    }

                    let pubConst = nextPubBytes
                    let ch2 = Self.buildClientHello(
                        configuration: configuration,
                        clientRandom: clientRandom,
                        sessionID: legacySessionID,
                        primaryGroup: requestedGroup,
                        primaryPublicKey: pubConst.span,
                        hybridPQShare: nil,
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
                guard let selectedGrp = TLSKeyExchangeGroup(rawValue: parsedSH.selectedGroup) else {
                    throw .handshakeProtocolError
                }
                // After a retry it is what the retry said, and nothing else.
                if let retrySuite { guard suite == retrySuite, selectedGrp == activeGroup else { throw .handshakeProtocolError } }
                // The keys change here, so nothing sent without them may follow.
                guard plaintextHSBuffer.isEmpty else { throw .handshakeProtocolError }
                activeGroup = selectedGrp
                negotiatedSuite = suite
                transcript.usesSHA384 = suite.usesSHA384

                let sharedSecret = try computeSharedSecret(
                    serverGroup: selectedGrp,
                    serverKeyShare: parsedSH.serverKeyShare.span
                )
                // Destroy all ephemeral private keys immediately after key agreement
                x25519Private = nil
                p256Private = nil
                p384Private = nil
                pqHybridPrivate = nil

                let hashLen = suite.hashLength
                let zeros = [UInt8](repeating: 0, count: hashLen)
                let emptyHash = transcript.emptyHash()
                let earlySecret = TLSKeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: zeros.span, ikm: zeros.span)
                let derivedEarly = TLSKeySchedule.deriveSecret(
                    usesSHA384: suite.usesSHA384,
                    secret: earlySecret,
                    label: "derived",
                    transcriptHash: emptyHash.span
                )
                let hsSecret = TLSKeySchedule.hkdfExtract(
                    usesSHA384: suite.usesSHA384,
                    salt: derivedEarly.span,
                    ikm: sharedSecret.span
                )

                let shTranscriptHash = transcript.currentHash()
                let cHS = TLSKeySchedule.deriveSecret(
                    usesSHA384: suite.usesSHA384,
                    secret: hsSecret,
                    label: "c hs traffic",
                    transcriptHash: shTranscriptHash.span
                )
                let sHS = TLSKeySchedule.deriveSecret(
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
                self.clientHS = TLSTrafficState(suite: suite, secret: consume cHS)
                self.serverHS = TLSTrafficState(suite: suite, secret: consume sHS)
                self.state = .awaitingEncryptedExtensions
                return .handshakeProgress
            }

            guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxPlaintextLength) else {
                return .needMoreData
            }
            if rec.contentType == 0x14 {
                guard rec.body == [1] else { throw .handshakeProtocolError }
                continue
            }
            if rec.contentType == 0x15 {
                throw .alert(level: rec.body.first ?? 2, code: rec.body.count > 1 ? rec.body[1] : 0)
            }
            guard rec.contentType == 0x16 else { throw .handshakeProtocolError }
            plaintextHSBuffer += rec.body
        }
    }

    private mutating func stepEncryptedHandshake() throws(TLSError) -> TLSInboundEvent {
        while true {
            if let msg = try Self.popHandshakeMessage(from: &decryptedHSBuffer) {
                switch msg.msgType {
                case 0x08: // EncryptedExtensions
                    guard state == .awaitingEncryptedExtensions else { throw .handshakeProtocolError }
                    negotiatedALPN = try Self.parseEncryptedExtensionsALPN(msg.body.span)
                    if let negotiatedALPN { guard configuration.alpnProtocols.contains(negotiatedALPN) else { throw .handshakeProtocolError } }
                    transcript.update(msg.fullMessage.span)
                    state = .awaitingCertificate
                    return .handshakeProgress

                case 0x0D: // CertificateRequest
                    guard state == .awaitingCertificate else { throw .handshakeProtocolError }
                    transcript.update(msg.fullMessage.span)
                    return .handshakeProgress

                case 0x0B: // Certificate
                    guard state == .awaitingCertificate else { throw .handshakeProtocolError }
                    let certs = try Self.parseCertificateMessage(msg.body.span)
                    self.serverCerts = certs
                    if configuration.deferTrustEvaluation {
                        let tok = TLSCapabilityToken(nextTokenCounter)
                        nextTokenCounter &+= 1
                        pendingCapabilityToken = tok
                        pendingCertFullMsg = msg.fullMessage
                        state = .awaitingPeerTrustCapability
                        return .capabilityRequired(.verifyPeerTrust(token: tok, hostname: configuration.hostname, certificates: certs))
                    }
                    let eval = configuration.trustStore.evaluate(certs, policy: configuration.trustPolicy)
                    self.lastTrustResult = eval
                    guard eval.isTrusted else {
                        throw .certificateVerificationFailed
                    }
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
                    // The keys change after it, so nothing may follow in the same record.
                    guard state == .awaitingServerFinished, decryptedHSBuffer.isEmpty else { throw .handshakeProtocolError }
                    guard let sHSSecret = serverHSSecret.take(),
                          let cHSSecret = clientHSSecret.take(),
                          let hsSec = handshakeSecret.take()
                    else { throw .invalidState }

                    let suite = negotiatedSuite
                    let hashLen = suite.hashLength
                    let empty = InlineArray<0, UInt8>(repeating: 0)
                    let finishedKey = TLSKeySchedule.hkdfExpandLabel(
                        usesSHA384: suite.usesSHA384,
                        secret: sHSSecret,
                        label: "finished",
                        context: empty.span,
                        length: hashLen
                    )
                    let preFinHash = transcript.currentHash()
                    let expectedVerify = TLSKeySchedule.hmac(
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
                    let derivedHS = TLSKeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: hsSec,
                        label: "derived",
                        transcriptHash: emptyHash.span
                    )
                    let masterSecret = TLSKeySchedule.hkdfExtract(
                        usesSHA384: suite.usesSHA384,
                        salt: derivedHS.span,
                        ikm: zeros.span
                    )
                    let cAppSecret = TLSKeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: masterSecret,
                        label: "c ap traffic",
                        transcriptHash: serverFinHash.span
                    )
                    let sAppSecret = TLSKeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: masterSecret,
                        label: "s ap traffic",
                        transcriptHash: serverFinHash.span
                    )

                    // Queue optional CCS + encrypted Client Finished
                    let clientFinKey = TLSKeySchedule.hkdfExpandLabel(
                        usesSHA384: suite.usesSHA384,
                        secret: cHSSecret,
                        label: "finished",
                        context: empty.span,
                        length: hashLen
                    )
                    let clientVerify = TLSKeySchedule.hmac(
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

                    // Update transcript with Client Finished to derive resumption_master_secret
                    transcript.update(clientFinMsg.span)
                    let clientFinHash = transcript.currentHash()
                    let resMaster = TLSKeySchedule.deriveSecret(
                        usesSHA384: suite.usesSHA384,
                        secret: masterSecret,
                        label: "res master",
                        transcriptHash: clientFinHash.span
                    )
                    self.resumptionMasterSecret = consume resMaster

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
                    clientApp = TLSTrafficState(suite: suite, secret: consume cAppSecret)
                    serverApp = TLSTrafficState(suite: suite, secret: consume sAppSecret)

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

            guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxCiphertextPayloadLength) else {
                return .needMoreData
            }
            if rec.contentType == 0x14 {
                guard rec.body == [1] else { throw .handshakeProtocolError }
                continue
            }
            if rec.contentType == 0x15 {
                throw .alert(level: rec.body.first ?? 2, code: rec.body.count > 1 ? rec.body[1] : 0)
            }
            guard rec.contentType == 0x17 else { throw .handshakeProtocolError }

            let (innerType, pt) = try openServerHS(aad5: rec.header.span, payload: rec.body.span)
            if innerType == 0x15 {
                throw .alert(level: pt.first ?? 2, code: pt.count > 1 ? pt[1] : 0)
            }
            guard innerType == 0x16 else { throw .handshakeProtocolError }
            decryptedHSBuffer += pt
        }
    }

    private mutating func stepConnected() throws(TLSError) -> TLSInboundEvent {
        while true {
            guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxCiphertextPayloadLength) else {
                return .needMoreData
            }
            // Everything is encrypted now. An alert that isn't can be from anybody, who would like this to look finished.
            guard rec.contentType == 0x17 else { throw .handshakeProtocolError }

            let (innerType, pt) = try openServerApp(aad5: rec.header.span, payload: rec.body.span)
            switch innerType {
            case 0x17:
                guard decryptedHSBuffer.isEmpty else { throw .handshakeProtocolError }
                if !pt.isEmpty { return .applicationData(pt) }
            case 0x16:
                try handlePostHandshake(pt.span)
            case 0x15:
                if pt.count >= 2 && pt[1] == 0 {
                    state = .closed
                    wipeAllSecrets()
                    return .closeNotify
                }
                throw .alert(level: pt.first ?? 2, code: pt.count > 1 ? pt[1] : 0)
            default:
                throw .handshakeProtocolError
            }
        }
    }

    /// What comes after the handshake. A message can be in several records.
    private mutating func handlePostHandshake(_ bytes: borrowing Span<UInt8>) throws(TLSError) {
        decryptedHSBuffer.append(addingCapacity: bytes.count) { for i in bytes.indices { $0.append(bytes[i]) } }
        while let msg = try Self.popHandshakeMessage(from: &decryptedHSBuffer) {
            let msgType = msg.msgType, body = msg.body.span
            if msgType == 0x18 { // KeyUpdate (RFC 8446 §4.6.3)
                // The keys change after it, so it is the last in its record.
                guard body.count == 1, body[0] <= 1, decryptedHSBuffer.isEmpty else { throw .handshakeProtocolError }
                updateServerAppKeys()
                if body[0] == 1 { try initiateKeyUpdate() }
            } else if msgType == 0x04 && body.count >= 13 { // NewSessionTicket (RFC 8446 §4.6.1)
                let lifetime = (UInt32(body[0]) &<< 24) | (UInt32(body[1]) &<< 16) | (UInt32(body[2]) &<< 8) | UInt32(body[3])
                let ageAdd = (UInt32(body[4]) &<< 24) | (UInt32(body[5]) &<< 16) | (UInt32(body[6]) &<< 8) | UInt32(body[7])
                let nonceLen = Int(body[8])
                let ticketLenOff = 9 &+ nonceLen
                if ticketLenOff &+ 2 <= body.count {
                    let ticketLen = (Int(body[ticketLenOff]) &<< 8) | Int(body[ticketLenOff &+ 1])
                    let ticketStart = ticketLenOff &+ 2
                    if ticketStart &+ ticketLen <= body.count, let resMaster = resumptionMasterSecret.take() {
                        let nonceSpan = body.extracting(9..<ticketLenOff)
                        let psk = TLSKeySchedule.hkdfExpandLabel(
                            usesSHA384: negotiatedSuite.usesSHA384,
                            secret: resMaster,
                            label: "resumption",
                            context: nonceSpan,
                            length: negotiatedSuite.hashLength
                        )
                        resumptionMasterSecret = consume resMaster
                        let ticketBytes = [UInt8](capacity: ticketLen) { out in
                            for i in 0..<ticketLen { out.append(body[ticketStart &+ i]) }
                        }
                        pendingResumptionTicket = TLSResumptionTicket(
                            cipherSuite: negotiatedSuite,
                            ticketLifetime: lifetime,
                            ticketAgeAdd: ageAdd,
                            ticket: ticketBytes,
                            psk: consume psk
                        )
                    }
                }
            } else {
                throw .handshakeProtocolError
            }
        }
    }

    // MARK: - Noncopyable Optional Traffic Helpers

    private mutating func openServerHS(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLSError) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard var st = serverHS.take() else { throw .invalidState }
        let res = try st.openRecord(aad5: aad5, payload: payload)
        serverHS = consume st
        return res
    }

    private mutating func openServerApp(aad5: borrowing Span<UInt8>, payload: borrowing Span<UInt8>) throws(TLSError) -> (contentType: UInt8, plaintext: [UInt8]) {
        guard var st = serverApp.take() else { throw .invalidState }
        let res = try st.openRecord(aad5: aad5, payload: payload)
        serverApp = consume st
        return res
    }

    private mutating func sealClientApp(contentType: UInt8, plaintext: borrowing Span<UInt8>) throws(TLSError) -> [UInt8] {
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

    private mutating func computeSharedSecret(serverGroup: TLSKeyExchangeGroup, serverKeyShare: borrowing Span<UInt8>) throws(TLSError) -> SharedSecret {
        switch serverGroup {
        case .x25519:
            guard let priv = x25519Private.take(),
                  let serverPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverKeyShare)
            else { throw .handshakeProtocolError }
            do { return try priv.sharedSecretFromKeyAgreement(with: serverPub) }
            catch { throw .handshakeProtocolError }
        case .secp256r1:
            guard let priv = p256Private.take() else { throw .handshakeProtocolError }
            do { return try priv.sharedSecret(withPeerSEC1: serverKeyShare) }
            catch { throw .handshakeProtocolError }
        case .secp384r1:
            guard let priv = p384Private.take() else { throw .handshakeProtocolError }
            do { return try priv.sharedSecret(withPeerSEC1: serverKeyShare) }
            catch { throw .handshakeProtocolError }
        case .x25519MLKEM768:
            guard let priv = pqHybridPrivate.take() else { throw .handshakeProtocolError }
            do { return try priv.sharedSecret(serverKeyShare: serverKeyShare) }
            catch { throw .handshakeProtocolError }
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
        pqHybridPrivate = nil
        handshakeSecret = nil
        clientHSSecret = nil
        serverHSSecret = nil
        resumptionMasterSecret = nil
        clientHS = nil
        serverHS = nil
        clientApp = nil
        serverApp = nil
        pendingResumptionTicket = nil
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

    private mutating func popRawRecord(maxBodyLen: Int) throws(TLSError) -> RawRecord? {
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

    static func cloneKey(_ key: borrowing SymmetricKey) -> SymmetricKey {
        SymmetricKey(data: key.span)
    }

    private static func popHandshakeMessage(from buffer: inout [UInt8]) throws(TLSError) -> HandshakeMessage? {
        guard buffer.count >= 4 else { return nil }
        let len = (Int(buffer[1]) &<< 16) | (Int(buffer[2]) &<< 8) | Int(buffer[3])
        // Long chains of certificates have some 10 KB.
        guard len <= 1 &<< 17 else { throw .recordTooLarge }
        guard buffer.count >= 4 &+ len else { return nil }
        let full = Array(buffer[0..<(4 &+ len)])
        let body = Array(buffer[4..<(4 &+ len)])
        let msgType = buffer[0]
        buffer.removeFirst(4 &+ len)
        return HandshakeMessage(msgType: msgType, body: body, fullMessage: full)
    }

    static func appendPlaintextRecord(contentType: UInt8, payload: borrowing Span<UInt8>, into out: inout [UInt8]) {
        out.reserveCapacity(out.count &+ 5 &+ payload.count)
        out.append(contentType)
        out.append(0x03)
        out.append(0x03)
        out.append(UInt8((payload.count >> 8) & 0xFF))
        out.append(UInt8(payload.count & 0xFF))
        for i in 0..<payload.count { out.append(payload[i]) }
    }

    static func appendU16(_ v: UInt16, to out: inout [UInt8]) {
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    }

    private static func buildClientHello(
        configuration: TLSConfiguration,
        clientRandom: [UInt8],
        sessionID: [UInt8],
        primaryGroup: TLSKeyExchangeGroup,
        primaryPublicKey: borrowing Span<UInt8>,
        hybridPQShare: [UInt8]? = nil,
        cookie: [UInt8]? = nil
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.reserveCapacity(hybridPQShare != nil ? 1700 : 384)
        body.append(0x03); body.append(0x03)
        body += clientRandom
        body.append(UInt8(sessionID.count))
        body += sessionID

        appendU16(UInt16(configuration.cipherSuites.count &* 2), to: &body)
        for suite in configuration.cipherSuites {
            appendU16(suite.rawValue, to: &body)
        }
        body.append(0x01); body.append(0x00)

        var exts: [UInt8] = []

        // 1. SNI (0x0000)
        if !configuration.hostname.isEmpty, IPAddress(configuration.hostname) == nil {
            let hostBytes = [UInt8](configuration.hostname.utf8)
            appendU16(0x0000, to: &exts)
            appendU16(UInt16(hostBytes.count &+ 5), to: &exts)
            appendU16(UInt16(hostBytes.count &+ 3), to: &exts)
            exts.append(0x00)
            appendU16(UInt16(hostBytes.count), to: &exts)
            exts += hostBytes
        }

        // 2. supported_versions (0x002B): [0x0304]
        appendU16(0x002B, to: &exts)
        appendU16(3, to: &exts)
        exts.append(2)
        appendU16(0x0304, to: &exts)

        // 3. supported_groups (0x000A)
        var groups: [TLSKeyExchangeGroup] = []
        if configuration.enablePostQuantumHybrid {
            groups.append(.x25519MLKEM768)
        }
        groups.append(.x25519)
        groups.append(.secp256r1)
        groups.append(.secp384r1)
        appendU16(0x000A, to: &exts)
        appendU16(UInt16(2 &+ groups.count &* 2), to: &exts)
        appendU16(UInt16(groups.count &* 2), to: &exts)
        for g in groups { appendU16(g.rawValue, to: &exts) }

        // 4. key_share (0x0033): optional X25519MLKEM768 + primary key share
        var ksEntries: [UInt8] = []
        if let pq = hybridPQShare {
            appendU16(TLSKeyExchangeGroup.x25519MLKEM768.rawValue, to: &ksEntries)
            appendU16(UInt16(pq.count), to: &ksEntries)
            ksEntries += pq
        }
        appendU16(primaryGroup.rawValue, to: &ksEntries)
        appendU16(UInt16(primaryPublicKey.count), to: &ksEntries)
        for i in 0..<primaryPublicKey.count { ksEntries.append(primaryPublicKey[i]) }
        appendU16(0x0033, to: &exts)
        appendU16(UInt16(2 &+ ksEntries.count), to: &exts)
        appendU16(UInt16(ksEntries.count), to: &exts)
        exts += ksEntries

        // 5. signature_algorithms (0x000D)
        let sigAlgs: [UInt16] = [0x0403, 0x0503, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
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
        let cipherSuite: TLSCipherSuite
        let selectedGroup: UInt16
        let serverKeyShare: [UInt8]
        let cookie: [UInt8]?
    }

    private static func parseServerHello(_ b: borrowing Span<UInt8>, sessionID: [UInt8]) throws(TLSError) -> ParsedServerHello {
        guard b.count >= 38 else { throw .handshakeProtocolError }
        let randomSpan = b.extracting(2..<34)
        let isHRR = constantTimeEqual(randomSpan, hrrRandom.span)

        let sessLen = Int(b[34])
        var pos = 35 &+ sessLen
        guard pos &+ 5 <= b.count, b[0] == 3, b[1] == 3, constantTimeEqual(b.extracting(35..<pos), sessionID.span), b[pos &+ 2] == 0 else { throw .handshakeProtocolError }
        let csRaw = (UInt16(b[pos]) &<< 8) | UInt16(b[pos &+ 1])
        guard let suite = TLSCipherSuite(rawValue: csRaw) else { throw .unsupportedCipherSuite }
        pos &+= 3

        let extTotal = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
        pos &+= 2
        let extEnd = pos &+ extTotal
        guard extEnd == b.count else { throw .handshakeProtocolError }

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

    private static func parseEncryptedExtensionsALPN(_ b: borrowing Span<UInt8>) throws(TLSError) -> String? {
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

    private static func parseCertificateMessage(_ b: borrowing Span<UInt8>) throws(TLSError) -> [X509Certificate] {
        guard b.count >= 4 else { throw .handshakeProtocolError }
        let ctxLen = Int(b[0])
        var pos = 1 &+ ctxLen
        guard pos &+ 3 <= b.count else { throw .handshakeProtocolError }
        let listLen = (Int(b[pos]) &<< 16) | (Int(b[pos &+ 1]) &<< 8) | Int(b[pos &+ 2])
        pos &+= 3
        let listEnd = pos &+ listLen
        guard ctxLen == 0, listEnd == b.count else { throw .handshakeProtocolError }

        var certs: [X509Certificate] = []
        while pos &+ 3 <= listEnd {
            let certLen = (Int(b[pos]) &<< 16) | (Int(b[pos &+ 1]) &<< 8) | Int(b[pos &+ 2])
            pos &+= 3
            guard pos &+ certLen &+ 2 <= listEnd else { throw .handshakeProtocolError }
            let certDER = b.extracting(pos..<(pos &+ certLen))
            if let parsed = X509Certificate(der: certDER) {
                certs.append(parsed)
            } else if certs.isEmpty {
                // The first is the server's own. Another one mustn't take its place.
                throw .certificateVerificationFailed
            }
            pos &+= certLen
            let extLen = (Int(b[pos]) &<< 8) | Int(b[pos &+ 1])
            pos &+= 2 &+ extLen
            guard pos <= listEnd else { throw .handshakeProtocolError }
        }
        guard !certs.isEmpty else { throw .certificateVerificationFailed }
        return certs
    }

    private static func verifyCertificateVerify(
        body b: borrowing Span<UInt8>,
        transcriptHash: borrowing Span<UInt8>,
        leafPublicKey: X509PublicKey
    ) throws(TLSError) {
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
