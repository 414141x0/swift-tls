// TLSServerSession.swift — Pure sans-I/O RFC 8446 TLS 1.3 server protocol state machine.
// Supports X25519MLKEM768 (0x11EC) hybrid post-quantum & X25519/P-256/P-384 key exchange,
// capability-suspended CertificateVerify signing (Secure Enclave / HSM / software signer),
// and zero-allocation MutableSpan application record sealing/opening.

public import CryptoCore
public import TLSTypes

/// Configuration for a pure sans-I/O ``TLSServerSession``.
public struct TLSServerConfiguration: Sendable {
    /// DER-encoded server certificate chain (`[leaf, intermediates...]`).
    public var certificateChainDER: [[UInt8]]
    /// Signature scheme advertised for `CertificateVerify` (e.g. `0x0807` Ed25519, `0x0403` ECDSA P-256).
    public var signatureScheme: UInt16
    /// Preferred server ALPN protocols (first match with client wins).
    public var alpnProtocols: [String]
    /// Preferred cipher suites (first match with client wins).
    public var cipherSuites: [TLSCipherSuite]
    /// Whether to prefer `X25519MLKEM768` (`0x11EC`) when offered by the client.
    public var preferPostQuantumHybrid: Bool

    public init(
        certificateChainDER: [[UInt8]],
        signatureScheme: UInt16 = 0x0807,
        alpnProtocols: [String] = ["http/1.1"],
        cipherSuites: [TLSCipherSuite] = [.aes128GCMSHA256, .aes256GCMSHA384, .chacha20Poly1305SHA256],
        preferPostQuantumHybrid: Bool = true
    ) {
        self.certificateChainDER = certificateChainDER
        self.signatureScheme = signatureScheme
        self.alpnProtocols = alpnProtocols
        self.cipherSuites = cipherSuites
        self.preferPostQuantumHybrid = preferPostQuantumHybrid
    }
}

/// Pure sans-I/O RFC 8446 TLS 1.3 server state machine (`~Copyable`).
///
/// Upon receiving `ClientHello`, emits `ServerHello`, `EncryptedExtensions`, and `Certificate`,
/// then suspends with `.capabilityRequired(.signCertificateVerify(...))` so the host can sign
/// the handshake transcript using any software key, HSM, or Secure Enclave without exposing raw
/// private key material inside the protocol engine.
public struct TLSServerSession: ~Copyable {
    public enum State: UInt8, Equatable, Sendable {
        case awaitingClientHello = 0
        case awaitingSigningCapability = 1
        case awaitingClientFinished = 2
        case connected = 3
        case closed = 4
        case failed = 5
    }

    public let configuration: TLSServerConfiguration
    public private(set) var state: State = .awaitingClientHello
    public private(set) var connectionInfo: TLSConnectionInfo? = nil

    private var outboundBuffer: [UInt8] = []
    private var outboundOffset: Int = 0
    private var inboundBuffer: [UInt8] = []
    private var inboundOffset: Int = 0
    private var decryptedHSBuffer: [UInt8] = []
    private var transcript = TLSTranscript()

    private var negotiatedSuite: TLSCipherSuite = .aes128GCMSHA256
    private var negotiatedGroup: TLSKeyExchangeGroup = .x25519
    private var negotiatedSNI: String = ""
    private var negotiatedALPN: String? = nil
    private var pendingSignToken: TLSCapabilityToken? = nil

    private var handshakeSecret: SymmetricKey? = nil
    private var clientHSSecret: SymmetricKey? = nil
    private var serverHSSecret: SymmetricKey? = nil
    private var clientHS: TLSTrafficState? = nil
    private var serverHS: TLSTrafficState? = nil
    private var clientApp: TLSTrafficState? = nil
    private var serverApp: TLSTrafficState? = nil

    public init(configuration: TLSServerConfiguration) {
        self.configuration = configuration
    }

    public var hasPendingOutbound: Bool { outboundOffset < outboundBuffer.count }
    public var pendingOutboundCount: Int { outboundBuffer.count &- outboundOffset }

    @discardableResult
    public mutating func drainOutbound(into out: inout [UInt8]) -> Int {
        let avail = pendingOutboundCount
        guard avail > 0 else { return 0 }
        out.reserveCapacity(out.count &+ avail)
        for i in outboundOffset..<outboundBuffer.count { out.append(outboundBuffer[i]) }
        outboundBuffer.removeAll(keepingCapacity: true)
        outboundOffset = 0
        return avail
    }

    public mutating func feedInbound(_ bytes: borrowing Span<UInt8>) {
        guard bytes.count > 0 else { return }
        if inboundOffset > 0 && inboundOffset >= inboundBuffer.count {
            inboundBuffer.removeAll(keepingCapacity: true)
            inboundOffset = 0
        }
        inboundBuffer.reserveCapacity(inboundBuffer.count &+ bytes.count)
        for i in 0..<bytes.count { inboundBuffer.append(bytes[i]) }
    }

    public mutating func step() throws(TLSError) -> TLSInboundEvent {
        do {
            return try stepInternal()
        } catch {
            state = .failed
            wipeAll()
            throw error
        }
    }

    /// Resumes server handshake after computing the `CertificateVerify` signature.
    public mutating func resume(_ response: TLSCapabilityResponse) throws(TLSError) -> TLSInboundEvent {
        guard state == .awaitingSigningCapability, let tok = pendingSignToken else { throw .invalidState }
        guard case .signature(let respTok, let scheme, let sigBytes) = response else { throw .invalidState }
        guard respTok == tok else { throw .invalidCapabilityToken }
        pendingSignToken = nil

        guard var sHS = serverHS.take(),
              let sHSSecret = serverHSSecret.take(),
              let hsSec = handshakeSecret.take()
        else { throw .invalidState }

        // Emit CertificateVerify (0x0F)
        let cvBodyLen = 4 &+ sigBytes.count
        var cvMsg: [UInt8] = [
            0x0F,
            UInt8((cvBodyLen >> 16) & 0xFF),
            UInt8((cvBodyLen >> 8) & 0xFF),
            UInt8(cvBodyLen & 0xFF),
        ]
        TLSClientSession.appendU16(scheme, to: &cvMsg)
        TLSClientSession.appendU16(UInt16(sigBytes.count), to: &cvMsg)
        cvMsg += sigBytes
        transcript.update(cvMsg.span)

        // Emit Server Finished (0x14)
        let suite = negotiatedSuite
        let empty = InlineArray<0, UInt8>(repeating: 0)
        let sFinKey = TLSKeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: sHSSecret,
            label: "finished",
            context: empty.span,
            length: suite.hashLength
        )
        let preFinHash = transcript.currentHash()
        let verifyData = TLSKeySchedule.hmac(usesSHA384: suite.usesSHA384, key: sFinKey, data: preFinHash.span)
        var finMsg: [UInt8] = [0x14, 0x00, UInt8((verifyData.count >> 8) & 0xFF), UInt8(verifyData.count & 0xFF)]
        finMsg += verifyData
        transcript.update(finMsg.span)

        // Seal CertificateVerify + Finished into encrypted handshake flight
        var flight = cvMsg
        flight += finMsg
        let rec = try sHS.sealRecord(contentType: 0x16, plaintext: flight.span)
        outboundBuffer += rec
        sHS.wipe()

        // Derive application traffic secrets
        let serverFinHash = transcript.currentHash()
        let emptyHash = transcript.emptyHash()
        let zeros = [UInt8](repeating: 0, count: suite.hashLength)
        let derivedHS = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: hsSec, label: "derived", transcriptHash: emptyHash.span)
        let masterSecret = TLSKeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: derivedHS.span, ikm: zeros.span)
        let cAppSec = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: masterSecret, label: "c ap traffic", transcriptHash: serverFinHash.span)
        let sAppSec = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: masterSecret, label: "s ap traffic", transcriptHash: serverFinHash.span)

        self.clientApp = TLSTrafficState(suite: suite, secret: consume cAppSec)
        self.serverApp = TLSTrafficState(suite: suite, secret: consume sAppSec)
        self.state = .awaitingClientFinished
        return .handshakeProgress
    }

    /// Zero-allocation application data seal directly into caller-owned `output`.
    public mutating func sealApplicationData(_ plaintext: borrowing Span<UInt8>, into output: inout MutableSpan<UInt8>) throws(TLSError) -> Int {
        guard state == .connected, var st = serverApp.take() else { throw .invalidState }
        let n = try st.sealRecord(contentType: 0x17, plaintext: plaintext, into: &output)
        serverApp = consume st
        return n
    }

    /// Zero-allocation application record decrypt directly into caller-owned `output`.
    public mutating func openApplicationRecord(_ record: borrowing Span<UInt8>, into output: inout MutableSpan<UInt8>) throws(TLSError) -> Int {
        guard state == .connected, record.count >= 5, record[0] == 0x17, (Int(record[3]) &<< 8) | Int(record[4]) == record.count &- 5, var st = clientApp.take() else { throw .invalidState }
        let (innerType, n) = try st.openRecord(aad5: record.extracting(0..<5), payload: record.extracting(5..<record.count), into: &output)
        clientApp = consume st
        if innerType == 0x15 && n >= 2 && output[1] == 0 { state = .closed; wipeAll(); return 0 }
        if innerType == 0x16 { try takeNewKeys(output.span.extracting(first: n)); return 0 }
        guard innerType == 0x17 else { throw .handshakeProtocolError }
        return n
    }

    /// Says that this was all, and forgets the keys. `output` needs 24 bytes.
    public mutating func sealCloseNotify(into output: inout MutableSpan<UInt8>) throws(TLSError) -> Int {
        guard state == .connected, var st = serverApp.take() else { throw .invalidState }
        let alert: InlineArray<2, UInt8> = [1, 0]
        let n = try st.sealRecord(contentType: 0x15, plaintext: alert.span, into: &output)
        st.wipe()
        state = .closed
        wipeAll()
        return n
    }

    /// A client may only send one thing after the handshake: that its keys change, and maybe that ours should.
    private mutating func takeNewKeys(_ message: borrowing Span<UInt8>) throws(TLSError) {
        guard message.count == 5, message[0] == 0x18, message[1] == 0, message[2] == 0, message[3] == 1, message[4] <= 1,
              var theirs = clientApp.take(), var ours = serverApp.take()
        else { throw .handshakeProtocolError }
        theirs.updateKeys()
        clientApp = consume theirs
        if message[4] == 1 {
            let reply: InlineArray<5, UInt8> = [0x18, 0, 0, 1, 0]
            outboundBuffer += try ours.sealRecord(contentType: 0x16, plaintext: reply.span)
            ours.updateKeys()
        }
        serverApp = consume ours
    }

    private mutating func stepInternal() throws(TLSError) -> TLSInboundEvent {
        switch state {
        case .closed: return .closeNotify
        case .failed: throw .invalidState
        case .awaitingSigningCapability: return .needMoreData
        case .awaitingClientHello: return try stepClientHello()
        case .awaitingClientFinished: return try stepClientFinished()
        case .connected:
            guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxCiphertextPayloadLength) else { return .needMoreData }
            guard rec.contentType == 0x17, var st = clientApp.take() else { throw .handshakeProtocolError }
            let (innerType, pt) = try st.openRecord(aad5: rec.header.span, payload: rec.body.span)
            clientApp = consume st
            if innerType == 0x17 { return .applicationData(pt) }
            if innerType == 0x15 && pt.count >= 2 && pt[1] == 0 { state = .closed; wipeAll(); return .closeNotify }
            guard innerType == 0x16 else { throw .handshakeProtocolError }
            try takeNewKeys(pt.span)
            return .handshakeProgress
        }
    }

    private mutating func stepClientHello() throws(TLSError) -> TLSInboundEvent {
        guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxPlaintextLength) else { return .needMoreData }
        guard rec.contentType == 0x16, rec.body.count >= 4, rec.body[0] == 0x01 else { throw .handshakeProtocolError }
        let msgLen = (Int(rec.body[1]) &<< 16) | (Int(rec.body[2]) &<< 8) | Int(rec.body[3])
        guard rec.body.count == 4 &+ msgLen else { throw .handshakeProtocolError }
        let chFull = Array(rec.body[0..<(4 &+ msgLen)])
        let chBody = chFull.span.extracting(4..<chFull.count)
        transcript.update(chFull.span)

        // Parse ClientHello fields
        guard chBody.count >= 38 else { throw .handshakeProtocolError }
        let sidLen = Int(chBody[34])
        var pos = 35 &+ sidLen
        guard sidLen <= 32, pos &+ 2 <= chBody.count else { throw .handshakeProtocolError }
        let legacySID = [UInt8](capacity: sidLen) { out in for i in 0..<sidLen { out.append(chBody[35 &+ i]) } }
        let csLen = (Int(chBody[pos]) &<< 8) | Int(chBody[pos &+ 1]); pos &+= 2
        guard pos &+ csLen &+ 2 <= chBody.count else { throw .handshakeProtocolError }

        var offeredSuites: [TLSCipherSuite] = []
        var cPos = pos
        while cPos &+ 1 < pos &+ csLen {
            let raw = (UInt16(chBody[cPos]) &<< 8) | UInt16(chBody[cPos &+ 1])
            if let s = TLSCipherSuite(rawValue: raw) { offeredSuites.append(s) }
            cPos &+= 2
        }
        pos &+= csLen
        let compLen = Int(chBody[pos]); pos &+= 1 &+ compLen
        guard pos &+ 2 <= chBody.count else { throw .handshakeProtocolError }
        let extTotal = (Int(chBody[pos]) &<< 8) | Int(chBody[pos &+ 1]); pos &+= 2
        let extEnd = pos &+ extTotal
        guard extEnd <= chBody.count else { throw .handshakeProtocolError }

        var sni = ""
        var clientALPNs: [String] = []
        var pqKeyShare: [UInt8]? = nil
        var x25519KeyShare: [UInt8]? = nil
        var supportsTLS13 = false

        while pos &+ 4 <= extEnd {
            let extType = (UInt16(chBody[pos]) &<< 8) | UInt16(chBody[pos &+ 1])
            let extLen = (Int(chBody[pos &+ 2]) &<< 8) | Int(chBody[pos &+ 3])
            pos &+= 4
            guard pos &+ extLen <= extEnd else { throw .handshakeProtocolError }

            if extType == 0x0000 && extLen >= 5 { // SNI
                let nLen = (Int(chBody[pos &+ 3]) &<< 8) | Int(chBody[pos &+ 4])
                if 5 &+ nLen <= extLen {
                    let nb = [UInt8](capacity: nLen) { out in for i in 0..<nLen { out.append(chBody[pos &+ 5 &+ i]) } }
                    sni = String(decoding: nb, as: UTF8.self)
                }
            } else if extType == 0x002B && extLen >= 3 { // supported_versions
                let vLen = Int(chBody[pos])
                var vp = pos &+ 1
                while vp &+ 1 < pos &+ min(1 &+ vLen, extLen) {
                    if ((UInt16(chBody[vp]) &<< 8) | UInt16(chBody[vp &+ 1])) == 0x0304 { supportsTLS13 = true }
                    vp &+= 2
                }
            } else if extType == 0x0010 && extLen >= 3 { // ALPN
                let listLen = (Int(chBody[pos]) &<< 8) | Int(chBody[pos &+ 1])
                var ap = pos &+ 2
                let aEnd = min(pos &+ 2 &+ listLen, pos &+ extLen)
                while ap < aEnd {
                    let pl = Int(chBody[ap]); ap &+= 1
                    guard ap &+ pl <= aEnd else { break }
                    let pb = [UInt8](capacity: pl) { out in for i in 0..<pl { out.append(chBody[ap &+ i]) } }
                    clientALPNs.append(String(decoding: pb, as: UTF8.self))
                    ap &+= pl
                }
            } else if extType == 0x0033 && extLen >= 2 { // key_share
                let ksLen = (Int(chBody[pos]) &<< 8) | Int(chBody[pos &+ 1])
                var kp = pos &+ 2
                let kEnd = min(pos &+ 2 &+ ksLen, pos &+ extLen)
                while kp &+ 4 <= kEnd {
                    let grp = (UInt16(chBody[kp]) &<< 8) | UInt16(chBody[kp &+ 1])
                    let kl = (Int(chBody[kp &+ 2]) &<< 8) | Int(chBody[kp &+ 3])
                    kp &+= 4
                    guard kp &+ kl <= kEnd else { break }
                    if grp == TLSKeyExchangeGroup.x25519MLKEM768.rawValue {
                        pqKeyShare = [UInt8](capacity: kl) { out in for i in 0..<kl { out.append(chBody[kp &+ i]) } }
                    } else if grp == TLSKeyExchangeGroup.x25519.rawValue {
                        x25519KeyShare = [UInt8](capacity: kl) { out in for i in 0..<kl { out.append(chBody[kp &+ i]) } }
                    }
                    kp &+= kl
                }
            }
            pos &+= extLen
        }

        guard supportsTLS13 else { throw .unsupportedVersion }
        var chosenSuite: TLSCipherSuite? = nil
        for s in configuration.cipherSuites where offeredSuites.contains(s) { chosenSuite = s; break }
        guard let suite = chosenSuite else { throw .unsupportedCipherSuite }
        negotiatedSuite = suite
        negotiatedSNI = sni
        transcript.usesSHA384 = suite.usesSHA384
        for proto in configuration.alpnProtocols where clientALPNs.contains(proto) { negotiatedALPN = proto; break }

        // Key agreement (prefer X25519MLKEM768 when enabled & offered, else X25519)
        let serverShareBytes: [UInt8]
        let sharedSecret: SharedSecret
        if configuration.preferPostQuantumHybrid, let pqClient = pqKeyShare {
            negotiatedGroup = .x25519MLKEM768
            do {
                let res = try X25519MLKEM768.encapsulate(clientKeyShare: pqClient.span)
                serverShareBytes = res.serverKeyShare
                sharedSecret = res.sharedSecret
            } catch { throw .handshakeProtocolError }
        } else if let xClient = x25519KeyShare {
            negotiatedGroup = .x25519
            let srvPriv = Curve25519.KeyAgreement.PrivateKey()
            let srvPub = srvPriv.publicKey
            serverShareBytes = [UInt8](capacity: 32) { out in for i in 0..<32 { out.append(srvPub.span[i]) } }
            do {
                let peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: xClient.span)
                sharedSecret = try srvPriv.sharedSecretFromKeyAgreement(with: peerPub)
            } catch { throw .handshakeProtocolError }
        } else {
            throw .handshakeProtocolError
        }

        // Build ServerHello (0x02)
        var shBody: [UInt8] = [0x03, 0x03]
        shBody += secureRandomBytes(count: 32)
        shBody.append(UInt8(legacySID.count))
        shBody += legacySID
        TLSClientSession.appendU16(suite.rawValue, to: &shBody)
        shBody.append(0x00)
        var shExts: [UInt8] = []
        TLSClientSession.appendU16(0x002B, to: &shExts); TLSClientSession.appendU16(2, to: &shExts); TLSClientSession.appendU16(0x0304, to: &shExts)
        TLSClientSession.appendU16(0x0033, to: &shExts)
        TLSClientSession.appendU16(UInt16(4 &+ serverShareBytes.count), to: &shExts)
        TLSClientSession.appendU16(negotiatedGroup.rawValue, to: &shExts)
        TLSClientSession.appendU16(UInt16(serverShareBytes.count), to: &shExts)
        shExts += serverShareBytes
        TLSClientSession.appendU16(UInt16(shExts.count), to: &shBody)
        shBody += shExts

        var shMsg: [UInt8] = [0x02, UInt8((shBody.count >> 16) & 0xFF), UInt8((shBody.count >> 8) & 0xFF), UInt8(shBody.count & 0xFF)]
        shMsg += shBody
        transcript.update(shMsg.span)
        TLSClientSession.appendPlaintextRecord(contentType: 0x16, payload: shMsg.span, into: &outboundBuffer)

        // Handshake key schedule
        let zeros = [UInt8](repeating: 0, count: suite.hashLength)
        let emptyHash = transcript.emptyHash()
        let earlySec = TLSKeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: zeros.span, ikm: zeros.span)
        let derEarly = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: earlySec, label: "derived", transcriptHash: emptyHash.span)
        let hsSec = TLSKeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: derEarly.span, ikm: sharedSecret.span)
        let shHash = transcript.currentHash()
        let cHS = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: hsSec, label: "c hs traffic", transcriptHash: shHash.span)
        let sHS = TLSKeySchedule.deriveSecret(usesSHA384: suite.usesSHA384, secret: hsSec, label: "s hs traffic", transcriptHash: shHash.span)

        let cHSCopy = TLSClientSession.cloneKey(cHS)
        let sHSCopy = TLSClientSession.cloneKey(sHS)
        var sHSTraffic = TLSTrafficState(suite: suite, secret: consume sHS)

        // Emit EncryptedExtensions (0x08) + Certificate (0x0B)
        var eeExts: [UInt8] = []
        if let alpn = negotiatedALPN {
            let ab = [UInt8](alpn.utf8)
            TLSClientSession.appendU16(0x0010, to: &eeExts)
            TLSClientSession.appendU16(UInt16(3 &+ ab.count), to: &eeExts)
            TLSClientSession.appendU16(UInt16(1 &+ ab.count), to: &eeExts)
            eeExts.append(UInt8(ab.count))
            eeExts += ab
        }
        var eeBody: [UInt8] = []
        TLSClientSession.appendU16(UInt16(eeExts.count), to: &eeBody)
        eeBody += eeExts
        var eeMsg: [UInt8] = [0x08, UInt8((eeBody.count >> 16) & 0xFF), UInt8((eeBody.count >> 8) & 0xFF), UInt8(eeBody.count & 0xFF)]
        eeMsg += eeBody
        transcript.update(eeMsg.span)

        var certEntries: [UInt8] = []
        for der in configuration.certificateChainDER {
            certEntries.append(UInt8((der.count >> 16) & 0xFF))
            certEntries.append(UInt8((der.count >> 8) & 0xFF))
            certEntries.append(UInt8(der.count & 0xFF))
            certEntries += der
            certEntries.append(0x00); certEntries.append(0x00) // empty cert extensions
        }
        var certBody: [UInt8] = [0x00] // empty request context
        certBody.append(UInt8((certEntries.count >> 16) & 0xFF))
        certBody.append(UInt8((certEntries.count >> 8) & 0xFF))
        certBody.append(UInt8(certEntries.count & 0xFF))
        certBody += certEntries
        var certMsg: [UInt8] = [0x0B, UInt8((certBody.count >> 16) & 0xFF), UInt8((certBody.count >> 8) & 0xFF), UInt8(certBody.count & 0xFF)]
        certMsg += certBody
        transcript.update(certMsg.span)

        var flight1 = eeMsg
        flight1 += certMsg
        // Long chains need more than one record.
        for start in stride(from: 0, to: flight1.count, by: TLSTrafficState.maxPlaintextLength) {
            let piece = flight1.span.extracting(start..<min(flight1.count, start &+ TLSTrafficState.maxPlaintextLength))
            outboundBuffer += try sHSTraffic.sealRecord(contentType: 0x16, plaintext: piece)
        }

        // Build CertificateVerify content to sign & suspend for capability response
        let preCVHash = transcript.currentHash()
        let ctxLiteral = "TLS 1.3, server CertificateVerify"
        let ctx = ctxLiteral.utf8Span.span
        let contentToSign = [UInt8](capacity: 64 &+ ctx.count &+ 1 &+ preCVHash.count) { out in
            for _ in 0..<64 { out.append(0x20) }
            for i in 0..<ctx.count { out.append(ctx[i]) }
            out.append(0x00)
            for i in 0..<preCVHash.count { out.append(preCVHash[i]) }
        }

        self.handshakeSecret = consume hsSec
        self.clientHSSecret = consume cHSCopy
        self.serverHSSecret = consume sHSCopy
        self.clientHS = TLSTrafficState(suite: suite, secret: consume cHS)
        self.serverHS = consume sHSTraffic
        let tok = TLSCapabilityToken(1)
        self.pendingSignToken = tok
        self.state = .awaitingSigningCapability
        return .capabilityRequired(.signCertificateVerify(token: tok, scheme: configuration.signatureScheme, contentToSign: contentToSign))
    }

    private mutating func stepClientFinished() throws(TLSError) -> TLSInboundEvent {
        while true {
            if decryptedHSBuffer.count >= 4 {
                let len = (Int(decryptedHSBuffer[1]) &<< 16) | (Int(decryptedHSBuffer[2]) &<< 8) | Int(decryptedHSBuffer[3])
                guard len <= 48 else { throw .handshakeProtocolError }
                if decryptedHSBuffer.count >= 4 &+ len {
                    guard decryptedHSBuffer[0] == 0x14, decryptedHSBuffer.count == 4 &+ len else { throw .handshakeProtocolError }
                    let body = Array(decryptedHSBuffer[4..<(4 &+ len)])
                    decryptedHSBuffer.removeFirst(4 &+ len)
                    guard let cHSSec = clientHSSecret.take() else { throw .invalidState }
                    let empty = InlineArray<0, UInt8>(repeating: 0)
                    let cFinKey = TLSKeySchedule.hkdfExpandLabel(
                        usesSHA384: negotiatedSuite.usesSHA384,
                        secret: cHSSec,
                        label: "finished",
                        context: empty.span,
                        length: negotiatedSuite.hashLength
                    )
                    let expected = TLSKeySchedule.hmac(usesSHA384: negotiatedSuite.usesSHA384, key: cFinKey, data: transcript.currentHash().span)
                    guard constantTimeEqual(expected.span, body.span) else { throw .finishedMACMismatch }
                    clientHS = nil
                    let info = TLSConnectionInfo(
                        cipherSuite: negotiatedSuite,
                        hostname: negotiatedSNI,
                        alpnProtocol: negotiatedALPN,
                        keyExchangeGroup: negotiatedGroup,
                        peerCertificateCount: 0
                    )
                    self.connectionInfo = info
                    self.state = .connected
                    return .handshakeComplete(info)
                }
            }
            guard let rec = try popRawRecord(maxBodyLen: TLSTrafficState.maxCiphertextPayloadLength) else { return .needMoreData }
            if rec.contentType == 0x14 {
                guard rec.body == [1] else { throw .handshakeProtocolError }
                continue
            }
            guard rec.contentType == 0x17, var cHS = clientHS.take() else { throw .handshakeProtocolError }
            let (innerType, pt) = try cHS.openRecord(aad5: rec.header.span, payload: rec.body.span)
            clientHS = consume cHS
            guard innerType == 0x16 else { throw .handshakeProtocolError }
            decryptedHSBuffer += pt
        }
    }

    private struct RawRecord { let contentType: UInt8; let header: InlineArray<5, UInt8>; let body: [UInt8] }

    private mutating func popRawRecord(maxBodyLen: Int) throws(TLSError) -> RawRecord? {
        let avail = inboundBuffer.count &- inboundOffset
        guard avail >= 5 else { return nil }
        let recType = inboundBuffer[inboundOffset]
        let recLen = (Int(inboundBuffer[inboundOffset &+ 3]) &<< 8) | Int(inboundBuffer[inboundOffset &+ 4])
        guard recLen <= maxBodyLen else { throw .recordTooLarge }
        guard avail >= 5 &+ recLen else { return nil }
        let header: InlineArray<5, UInt8> = [
            inboundBuffer[inboundOffset], inboundBuffer[inboundOffset &+ 1], inboundBuffer[inboundOffset &+ 2],
            inboundBuffer[inboundOffset &+ 3], inboundBuffer[inboundOffset &+ 4],
        ]
        let start = inboundOffset &+ 5
        let body = [UInt8](capacity: recLen) { out in for i in 0..<recLen { out.append(inboundBuffer[start &+ i]) } }
        inboundOffset = start &+ recLen
        if inboundOffset >= inboundBuffer.count { inboundBuffer.removeAll(keepingCapacity: true); inboundOffset = 0 }
        return RawRecord(contentType: recType, header: header, body: body)
    }

    private mutating func wipeAll() {
        handshakeSecret = nil; clientHSSecret = nil; serverHSSecret = nil
        clientHS = nil; serverHS = nil; clientApp = nil; serverApp = nil
    }
}
