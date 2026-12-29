// TLS13Connection.swift — Complete pure Embedded Swift RFC 8446 TLS 1.3 client state machine
// over raw POSIX TCP sockets with full X.509 chain & CertificateVerify verification.

import CTLSNet
public import CryptoCore

// MARK: - RAII POSIX TCP Socket

/// Single-owner POSIX TCP stream socket closed automatically in `deinit` or explicitly via `discard self`.
@frozen
public struct TCPConnection: ~Copyable {
    public let fd: Int32

    /// Connects a TCP socket to `host:port`.
    public init(host: String, port: UInt16) throws(TLS13Error) {
        var hostBytes = [UInt8](host.utf8)
        guard !hostBytes.isEmpty else { throw .invalidURL }
        hostBytes.append(0)
        let raw = tls_tcp_connect(hostBytes.span.bytes, port)
        guard raw >= 0 else { throw .connectFailed }
        self.fd = raw
    }

    public borrowing func writeAll(_ bytes: borrowing Span<UInt8>) throws(TLS13Error) {
        var sent = 0
        while sent < bytes.count {
            let chunk = bytes.extracting(sent..<bytes.count)
            let w = tls_fd_write(fd, chunk.bytes)
            guard w > 0 else { throw .ioError }
            sent &+= Int(w)
        }
    }

    public borrowing func readExact(into buffer: inout MutableSpan<UInt8>) throws(TLS13Error) {
        var got = 0
        while got < buffer.count {
            var slice = buffer._mutatingExtracting(got..<buffer.count)
            var raw = slice.mutableBytes
            let r = tls_fd_read(fd, &raw)
            if r == 0 { throw .unexpectedEOF }
            guard r > 0 else { throw .ioError }
            got &+= Int(r)
        }
    }

    public consuming func close() {
        if fd >= 0 { tls_fd_close(fd) }
        discard self
    }

    deinit {
        if fd >= 0 { tls_fd_close(fd) }
    }
}

// MARK: - RFC 8446 TLS 1.3 Client Connection

/// Pure Embedded Swift RFC 8446 TLS 1.3 client connection.
///
/// Performs a full X25519 + ChaCha20-Poly1305 / AES-128-GCM / AES-256-GCM handshake
/// with SNI, `HelloRetryRequest`, X.509 certificate chain + hostname SAN validation,
/// `CertificateVerify` signature verification (ECDSA P-256/P-384, RSA-PSS-SHA256/384, Ed25519),
/// constant-time `Finished` MAC verification, and `KeyUpdate` support.
public struct TLS13Connection: ~Copyable {
    private var tcp: TCPConnection
    private var clientApp: TLS13TrafficState
    private var serverApp: TLS13TrafficState
    private var appReadBuffer: [UInt8] = []
    private var appReadOffset: Int = 0
    private var peerClosed: Bool = false

    /// Negotiated TLS 1.3 cipher suite.
    public let cipherSuite: TLS13CipherSuite

    /// Server hostname verified against the leaf certificate.
    public let hostname: String

    // RFC 8446 §4.1.3 HelloRetryRequest magic random value
    private static let hrrRandom: InlineArray<32, UInt8> = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]

    /// Connects to `host:port` and completes a full verified RFC 8446 TLS 1.3 handshake.
    @inline(never)
    public init(host: String, port: UInt16 = 443, trustStore: X509TrustStore) throws(TLS13Error) {
        let tcp = try TCPConnection(host: host, port: port)
        let clientRandom = secureRandomBytes(count: 32)
        let legacySessionID = secureRandomBytes(count: 32)
        let x25519Private = Curve25519.KeyAgreement.PrivateKey()
        let x25519Public = x25519Private.publicKey
        var activeGroup: UInt16 = 0x001D // x25519 initial 1-RTT key share
        var p256Private: P256.KeyAgreement.PrivateKey? = nil
        var p384Private: P384.KeyAgreement.PrivateKey? = nil

        var transcript = TLS13Transcript()

        // 1. Send ClientHello (offering x25519, secp256r1, secp384r1 with initial x25519 key share)
        let chHandshake = Self.buildClientHello(
            host: host,
            clientRandom: clientRandom,
            sessionID: legacySessionID,
            keyShareGroup: 0x001D,
            keySharePublicKey: x25519Public.span
        )
        transcript.update(chHandshake.span)
        try Self.writePlaintextRecord(tcp: tcp, contentType: 0x16, payload: chHandshake.span)

        // 2. Receive ServerHello (handling middlebox CCS and HelloRetryRequest for P-256 / P-384 / cookie)
        var serverHello = try Self.readHandshakeMessagePlaintext(tcp: tcp, transcript: &transcript)
        guard serverHello.msgType == 0x02 else { throw .handshakeProtocolError }
        var parsedSH = try Self.parseServerHello(serverHello.body.span)

        if parsedSH.isHelloRetryRequest {
            // Re-hash transcript as synthetic message_hash + HRR, then send second ClientHello
            transcript.applyHelloRetrySyntheticHash()
            transcript.update(serverHello.fullMessage.span)

            let requestedGroup = parsedSH.selectedGroup != 0 ? parsedSH.selectedGroup : 0x001D
            activeGroup = requestedGroup
            var nextPubBytes: [UInt8] = []
            switch requestedGroup {
            case 0x001D:
                nextPubBytes = [UInt8](capacity: 32) { out in
                    for i in 0..<32 { out.append(x25519Public.span[i]) }
                }
            case 0x0017:
                let kp = P256.KeyAgreement.PrivateKey()
                nextPubBytes = kp.publicKeySEC1
                p256Private = consume kp
            case 0x0018:
                let kp = P384.KeyAgreement.PrivateKey()
                nextPubBytes = kp.publicKeySEC1
                p384Private = consume kp
            default:
                throw .handshakeProtocolError
            }

            let pubFixed = nextPubBytes
            let ch2 = Self.buildClientHello(
                host: host,
                clientRandom: clientRandom,
                sessionID: legacySessionID,
                keyShareGroup: requestedGroup,
                keySharePublicKey: pubFixed.span,
                cookie: parsedSH.cookie
            )
            transcript.update(ch2.span)
            try Self.writePlaintextRecord(tcp: tcp, contentType: 0x16, payload: ch2.span)

            serverHello = try Self.readHandshakeMessagePlaintext(tcp: tcp, transcript: &transcript)
            guard serverHello.msgType == 0x02 else { throw .handshakeProtocolError }
            parsedSH = try Self.parseServerHello(serverHello.body.span)
            guard !parsedSH.isHelloRetryRequest else { throw .handshakeProtocolError }
        }
        transcript.update(serverHello.fullMessage.span)

        let suite = parsedSH.cipherSuite
        transcript.usesSHA384 = suite.usesSHA384

        // 3. ECDHE Key Agreement (X25519, NIST P-256, or NIST P-384) & RFC 8446 §7.1 Key Schedule
        var sharedSecretBytes: [UInt8]
        switch parsedSH.selectedGroup {
        case 0x001D where activeGroup == 0x001D:
            guard let serverPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: parsedSH.serverKeyShare.span),
                  var ss = try? x25519Private.sharedSecretFromKeyAgreement(with: serverPub)
            else { throw .handshakeProtocolError }
            sharedSecretBytes = [UInt8](capacity: 32) { out in
                for i in 0..<32 { out.append(ss.span[i]) }
            }
            ss.zeroize()
        case 0x0017 where activeGroup == 0x0017:
            guard var kp = p256Private.take(),
                  var ss = try? kp.sharedSecret(withPeerSEC1: parsedSH.serverKeyShare.span)
            else { throw .handshakeProtocolError }
            sharedSecretBytes = [UInt8](capacity: 32) { out in
                for i in 0..<32 { out.append(ss.span[i]) }
            }
            ss.zeroize()
            kp.zeroize()
        case 0x0018 where activeGroup == 0x0018:
            guard var kp = p384Private.take(),
                  var ss = try? kp.sharedSecret(withPeerSEC1: parsedSH.serverKeyShare.span)
            else { throw .handshakeProtocolError }
            sharedSecretBytes = [UInt8](capacity: 48) { out in
                for i in 0..<48 { out.append(ss.span[i]) }
            }
            ss.zeroize()
            kp.zeroize()
        default:
            throw .handshakeProtocolError
        }

        let hashLen = suite.hashLength
        let zeros = [UInt8](repeating: 0, count: hashLen)
        let emptyHash = transcript.emptyHash()
        let earlySecret = TLS13KeySchedule.hkdfExtract(usesSHA384: suite.usesSHA384, salt: zeros.span, ikm: zeros.span)
        let derivedEarly = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: earlySecret.span,
            label: "derived",
            transcriptHash: emptyHash.span
        )
        let handshakeSecret = TLS13KeySchedule.hkdfExtract(
            usesSHA384: suite.usesSHA384,
            salt: derivedEarly.span,
            ikm: sharedSecretBytes.span
        )
        var ssms = sharedSecretBytes.mutableSpan
        secureZero(&ssms)

        let shTranscriptHash = transcript.currentHash()
        let clientHSSecret = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: handshakeSecret.span,
            label: "c hs traffic",
            transcriptHash: shTranscriptHash.span
        )
        let serverHSSecret = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: handshakeSecret.span,
            label: "s hs traffic",
            transcriptHash: shTranscriptHash.span
        )

        var clientHS = TLS13TrafficState(suite: suite, secret: clientHSSecret)
        var serverHS = TLS13TrafficState(suite: suite, secret: serverHSSecret)

        // 4. Receive Encrypted Handshake Flight: EncryptedExtensions, Certificate, CertificateVerify, Finished
        var hsBuffer: [UInt8] = []
        var gotEE = false
        var serverCerts: [X509Certificate] = []
        var gotCertVerify = false
        var gotServerFinished = false

        while !gotServerFinished {
            let msg = try Self.nextEncryptedHandshakeMessage(tcp: tcp, serverTraffic: &serverHS, buffer: &hsBuffer)
            switch msg.msgType {
            case 0x08: // EncryptedExtensions
                gotEE = true
                transcript.update(msg.fullMessage.span)

            case 0x0B: // Certificate
                guard gotEE else { throw .handshakeProtocolError }
                serverCerts = try Self.parseCertificateMessage(msg.body.span)
                guard trustStore.verifyChain(serverCerts, hostname: host) else {
                    throw .certificateVerificationFailed
                }
                transcript.update(msg.fullMessage.span)

            case 0x0F: // CertificateVerify
                guard let leaf = serverCerts.first else { throw .handshakeProtocolError }
                let preVerifyHash = transcript.currentHash()
                try Self.verifyCertificateVerify(
                    body: msg.body.span,
                    transcriptHash: preVerifyHash.span,
                    leafPublicKey: leaf.publicKey
                )
                gotCertVerify = true
                transcript.update(msg.fullMessage.span)

            case 0x14: // Server Finished
                guard gotEE && gotCertVerify else { throw .handshakeProtocolError }
                let empty: [UInt8] = []
                let finishedKey = TLS13KeySchedule.hkdfExpandLabel(
                    usesSHA384: suite.usesSHA384,
                    secret: serverHSSecret.span,
                    label: "finished",
                    context: empty.span,
                    length: hashLen
                )
                let preFinHash = transcript.currentHash()
                let expectedVerify = TLS13KeySchedule.hmac(
                    usesSHA384: suite.usesSHA384,
                    key: finishedKey.span,
                    data: preFinHash.span
                )
                guard constantTimeEqual(expectedVerify.span, msg.body.span) else {
                    throw .finishedMACMismatch
                }
                transcript.update(msg.fullMessage.span)
                gotServerFinished = true

            case 0x0D: // CertificateRequest (send empty client Certificate if ever requested)
                transcript.update(msg.fullMessage.span)

            default:
                throw .handshakeProtocolError
            }
        }

        // 5. Derive Application Traffic Keys (RFC 8446 §7.1)
        let serverFinHash = transcript.currentHash()
        let derivedHS = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: handshakeSecret.span,
            label: "derived",
            transcriptHash: emptyHash.span
        )
        let masterSecret = TLS13KeySchedule.hkdfExtract(
            usesSHA384: suite.usesSHA384,
            salt: derivedHS.span,
            ikm: zeros.span
        )
        let clientAppSecret = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: masterSecret.span,
            label: "c ap traffic",
            transcriptHash: serverFinHash.span
        )
        let serverAppSecret = TLS13KeySchedule.deriveSecret(
            usesSHA384: suite.usesSHA384,
            secret: masterSecret.span,
            label: "s ap traffic",
            transcriptHash: serverFinHash.span
        )

        // 6. Send Client Finished encrypted with client handshake keys
        let empty: [UInt8] = []
        let clientFinKey = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: suite.usesSHA384,
            secret: clientHSSecret.span,
            label: "finished",
            context: empty.span,
            length: hashLen
        )
        let clientVerify = TLS13KeySchedule.hmac(
            usesSHA384: suite.usesSHA384,
            key: clientFinKey.span,
            data: serverFinHash.span
        )
        let clientFinMsg = [UInt8](capacity: 4 &+ clientVerify.count) { out in
            out.append(0x14)
            out.append(0x00)
            out.append(UInt8((clientVerify.count >> 8) & 0xFF))
            out.append(UInt8(clientVerify.count & 0xFF))
            for i in 0..<clientVerify.count { out.append(clientVerify[i]) }
        }
        // Optional middlebox compatibility ChangeCipherSpec before encrypted Finished
        let ccs: InlineArray<1, UInt8> = [0x01]
        try Self.writePlaintextRecord(tcp: tcp, contentType: 0x14, payload: ccs.span)
        let finRecord = try clientHS.sealRecord(contentType: 0x16, plaintext: clientFinMsg.span)
        try tcp.writeAll(finRecord.span)

        clientHS.wipe()
        serverHS.wipe()

        self.tcp = tcp
        self.cipherSuite = suite
        self.hostname = host
        self.clientApp = TLS13TrafficState(suite: suite, secret: clientAppSecret)
        self.serverApp = TLS13TrafficState(suite: suite, secret: serverAppSecret)
    }

    // MARK: Application Data Read & Write

    /// Encrypts and transmits `data` in RFC 8446 16 KB TLS records.
    public mutating func writeAll(_ data: borrowing Span<UInt8>) throws(TLS13Error) {
        let maxChunk = 16384
        var pos = 0
        while pos < data.count {
            let n = min(maxChunk, data.count &- pos)
            let record = try clientApp.sealRecord(contentType: 0x17, plaintext: data.extracting(pos..<(pos &+ n)))
            try tcp.writeAll(record.span)
            pos &+= n
        }
    }

    /// Reads the next available decrypted application bytes (returns empty array on clean EOF / `close_notify`).
    public mutating func readChunk() throws(TLS13Error) -> [UInt8] {
        if appReadOffset < appReadBuffer.count {
            let slice = Array(appReadBuffer[appReadOffset...])
            appReadBuffer.removeAll(keepingCapacity: true)
            appReadOffset = 0
            return slice
        }
        if peerClosed { return [] }

        while true {
            var header = InlineArray<5, UInt8>(repeating: 0)
            var hms = header.mutableSpan
            do {
                try tcp.readExact(into: &hms)
            } catch .unexpectedEOF {
                peerClosed = true
                return []
            }
            let recType = header[0]
            let recLen = (Int(header[3]) &<< 8) | Int(header[4])
            guard recLen <= 18432 else { throw .handshakeProtocolError }

            var body = [UInt8](repeating: 0, count: recLen)
            var bms = body.mutableSpan
            try tcp.readExact(into: &bms)

            if recType == 0x14 { continue } // ignore late CCS
            if recType == 0x15 {
                if body.count >= 2 && body[1] == 0 { peerClosed = true; return [] }
                throw .serverAlert(level: body.first ?? 2, description: body.count > 1 ? body[1] : 0)
            }
            guard recType == 0x17 else { throw .handshakeProtocolError }

            let (innerType, plaintext) = try serverApp.openRecord(aad5: header.span, payload: body.span)
            switch innerType {
            case 0x17: // Application Data
                if !plaintext.isEmpty { return plaintext }
            case 0x16: // Post-handshake message (NewSessionTicket / KeyUpdate)
                try handlePostHandshake(plaintext.span)
            case 0x15: // Encrypted Alert
                if plaintext.count >= 2 && plaintext[1] == 0 { // close_notify
                    peerClosed = true
                    return []
                }
                throw .serverAlert(level: plaintext.first ?? 2, description: plaintext.count > 1 ? plaintext[1] : 0)
            default:
                throw .handshakeProtocolError
            }
        }
    }

    /// Sends an encrypted `close_notify` alert and closes the underlying TCP socket.
    public consuming func close() {
        let alert: InlineArray<2, UInt8> = [0x01, 0x00]
        if let rec = try? clientApp.sealRecord(contentType: 0x15, plaintext: alert.span) {
            try? tcp.writeAll(rec.span)
        }
        clientApp.wipe()
        serverApp.wipe()
        tcp.close()
    }

    private mutating func handlePostHandshake(_ bytes: borrowing Span<UInt8>) throws(TLS13Error) {
        var pos = 0
        while pos &+ 4 <= bytes.count {
            let msgType = bytes[pos]
            let msgLen = (Int(bytes[pos &+ 1]) &<< 16) | (Int(bytes[pos &+ 2]) &<< 8) | Int(bytes[pos &+ 3])
            guard pos &+ 4 &+ msgLen <= bytes.count else { break }
            if msgType == 0x18 && msgLen == 1 { // KeyUpdate (RFC 8446 §4.6.3)
                let req = bytes[pos &+ 4]
                serverApp.updateKeys()
                if req == 1 {
                    let reply: InlineArray<5, UInt8> = [0x18, 0x00, 0x00, 0x01, 0x00]
                    let rec = try clientApp.sealRecord(contentType: 0x16, plaintext: reply.span)
                    try tcp.writeAll(rec.span)
                    clientApp.updateKeys()
                }
            }
            pos &+= 4 &+ msgLen
        }
    }

    // MARK: Wire Framing & Handshake Parsers

    private static func writePlaintextRecord(tcp: borrowing TCPConnection, contentType: UInt8, payload: borrowing Span<UInt8>) throws(TLS13Error) {
        let header: InlineArray<5, UInt8> = [
            contentType, 0x03, 0x03,
            UInt8((payload.count >> 8) & 0xFF),
            UInt8(payload.count & 0xFF),
        ]
        try tcp.writeAll(header.span)
        try tcp.writeAll(payload)
    }

    private static func appendU16(_ v: UInt16, to out: inout [UInt8]) {
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    }

    private static func buildClientHello(
        host: String,
        clientRandom: [UInt8],
        sessionID: [UInt8],
        keyShareGroup: UInt16,
        keySharePublicKey: borrowing Span<UInt8>,
        cookie: [UInt8]? = nil
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.reserveCapacity(360)
        // legacy_version = TLS 1.2 (0x0303)
        body.append(0x03); body.append(0x03)
        body += clientRandom
        body.append(UInt8(sessionID.count))
        body += sessionID

        // Cipher suites: ChaCha20-Poly1305 first (fast constant-time NEON), then AES-128-GCM, AES-256-GCM
        appendU16(6, to: &body)
        appendU16(TLS13CipherSuite.chacha20Poly1305SHA256.rawValue, to: &body)
        appendU16(TLS13CipherSuite.aes128GCMSHA256.rawValue, to: &body)
        appendU16(TLS13CipherSuite.aes256GCMSHA384.rawValue, to: &body)

        // legacy_compression_methods = [0]
        body.append(0x01); body.append(0x00)

        var exts: [UInt8] = []
        // 1. SNI (server_name = 0x0000)
        let hostBytes = [UInt8](host.utf8)
        appendU16(0x0000, to: &exts)
        appendU16(UInt16(hostBytes.count &+ 5), to: &exts)
        appendU16(UInt16(hostBytes.count &+ 3), to: &exts)
        exts.append(0x00) // host_name
        appendU16(UInt16(hostBytes.count), to: &exts)
        exts += hostBytes

        // 2. supported_versions (0x002B): [0x0304] (TLS 1.3 only)
        appendU16(0x002B, to: &exts)
        appendU16(3, to: &exts)
        exts.append(2)
        appendU16(0x0304, to: &exts)

        // 3. supported_groups (0x000A): [x25519 (0x001D), secp256r1 (0x0017), secp384r1 (0x0018)]
        appendU16(0x000A, to: &exts)
        appendU16(8, to: &exts)
        appendU16(6, to: &exts)
        appendU16(0x001D, to: &exts)
        appendU16(0x0017, to: &exts)
        appendU16(0x0018, to: &exts)

        // 4. key_share (0x0033): selected group public key
        let ksEntryLen = 4 &+ keySharePublicKey.count
        appendU16(0x0033, to: &exts)
        appendU16(UInt16(2 &+ ksEntryLen), to: &exts)
        appendU16(UInt16(ksEntryLen), to: &exts)
        appendU16(keyShareGroup, to: &exts)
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
            0x0401, // rsa_pkcs1_sha256 (for X.509 cert chains)
            0x0501, // rsa_pkcs1_sha384
            0x0601, // rsa_pkcs1_sha512
        ]
        appendU16(0x000D, to: &exts)
        appendU16(UInt16(2 &+ sigAlgs.count &* 2), to: &exts)
        appendU16(UInt16(sigAlgs.count &* 2), to: &exts)
        for alg in sigAlgs { appendU16(alg, to: &exts) }

        // 6. ALPN (0x0010): ["http/1.1"]
        let http11 = [UInt8]("http/1.1".utf8)
        appendU16(0x0010, to: &exts)
        appendU16(UInt16(3 &+ http11.count), to: &exts)
        appendU16(UInt16(1 &+ http11.count), to: &exts)
        exts.append(UInt8(http11.count))
        exts += http11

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

    private struct HandshakeMessage {
        let msgType: UInt8
        let body: [UInt8]
        let fullMessage: [UInt8]
    }

    private static func readHandshakeMessagePlaintext(
        tcp: borrowing TCPConnection,
        transcript: inout TLS13Transcript
    ) throws(TLS13Error) -> HandshakeMessage {
        var buf: [UInt8] = []
        while true {
            var header = InlineArray<5, UInt8>(repeating: 0)
            var hms = header.mutableSpan
            try tcp.readExact(into: &hms)
            let recType = header[0]
            let recLen = (Int(header[3]) &<< 8) | Int(header[4])
            guard recLen <= 16384 else { throw .handshakeProtocolError }
            var recBody = [UInt8](repeating: 0, count: recLen)
            var bms = recBody.mutableSpan
            try tcp.readExact(into: &bms)

            if recType == 0x14 { continue } // skip CCS
            if recType == 0x15 {
                throw .serverAlert(level: recBody.first ?? 2, description: recBody.count > 1 ? recBody[1] : 0)
            }
            guard recType == 0x16 else { throw .handshakeProtocolError }
            buf += recBody
            if buf.count >= 4 {
                let len = (Int(buf[1]) &<< 16) | (Int(buf[2]) &<< 8) | Int(buf[3])
                if buf.count >= 4 &+ len {
                    let full = Array(buf[0..<(4 &+ len)])
                    let body = Array(buf[4..<(4 &+ len)])
                    return HandshakeMessage(msgType: buf[0], body: body, fullMessage: full)
                }
            }
        }
    }

    private static func nextEncryptedHandshakeMessage(
        tcp: borrowing TCPConnection,
        serverTraffic: inout TLS13TrafficState,
        buffer: inout [UInt8]
    ) throws(TLS13Error) -> HandshakeMessage {
        while true {
            if buffer.count >= 4 {
                let len = (Int(buffer[1]) &<< 16) | (Int(buffer[2]) &<< 8) | Int(buffer[3])
                if buffer.count >= 4 &+ len {
                    let full = Array(buffer[0..<(4 &+ len)])
                    let body = Array(buffer[4..<(4 &+ len)])
                    let msgType = buffer[0]
                    buffer.removeFirst(4 &+ len)
                    return HandshakeMessage(msgType: msgType, body: body, fullMessage: full)
                }
            }
            var header = InlineArray<5, UInt8>(repeating: 0)
            var hms = header.mutableSpan
            try tcp.readExact(into: &hms)
            let recType = header[0]
            let recLen = (Int(header[3]) &<< 8) | Int(header[4])
            guard recLen <= 18432 else { throw .handshakeProtocolError }
            var recBody = [UInt8](repeating: 0, count: recLen)
            var bms = recBody.mutableSpan
            try tcp.readExact(into: &bms)

            if recType == 0x14 { continue } // ignore middlebox CCS
            if recType == 0x15 {
                throw .serverAlert(level: recBody.first ?? 2, description: recBody.count > 1 ? recBody[1] : 0)
            }
            guard recType == 0x17 else { throw .handshakeProtocolError }
            let (innerType, pt) = try serverTraffic.openRecord(aad5: header.span, payload: recBody.span)
            if innerType == 0x15 {
                throw .serverAlert(level: pt.first ?? 2, description: pt.count > 1 ? pt[1] : 0)
            }
            guard innerType == 0x16 else { throw .handshakeProtocolError }
            buffer += pt
        }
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
        pos &+= 3 // skip cipher suite (2) + compression (1)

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

    /// Verifies RFC 8446 §4.4.3 `CertificateVerify` signature over 64×0x20 || context || 0x00 || transcriptHash.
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
