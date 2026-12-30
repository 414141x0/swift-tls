// TLSLiveTest/Main.swift — Pure Embedded Swift verification for TLSTypes, TLSCore
// (RFC 9001 QUIC v1 Initial keys, Client <-> Server X25519MLKEM768 hybrid PQ handshake with
// capability suspension & zero-allocation MutableSpan records, single-buffer TLSOutput),
// and live RFC 8446 TLS 1.3 internet connections!
// ZERO curl, ZERO URLSession, ZERO Apple frameworks, ZERO external dependencies.

import ASN1
import ByteCodecs
import CryptoCore
import CryptoX509
import NetTypes
import TLS
import TLSCore
import TLSTypes

private func fail(_ msg: String) -> Never {
    print("FAIL: \(msg)")
    preconditionFailure(msg)
}

private func expect(_ cond: Bool, _ msg: String) {
    if !cond { fail(msg) }
}

private func hexByte(_ c: UInt8) -> UInt8 {
    if c >= 0x30 && c <= 0x39 { return c &- 0x30 }
    if c >= 0x61 && c <= 0x66 { return c &- 0x61 &+ 10 }
    if c >= 0x41 && c <= 0x46 { return c &- 0x41 &+ 10 }
    fail("Invalid hex char")
}

private func decodeHex(_ s: String) -> [UInt8] {
    let u = [UInt8](s.utf8)
    expect(u.count % 2 == 0, "Hex length must be even")
    var out: [UInt8] = []
    out.reserveCapacity(u.count / 2)
    var i = 0
    while i < u.count {
        out.append((hexByte(u[i]) &<< 4) | hexByte(u[i &+ 1]))
        i &+= 2
    }
    return out
}

private func expectHex(_ span: borrowing Span<UInt8>, _ expectedHex: String, _ label: String) {
    let exp = decodeHex(expectedHex)
    expect(constantTimeEqual(span, exp.span), "\(label) mismatch")
}

/// Synthesizes a valid self-signed Ed25519 X.509v3 CA/leaf certificate using `ASN1.DERWriter`
/// with DNS SAN `"localhost"` and IPv4 SAN `127.0.0.1`.
private func makeSelfSignedEd25519Cert(key: borrowing Ed25519.Signing.PrivateKey, dnsName: String) -> [UInt8] {
    let oidEd25519 = try! ASN1ObjectIdentifier(components: [1, 3, 101, 112])
    let oidCN = try! ASN1ObjectIdentifier(components: [2, 5, 4, 3])
    let oidBasicConstraints = try! ASN1ObjectIdentifier(components: [2, 5, 29, 19])
    let oidSAN = try! ASN1ObjectIdentifier(components: [2, 5, 29, 17])

    // Build TBSCertificate
    var tbs = DERWriter(initialCapacity: 384)
    tbs.writeConstructed(identifier: .sequence) { w in
        // [0] EXPLICIT INTEGER 2 (v3)
        w.writeConstructed(identifier: .contextSpecific(0, constructed: true)) { v in
            v.writeInteger(2)
        }
        // serialNumber
        w.writeInteger(1)
        // signature AlgorithmIdentifier (Ed25519)
        w.writeConstructed(identifier: .sequence) { a in
            a.writeObjectIdentifier(oidEd25519)
        }
        // issuer RDNSequence { CN = dnsName }
        w.writeConstructed(identifier: .sequence) { dn in
            var atv = DERWriter()
            atv.writeConstructed(identifier: .sequence) { s in
                s.writeObjectIdentifier(oidCN)
                s.writeString(dnsName)
            }
            dn.writeSetOf(elements: [atv.finish()])
        }
        // validity: 2025-01-01 .. 2032-01-01
        w.writeConstructed(identifier: .sequence) { val in
            val.writeTime(epochSeconds: 1735689600)
            val.writeTime(epochSeconds: 1956528000)
        }
        // subject RDNSequence { CN = dnsName }
        w.writeConstructed(identifier: .sequence) { dn in
            var atv = DERWriter()
            atv.writeConstructed(identifier: .sequence) { s in
                s.writeObjectIdentifier(oidCN)
                s.writeString(dnsName)
            }
            dn.writeSetOf(elements: [atv.finish()])
        }
        // subjectPublicKeyInfo
        w.writeConstructed(identifier: .sequence) { spki in
            spki.writeConstructed(identifier: .sequence) { a in
                a.writeObjectIdentifier(oidEd25519)
            }
            spki.writeBitString(key.publicKey.span)
        }
        // [3] EXPLICIT Extensions
        w.writeConstructed(identifier: .contextSpecific(3, constructed: true)) { extWrap in
            extWrap.writeConstructed(identifier: .sequence) { exts in
                // BasicConstraints: critical, cA = TRUE
                exts.writeConstructed(identifier: .sequence) { bc in
                    bc.writeObjectIdentifier(oidBasicConstraints)
                    bc.writeBoolean(true)
                    var inner = DERWriter()
                    inner.writeConstructed(identifier: .sequence) { seq in
                        seq.writeBoolean(true)
                    }
                    let innerBytes = inner.finish()
                    bc.writeOctetString(innerBytes.span)
                }
                // SubjectAlternativeName: dNSName = dnsName, iPAddress = 127.0.0.1
                exts.writeConstructed(identifier: .sequence) { san in
                    san.writeObjectIdentifier(oidSAN)
                    var inner = DERWriter()
                    inner.writeConstructed(identifier: .sequence) { seq in
                        let nameBytes = [UInt8](dnsName.utf8)
                        seq.writeTLV(identifier: .contextSpecific(2, constructed: false), value: nameBytes.span)
                        let ip: InlineArray<4, UInt8> = [127, 0, 0, 1]
                        seq.writeTLV(identifier: .contextSpecific(7, constructed: false), value: ip.span)
                    }
                    let innerBytes = inner.finish()
                    san.writeOctetString(innerBytes.span)
                }
            }
        }
    }
    let tbsDER = tbs.finish()
    let sig = key.signature(for: tbsDER.span)

    // Outer Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    var cert = DERWriter(initialCapacity: tbsDER.count &+ 128)
    cert.writeConstructed(identifier: .sequence) { w in
        w.writeRawBytes(tbsDER.span)
        w.writeConstructed(identifier: .sequence) { a in
            a.writeObjectIdentifier(oidEd25519)
        }
        w.writeBitString(sig.span)
    }
    return cert.finish()
}

@main struct TLSLiveTestRunner {
    static func main() {
        // 0. TLSTypes & TLSRecordSizing vocabulary checks
        do {
            expect(TLSAlert.closeNotify.name == "close_notify", "TLSAlert close_notify name")
            expect(TLSAlert.badCertificate.rawValue == 42, "TLSAlert badCertificate raw")
            expect(TLSKeyExchangeGroup.x25519MLKEM768.isPostQuantumHybrid, "X25519MLKEM768 PQ flag")
            expect(!TLSKeyExchangeGroup.x25519.isPostQuantumHybrid, "X25519 classical flag")
            let sni = try! TLSServerName("iosdev.space")
            expect(sni.stringValue == "iosdev.space", "TLSServerName valid")
            let alpn = try! TLSApplicationProtocol("h2")
            expect(alpn.stringValue == "h2", "TLSApplicationProtocol valid")
            let recSize = try! TLSRecordSizing.encryptedApplicationRecordByteCount(plaintextByteCount: 1024)
            expect(recSize == 1024 + 22, "TLSRecordSizing exact encrypted length")
        }
        print("PASS: TLSTypes & TLSRecordSizing vocabulary contracts")

        // 1. Official RFC 9001 Appendix A.1 QUIC v1 Initial Keys test vector!
        do {
            let dcid = decodeHex("8394c8f03e515708")
            let pair = QUICTLSKeySchedule.deriveV1InitialKeys(clientDestinationConnectionID: dcid.span, localRole: .client)
            expectHex(pair.clientKeys.key.span, "1f369613dd76d5467730efcbe3b1a22d", "RFC 9001 client initial key")
            expectHex(pair.clientKeys.iv.span, "fa044b2f42a3fd3b46fb255c", "RFC 9001 client initial iv")
            expectHex(pair.clientKeys.headerProtectionKey.span, "9f50449e04a0e810283a1e9933adedd2", "RFC 9001 client initial hp")
            expectHex(pair.serverKeys.key.span, "cf3a5331653c364c88f0f379b6067e37", "RFC 9001 server initial key")
            expectHex(pair.serverKeys.iv.span, "0ac1493ca1905853b0bba03e", "RFC 9001 server initial iv")
            expectHex(pair.serverKeys.headerProtectionKey.span, "c206b8d9b9f0f37644430b490eeaa314", "RFC 9001 server initial hp")
            let nextSec = QUICTLSKeySchedule.updateTrafficSecret(pair.clientKeys.key, cipherSuite: .aes128GCMSHA256)
            expect(nextSec.byteCount == 32, "QUIC key update length")
        }
        print("PASS: RFC 9001 Appendix A.1 QUIC v1 Initial Key Derivation (client + server key/iv/hp)")

        // 2. Pure sans-I/O TLSCore framing, OutputSpan drain & RFC 8446 bounds
        do {
            let cfg = TLSConfiguration(hostname: "example.com", trustStore: X509TrustStore())
            var session = TLSClientSession(configuration: cfg)
            expect(session.state == .awaitingServerHello, "Initial state must be awaitingServerHello")
            expect(session.hasPendingOutbound, "ClientHello must be queued immediately")

            var chBytes = [UInt8](capacity: session.pendingOutboundCount) { out in
                let drained = session.drainOutbound(into: &out)
                expect(drained > 80, "ClientHello record should exceed 80 bytes")
            }
            expect(!session.hasPendingOutbound, "Outbound buffer must be empty after drain")
            expect(chBytes[0] == 0x16 && chBytes[1] == 0x03 && chBytes[2] == 0x03, "Valid TLS record header")
            expect(chBytes[5] == 0x01, "Handshake type ClientHello (0x01)")

            let payload: [UInt8] = [0x41]
            var threwInvalidState = false
            do {
                try session.writeApplicationData(payload.span)
            } catch .invalidState {
                threwInvalidState = true
            } catch {
                fail("Unexpected error before handshake: \(error.label)")
            }
            expect(threwInvalidState, "writeApplicationData before connect must fail with .invalidState")

            let frag: [UInt8] = [0x16, 0x03, 0x03]
            let ev = try! session.feedAndStep(frag.span)
            if case .needMoreData = ev {} else { fail("3-byte fragment must return .needMoreData") }

            let oversizedHeader: [UInt8] = [0x50, 0x00]
            var threwTooLarge = false
            do {
                _ = try session.feedAndStep(oversizedHeader.span)
            } catch .recordTooLarge {
                threwTooLarge = true
            } catch {
                fail("Expected .recordTooLarge, got \(error.label)")
            }
            expect(threwTooLarge, "Oversized TLS record must fail with .recordTooLarge")
            expect(session.state == .failed, "Failed session must transition to .failed")
            chBytes.removeAll()
        }
        print("PASS: Pure sans-I/O TLSCore framing, OutputSpan drain, fragmentation & RFC 8446 bounds")

        // 3. Full End-to-End In-Memory Client <-> Server TLS 1.3 Handshake with:
        //    - ASN1.DERWriter synthesized Ed25519 X.509v3 certificate
        //    - X25519MLKEM768 (0x11EC) Hybrid Post-Quantum Key Exchange
        //    - Server signing capability suspension (.signCertificateVerify)
        //    - Client deferred trust capability suspension (.verifyPeerTrust)
        //    - Zero-allocation caller-owned MutableSpan sealApplicationData / openApplicationRecord
        //    - Single-buffer borrowed TLSOutput + zero-alloc sealCloseNotify!
        do {
            let serverKey = Ed25519.Signing.PrivateKey()
            let certDER = makeSelfSignedEd25519Cert(key: serverKey, dnsName: "localhost")
            guard let parsedCert = X509Certificate(der: certDER.span) else {
                fail("Failed to parse DERWriter-generated Ed25519 X.509v3 certificate")
            }
            expect(parsedCert.matchesHostname("localhost"), "Generated cert must match DNS SAN localhost")
            expect(parsedCert.matchesHostname("127.0.0.1"), "Generated cert must match IPv4 SAN 127.0.0.1")

            var localTrust = X509TrustStore()
            localTrust.append(parsedCert)

            let clientCfg = TLSConfiguration(
                hostname: "localhost",
                trustStore: localTrust,
                alpnProtocols: ["h2", "http/1.1"],
                cipherSuites: [.aes256GCMSHA384, .aes128GCMSHA256],
                enablePostQuantumHybrid: true,
                deferTrustEvaluation: true
            )
            let serverCfg = TLSServerConfiguration(
                certificateChainDER: [certDER],
                signatureScheme: 0x0807,
                alpnProtocols: ["h2"],
                cipherSuites: [.aes256GCMSHA384, .aes128GCMSHA256],
                preferPostQuantumHybrid: true
            )

            var client = TLSClientSession(configuration: clientCfg)
            var server = TLSServerSession(configuration: serverCfg)

            // Flight 1: ClientHello (with X25519MLKEM768 key_share) -> Server
            var wireC2S: [UInt8] = []
            client.drainOutbound(into: &wireC2S)
            server.feedInbound(wireC2S.span)
            let srvEv1 = try! server.step()
            guard case .capabilityRequired(.signCertificateVerify(let signTok, let scheme, let contentToSign)) = srvEv1 else {
                fail("Server must suspend for CertificateVerify signing capability")
            }
            expect(scheme == 0x0807, "Server signing scheme must be Ed25519 (0x0807)")
            let sig = serverKey.signature(for: contentToSign.span)
            let sigArr = [UInt8](capacity: 64) { out in for i in 0..<64 { out.append(sig[i]) } }
            let srvEv2 = try! server.resume(.signature(token: signTok, scheme: scheme, signatureBytes: sigArr))
            if case .handshakeProgress = srvEv2 {} else { fail("Server resume must yield handshakeProgress") }

            // Flight 2: ServerHello + EncryptedExtensions + Certificate + CertificateVerify + Finished -> Client
            var wireS2C: [UInt8] = []
            server.drainOutbound(into: &wireS2C)
            client.feedInbound(wireS2C.span)

            var sawTrustSuspend = false
            var clientInfo: TLSConnectionInfo? = nil
            while clientInfo == nil {
                let ev = try! client.step()
                switch ev {
                case .handshakeProgress:
                    continue
                case .capabilityRequired(.verifyPeerTrust(let tok, let host, let certs)):
                    sawTrustSuspend = true
                    expect(host == "localhost", "Deferred trust host must be localhost")
                    let eval = localTrust.evaluate(certs, policy: .tlsServer(hostname: host))
                    expect(eval.isTrusted, "Local Ed25519 cert trust evaluation must succeed")
                    _ = try! client.resume(.peerTrust(token: tok, result: eval))
                case .handshakeComplete(let info):
                    clientInfo = info
                default:
                    fail("Unexpected client handshake event")
                }
            }
            expect(sawTrustSuspend, "Client must have suspended for deferred trust evaluation")
            guard let cInfo = clientInfo else { fail("Missing client connection info") }
            expect(cInfo.keyExchangeGroup == .x25519MLKEM768, "Must negotiate X25519MLKEM768 hybrid PQ!")
            expect(cInfo.cipherSuite == .aes256GCMSHA384, "Must negotiate TLS_AES_256_GCM_SHA384")
            expect(cInfo.alpnProtocol == "h2", "Must negotiate ALPN h2")

            // Flight 3: Client Finished -> Server
            wireC2S.removeAll(keepingCapacity: true)
            client.drainOutbound(into: &wireC2S)
            server.feedInbound(wireC2S.span)
            let srvDone = try! server.step()
            guard case .handshakeComplete(let sInfo) = srvDone else {
                fail("Server must complete handshake on Client Finished")
            }
            expect(sInfo.keyExchangeGroup == .x25519MLKEM768, "Server negotiated group must be X25519MLKEM768")

            // Zero-allocation caller-owned MutableSpan application data roundtrip (Client -> Server -> Client)
            let msgText = "Pure Embedded Swift X25519MLKEM768 Post-Quantum TLS 1.3 Zero-Alloc Record!"
            let msgSpan = msgText.utf8Span.span
            var wireRecordBuf = InlineArray<256, UInt8>(repeating: 0)
            var ptDestBuf = InlineArray<256, UInt8>(repeating: 0)

            let sealedLen: Int
            do {
                var wireMS = wireRecordBuf.mutableSpan
                sealedLen = try! client.sealApplicationData(msgSpan, into: &wireMS)
            }
            expect(sealedLen == msgSpan.count + 22, "Sealed record exact length")

            var ptMS = ptDestBuf.mutableSpan
            let openedLen = try! server.openApplicationRecord(wireRecordBuf.span.extracting(first: sealedLen), into: &ptMS)
            expect(openedLen == msgSpan.count, "Decrypted byte count must match")
            expect(constantTimeEqual(ptMS.span.extracting(first: openedLen), msgSpan), "Server zero-alloc decrypted payload mismatch")

            // Server -> Client via single-buffer borrowed TLSOutput
            let replyText = "PQ-ACK-200"
            let replySpan = replyText.utf8Span.span
            let srvSealedLen: Int
            do {
                var srvWireMS = wireRecordBuf.mutableSpan
                srvSealedLen = try! server.sealApplicationData(replySpan, into: &srvWireMS)
            }
            let out = try! client.processInbound(wireRecordBuf.span.extracting(first: srvSealedLen))
            expect(out.applicationDataByteCount == replySpan.count, "TLSOutput app byte count mismatch")
            var matchedBorrowed = false
            out.forEachApplicationData { slice in
                matchedBorrowed = constantTimeEqual(slice, replySpan)
            }
            expect(matchedBorrowed, "TLSOutput borrowed span mismatch")

            // Zero-alloc close_notify
            var closeBuf = InlineArray<32, UInt8>(repeating: 0)
            let closeLen: Int
            do {
                var closeMS = closeBuf.mutableSpan
                closeLen = try! client.sealCloseNotify(into: &closeMS)
            }
            expect(closeLen == TLSRecordSizing.closeNotifyRecordByteCount, "close_notify exact size")
            let srvClose = try! server.openApplicationRecord(closeBuf.span.extracting(first: closeLen), into: &ptMS)
            expect(srvClose == 0 && server.state == .closed, "Server must cleanly close on close_notify")
        }
        print("PASS: In-Memory Client <-> Server TLS 1.3 X25519MLKEM768 PQ + Capability Suspend + Zero-Alloc Records + TLSOutput")

        let rootCount = HTTPSClient.systemTrustStore.count
        print("Loaded \(rootCount) root CAs from /etc/ssl/cert.pem (pure Embedded Swift CryptoX509 X509TrustStore)")
        if rootCount < 50 { fail("Expected system root CA bundle") }

        // 4. Direct TLSConnection inspecting negotiated TLSConnectionInfo + SPKI pin rejection
        do {
            let cfg = TLSConfiguration(hostname: "iosdev.space", trustStore: HTTPSClient.systemTrustStore)
            let conn = try TLSConnection(configuration: cfg, port: 443)
            let info = conn.connectionInfo
            print("iosdev.space handshake: suite=0x\(String(info.cipherSuite.rawValue, radix: 16)) | alpn=\(info.alpnProtocol ?? "none") | group=0x\(String(info.keyExchangeGroup.rawValue, radix: 16)) | certs=\(info.peerCertificateCount)")
            expect(info.peerCertificateCount >= 1, "Expected peer certificate chain")
            conn.close()
        } catch {
            fail("Direct TLSConnection to iosdev.space failed: \(error.label)")
        }

        // 5. Live Post-Quantum Hybrid TLS 1.3 handshake (`X25519MLKEM768`, 0x11EC) to Cloudflare / Mastodon!
        do {
            let pqCfg = TLSConfiguration(
                hostname: "mastodon.social",
                trustStore: HTTPSClient.systemTrustStore,
                enablePostQuantumHybrid: true
            )
            let pqConn = try TLSConnection(configuration: pqCfg, port: 443)
            let info = pqConn.connectionInfo
            print("LIVE PQ handshake (mastodon.social): suite=0x\(String(info.cipherSuite.rawValue, radix: 16)) | group=0x\(String(info.keyExchangeGroup.rawValue, radix: 16)) (\(info.keyExchangeGroup.isPostQuantumHybrid ? "X25519MLKEM768 PQ!" : "classical fallback")) | certs=\(info.peerCertificateCount)")
            expect(info.peerCertificateCount >= 1, "Expected live PQ peer certificate chain")
            pqConn.close()
        } catch {
            fail("Live PQ TLSConnection to mastodon.social failed: \(error.label)")
        }

        // Verify intentional SPKI pin mismatch is rejected during live handshake
        do {
            var badPolicy = CertificateTrustPolicy.tlsServer(hostname: "iosdev.space")
            let empty: [UInt8] = []
            badPolicy.pinnedSPKISHA256 = [SHA256.hash(data: empty.span)]
            let badCfg = TLSConfiguration(hostname: "iosdev.space", trustStore: HTTPSClient.systemTrustStore, trustPolicy: badPolicy)
            var rejected = false
            do {
                let c = try TLSConnection(configuration: badCfg, port: 443)
                c.close()
            } catch .certificateVerificationFailed {
                rejected = true
            } catch {
                fail("Expected .certificateVerificationFailed on bad SPKI pin, got \(error.label)")
            }
            expect(rejected, "Mismatched SPKI pin must fail TLS handshake")
            print("PASS: Live TLS 1.3 SPKI pin mismatch rejection")
        }

        // 6. Live TLS 1.3 HTTPS GETs
        do {
            let r1 = try HTTPSClient.request(url: "https://iosdev.space/api/v1/timelines/public?local=true&limit=2")
            print("iosdev.space: HTTP \(r1.statusCode) | suite=0x\(String(r1.cipherSuite.rawValue, radix: 16)) | body=\(r1.body.count) B")
            guard r1.statusCode == 200, r1.body.count > 100, r1.body[0] == 0x5B else {
                fail("Unexpected iosdev.space response")
            }
        } catch {
            fail("iosdev.space TLS 1.3 failed: \(error.label)")
        }

        do {
            let r2 = try HTTPSClient.request(url: "https://mastodon.social/api/v1/trends/tags?limit=3")
            print("mastodon.social: HTTP \(r2.statusCode) | suite=0x\(String(r2.cipherSuite.rawValue, radix: 16)) | body=\(r2.body.count) B")
            guard r2.statusCode == 200, r2.body.count > 50, r2.body[0] == 0x5B else {
                fail("Unexpected mastodon.social response")
            }
        } catch {
            fail("mastodon.social TLS 1.3 failed: \(error.label)")
        }

        do {
            let r3 = try HTTPSClient.request(url: "https://hachyderm.io/api/v1/trends/tags?limit=2")
            print("hachyderm.io: HTTP \(r3.statusCode) | suite=0x\(String(r3.cipherSuite.rawValue, radix: 16)) | body=\(r3.body.count) B")
            guard r3.statusCode == 200, r3.body.count > 20 else {
                fail("Unexpected hachyderm.io response")
            }
        } catch {
            fail("hachyderm.io TLS 1.3 failed: \(error.label)")
        }

        // 7. Pure Embedded Swift RFC 6455 WebSocket Codec + 16-Byte SIMD XOR Masking + Live Discord Gateway WSS + ZlibStream!
        do {
            let sampleKey = "dGhlIHNhbXBsZSBub25jZQ=="
            let accept = String(decoding: WebSocketCodec.computeAcceptKey(for: sampleKey.utf8Span.span), as: UTF8.self)
            expect(accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455 §1.3 Sec-WebSocket-Accept mismatch")

            let msg = "SIMD16 WebSocket masking roundtrip verification payload across 64+ bytes of UTF-8 text!!"
            let mask: InlineArray<4, UInt8> = [0x37, 0xFA, 0x21, 0x3D]
            let wire = WebSocketCodec.encodeFrame(opcode: .text, payload: msg.utf8Span.span, fin: true, maskKey: mask)
            var dec = WebSocketFrameDecoder(isServer: true)
            // Feed in tiny 7-byte fragments to stress incremental parsing
            var off = 0
            var parsed: WebSocketFrame? = nil
            while off < wire.count {
                let end = min(wire.count, off &+ 7)
                dec.feed(wire.span.extracting(off..<end))
                if let f = try! dec.nextFrame() { parsed = f }
                off = end
            }
            guard let f = parsed else { fail("Failed to decode fragmented WebSocket frame") }
            expect(f.fin && f.opcode == .text, "Decoded WebSocket frame header mismatch")
            expect(String(decoding: f.payload, as: UTF8.self) == msg, "Decoded WebSocket SIMD-unmasked payload mismatch")
            print("PASS: RFC 6455 WebSocketCodec + 16-byte NEON SIMD XOR masking + fragmented decode")

            // Live Discord Gateway v10 WSS + ZlibStream (`compress=zlib-stream`) Op 10 HELLO verification!
            var ws = try WebSocketConnection(url: "wss://gateway.discord.gg/?v=10&encoding=json&compress=zlib-stream")
            var zlib = ZlibStream()
            var helloJSON = ""
            for _ in 0..<5 {
                if let m = try ws.receive(timeoutMilliseconds: 5000) {
                    switch m {
                    case .binary(let raw):
                        if let inflated = try zlib.decompress(raw.span) {
                            helloJSON = String(decoding: inflated, as: UTF8.self)
                            break
                        }
                    case .text(let s):
                        helloJSON = s
                        break
                    case .close(let code, let reason):
                        fail("Discord Gateway closed prematurely: \(code) \(reason)")
                    }
                    if !helloJSON.isEmpty { break }
                }
            }
            let wsInfo = ws.connectionInfo
            ws.close(code: .normalClosure)
            expect(helloJSON.utf8.count > 20, "Expected Discord Gateway Op 10 HELLO JSON")
            print("LIVE Discord Gateway WSS + ZlibStream: suite=0x\(String(wsInfo.cipherSuite.rawValue, radix: 16)) | HELLO=\(helloJSON)")
        } catch {
            fail("Live WebSocket / Discord Gateway verification failed")
        }

        print("PURE EMBEDDED SWIFT TLSTypes + TLSCore + TLS + WEBSOCKET LIVE INTERNET VERIFICATION: ALL PASSED!")
    }
}
