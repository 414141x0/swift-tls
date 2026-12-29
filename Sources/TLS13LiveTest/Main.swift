// TLS13LiveTest/Main.swift — Sans-I/O TLS13Core protocol tests + live RFC 8446 TLS 1.3 internet verification!
// Pure Embedded Swift with ZERO curl, ZERO URLSession, ZERO Apple frameworks!

import CryptoCore
import CryptoX509
import TLS13
import TLS13Core

private func fail(_ msg: String) -> Never {
    print("FAIL: \(msg)")
    preconditionFailure(msg)
}

private func expect(_ cond: Bool, _ msg: String) {
    if !cond { fail(msg) }
}

@main struct TLS13LiveTestRunner {
    static func main() {
        // 0. Pure sans-I/O TLS13Core state machine tests (zero sockets!)
        do {
            let cfg = TLSConfiguration(hostname: "example.com", trustStore: X509TrustStore())
            var session = TLSClientSession(configuration: cfg)
            expect(session.state == .awaitingServerHello, "Initial state must be awaitingServerHello")
            expect(session.hasPendingOutbound, "ClientHello must be queued immediately")

            // Drain via OutputSpan (zero-copy)
            var chBytes = [UInt8](capacity: session.pendingOutboundCount) { out in
                let drained = session.drainOutbound(into: &out)
                expect(drained > 80, "ClientHello record should exceed 80 bytes")
            }
            expect(!session.hasPendingOutbound, "Outbound buffer must be empty after drain")
            expect(chBytes[0] == 0x16 && chBytes[1] == 0x03 && chBytes[2] == 0x03, "Valid TLS record header")
            expect(chBytes[5] == 0x01, "Handshake type ClientHello (0x01)")

            // Writing application data before handshake completes must throw .invalidState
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

            // Partial 3-byte fragment must cleanly return .needMoreData
            let frag: [UInt8] = [0x16, 0x03, 0x03]
            let ev = try! session.feedAndStep(frag.span)
            if case .needMoreData = ev {} else { fail("3-byte fragment must return .needMoreData") }

            // Oversized plaintext handshake record (> 16384) must throw .recordTooLarge
            let oversizedHeader: [UInt8] = [0x50, 0x00] // length = 20480 (> 16384)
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
        print("PASS: Pure sans-I/O TLS13Core framing, OutputSpan drain, fragmentation & RFC 8446 bounds")

        let rootCount = HTTPSClient.systemTrustStore.count
        print("Loaded \(rootCount) root CAs from /etc/ssl/cert.pem (pure Embedded Swift CryptoX509 X509TrustStore)")
        if rootCount < 50 { fail("Expected system root CA bundle") }

        // 1. Direct TLS13Connection inspecting negotiated TLSConnectionInfo + SPKI pin rejection
        do {
            let cfg = TLSConfiguration(hostname: "iosdev.space", trustStore: HTTPSClient.systemTrustStore)
            let conn = try TLS13Connection(configuration: cfg, port: 443)
            let info = conn.connectionInfo
            print("iosdev.space handshake: suite=0x\(String(info.cipherSuite.rawValue, radix: 16)) | alpn=\(info.alpnProtocol ?? "none") | group=0x\(String(info.keyExchangeGroup.rawValue, radix: 16)) | certs=\(info.peerCertificateCount)")
            expect(info.peerCertificateCount >= 1, "Expected peer certificate chain")
            conn.close()
        } catch {
            fail("Direct TLS13Connection to iosdev.space failed: \(error.label)")
        }

        // Verify intentional SPKI pin mismatch is rejected during live handshake
        do {
            var badPolicy = CertificateTrustPolicy.tlsServer(hostname: "iosdev.space")
            let empty: [UInt8] = []
            badPolicy.pinnedSPKISHA256 = [SHA256.hash(data: empty.span)]
            let badCfg = TLSConfiguration(hostname: "iosdev.space", trustStore: HTTPSClient.systemTrustStore, trustPolicy: badPolicy)
            var rejected = false
            do {
                let c = try TLS13Connection(configuration: badCfg, port: 443)
                c.close()
            } catch .certificateVerificationFailed {
                rejected = true
            } catch {
                fail("Expected .certificateVerificationFailed on bad SPKI pin, got \(error.label)")
            }
            expect(rejected, "Mismatched SPKI pin must fail TLS handshake")
            print("PASS: Live TLS 1.3 SPKI pin mismatch rejection")
        }

        // 2. Live TLS 1.3 HTTPS GET to iosdev.space
        do {
            let r1 = try HTTPSClient.request(url: "https://iosdev.space/api/v1/timelines/public?local=true&limit=2")
            print("iosdev.space: HTTP \(r1.statusCode) | suite=0x\(String(r1.cipherSuite.rawValue, radix: 16)) | body=\(r1.body.count) B")
            guard r1.statusCode == 200, r1.body.count > 100, r1.body[0] == 0x5B else {
                fail("Unexpected iosdev.space response")
            }
        } catch {
            fail("iosdev.space TLS 1.3 failed: \(error.label)")
        }

        // 3. Live TLS 1.3 HTTPS GET to mastodon.social
        do {
            let r2 = try HTTPSClient.request(url: "https://mastodon.social/api/v1/trends/tags?limit=3")
            print("mastodon.social: HTTP \(r2.statusCode) | suite=0x\(String(r2.cipherSuite.rawValue, radix: 16)) | body=\(r2.body.count) B")
            guard r2.statusCode == 200, r2.body.count > 50, r2.body[0] == 0x5B else {
                fail("Unexpected mastodon.social response")
            }
        } catch {
            fail("mastodon.social TLS 1.3 failed: \(error.label)")
        }

        // 4. Live TLS 1.3 HTTPS GET to hachyderm.io
        do {
            let r3 = try HTTPSClient.request(url: "https://hachyderm.io/api/v1/trends/tags?limit=2")
            print("hachyderm.io: HTTP \(r3.statusCode) | suite=0x\(String(r3.cipherSuite.rawValue, radix: 16)) | body=\(r3.body.count) B")
            guard r3.statusCode == 200, r3.body.count > 20 else {
                fail("Unexpected hachyderm.io response")
            }
        } catch {
            fail("hachyderm.io TLS 1.3 failed: \(error.label)")
        }

        print("PURE EMBEDDED SWIFT TLS13Core + TLS13 LIVE INTERNET VERIFICATION: ALL PASSED!")
    }
}
