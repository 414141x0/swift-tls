// TLS13LiveTest/Main.swift — Live RFC 8446 TLS 1.3 + HTTPS/1.1 integration test in pure Embedded Swift!
// Connects directly over raw POSIX TCP port 443 to real Mastodon servers with ZERO curl, ZERO URLSession, ZERO Apple frameworks!

import CryptoCore
import TLS13

private func fail(_ msg: String) -> Never {
    print("FAIL: \(msg)")
    preconditionFailure(msg)
}

@main struct TLS13LiveTestRunner {
    static func main() {
        let rootCount = HTTPSClient.systemTrustStore.count
        print("Loaded \(rootCount) root CAs from /etc/ssl/cert.pem (pure Embedded Swift X509TrustStore)")
        if rootCount < 50 { fail("Expected system root CA bundle") }

        // 1. Live TLS 1.3 HTTPS GET to iosdev.space
        do {
            let r1 = try HTTPSClient.request(url: "https://iosdev.space/api/v1/timelines/public?local=true&limit=2")
            print("iosdev.space: HTTP \(r1.statusCode) | suite=0x\(String(r1.cipherSuite.rawValue, radix: 16)) | body=\(r1.body.count) B")
            guard r1.statusCode == 200, r1.body.count > 100, r1.body[0] == 0x5B else {
                fail("Unexpected iosdev.space response")
            }
        } catch {
            fail("iosdev.space TLS 1.3 failed: \(error.label)")
        }

        // 2. Live TLS 1.3 HTTPS GET to mastodon.social
        do {
            let r2 = try HTTPSClient.request(url: "https://mastodon.social/api/v1/trends/tags?limit=3")
            print("mastodon.social: HTTP \(r2.statusCode) | suite=0x\(String(r2.cipherSuite.rawValue, radix: 16)) | body=\(r2.body.count) B")
            guard r2.statusCode == 200, r2.body.count > 50, r2.body[0] == 0x5B else {
                fail("Unexpected mastodon.social response")
            }
        } catch {
            fail("mastodon.social TLS 1.3 failed: \(error.label)")
        }

        // 3. Live TLS 1.3 HTTPS GET to hachyderm.io
        do {
            let r3 = try HTTPSClient.request(url: "https://hachyderm.io/api/v1/trends/tags?limit=2")
            print("hachyderm.io: HTTP \(r3.statusCode) | suite=0x\(String(r3.cipherSuite.rawValue, radix: 16)) | body=\(r3.body.count) B")
            guard r3.statusCode == 200, r3.body.count > 20 else {
                fail("Unexpected hachyderm.io response")
            }
        } catch {
            fail("hachyderm.io TLS 1.3 failed: \(error.label)")
        }

        print("PURE EMBEDDED SWIFT TLS 1.3 LIVE INTERNET VERIFICATION: ALL PASSED!")
    }
}
