// A certificate, a server in memory, and one on this computer.

import ASN1
import CryptoCore
import CryptoX509
import CTLSNet
import Foundation
import Synchronization
@testable import TLS
@testable import TLSCore
import TLSTypes

struct Identity: Sendable {
    static let seed = [UInt8](repeating: 9, count: 32)
    let der: [UInt8]
    var store: X509TrustStore { X509TrustStore(roots: [X509Certificate(der: der.span)!]) }

    init(from: Int64 = 1_700_000_000, to: Int64 = 4_000_000_000) {
        let seed = Self.seed
        func oid(_ p: UInt...) -> ASN1ObjectIdentifier { try! ASN1ObjectIdentifier(components: p) }
        let ed = oid(1, 3, 101, 112), key = try! Ed25519.Signing.PrivateKey(rawRepresentation: seed.span)
        let mine = [UInt8](capacity: 32) { o in for i in 0..<32 { o.append(key.publicKey.rawBytes[i]) } }
        func name(_ w: inout DERWriter) { w.writeConstructed { $0.writeConstructed(identifier: .set) { $0.writeConstructed { w in w.writeObjectIdentifier(oid(2, 5, 4, 3)); w.writeString("Test") } } } }
        var ca = DERWriter(), names = DERWriter()
        ca.writeConstructed { $0.writeBoolean(true) }
        let local: [UInt8] = [127, 0, 0, 1]
        names.writeConstructed { w in w.writeString("localhost", identifier: .contextSpecific(2, constructed: false)); w.writeTLV(identifier: .contextSpecific(7, constructed: false), value: local.span) }
        let authority = ca.finish(), who = names.finish()
        var tbs = DERWriter()
        tbs.writeConstructed { w in
            w.writeConstructed(identifier: .contextSpecific(0)) { $0.writeInteger(2) }
            w.writeInteger(1)
            w.writeConstructed { $0.writeObjectIdentifier(ed) }
            name(&w)
            w.writeConstructed { w in w.writeTime(epochSeconds: from); w.writeTime(epochSeconds: to) }
            name(&w)
            w.writeConstructed { w in w.writeConstructed { $0.writeObjectIdentifier(ed) }; w.writeBitString(mine.span) }
            w.writeConstructed(identifier: .contextSpecific(3)) { $0.writeConstructed { w in
                w.writeConstructed { w in w.writeObjectIdentifier(oid(2, 5, 29, 19)); w.writeBoolean(true); w.writeOctetString(authority.span) }
                w.writeConstructed { w in w.writeObjectIdentifier(oid(2, 5, 29, 17)); w.writeOctetString(who.span) }
            } }
        }
        let signed = tbs.finish(), signature = key.signature(for: signed.span)
        var all = DERWriter()
        all.writeConstructed { w in w.writeRawBytes(signed.span); w.writeConstructed { $0.writeObjectIdentifier(ed) }; w.writeBitString(signature.span) }
        der = all.finish()
    }

    func server(chain: Int = 1) -> TLSServerSession { TLSServerSession(configuration: TLSServerConfiguration(certificateChainDER: Array(repeating: der, count: chain))) }
    /// One step, with the signature when it is asked for.
    func step(_ s: inout TLSServerSession) throws(TLSError) -> TLSInboundEvent {
        let e = try s.step()
        guard case .capabilityRequired(.signCertificateVerify(let token, let scheme, let content)) = e else { return e }
        let key = try! Ed25519.Signing.PrivateKey(rawRepresentation: Self.seed.span), signature = key.signature(for: content.span)
        return try s.resume(.signature(token: token, scheme: scheme, signatureBytes: [UInt8](capacity: 64) { o in for i in 0..<64 { o.append(signature[i]) } }))
    }
}

/// Answers one connection after the other, and keeps what was asked.
final class LocalServer: Sendable {
    struct Answer: Sendable { var bytes: [UInt8]; var isProper = true; init(_ s: String, isProper: Bool = true) { bytes = Array(s.utf8); self.isProper = isProper }; init(bytes: [UInt8]) { self.bytes = bytes } }
    let port: UInt16
    private let seen = Mutex<[String]>([])
    var requests: [String] { seen.withLock { $0 } }

    init(_ identity: Identity, _ answers: [Answer]) {
        var number = InlineArray<2, UInt8>(repeating: 0), span = number.mutableSpan, raw = span.mutableBytes
        let file = tls_loopback_listen(&raw)
        port = UInt16(number[0]) << 8 | UInt16(number[1])
        Thread.detachNewThread { [self] in
            for a in answers {
                let c = tls_accept(file, 10_000)
                guard c >= 0 else { continue }
                try? serve(c, identity, a)
                tls_fd_close(c)
            }
            tls_fd_close(file)
        }
    }

    private func serve(_ c: Int32, _ identity: Identity, _ a: Answer) throws {
        var s = identity.server(), part = [UInt8](repeating: 0, count: 16384), asked: [UInt8] = []
        func send(_ s: inout TLSServerSession) { var out: [UInt8] = []; s.drainOutbound(into: &out); if !out.isEmpty { _ = tls_fd_write(c, out.span.bytes) } }
        while HTTPHead.end(in: asked.span) == nil {
            var needsMore = false
            switch try identity.step(&s) {
            case .needMoreData: needsMore = true
            case .applicationData(let d): asked += d
            default: break
            }
            send(&s)
            guard needsMore else { continue }
            var span = part.mutableSpan, raw = span.mutableBytes
            let n = tls_fd_read(c, &raw)
            guard n > 0 else { return }
            s.feedInbound(part.span.extracting(first: n))
        }
        seen.withLock { $0.append(String(decoding: asked, as: UTF8.self)) }
        let text = String(decoding: asked, as: UTF8.self), key = text.split(separator: "Sec-WebSocket-Key: ").last.map { $0.prefix { $0 != "\r\n" } } ?? ""
        var bytes = a.bytes
        if text.contains("Upgrade: websocket") {
            bytes = Array("HTTP/1.1 101 OK\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: \(String(decoding: WebSocketCodec.computeAcceptKey(for: Array(key.utf8).span), as: UTF8.self))\r\n\r\n".utf8) + bytes
        }
        for start in stride(from: 0, to: bytes.count, by: 5000) {
            var out = [UInt8](repeating: 0, count: 6000), o = out.mutableSpan
            let n = try s.sealApplicationData(bytes.span.extracting(start..<min(bytes.count, start + 5000)), into: &o)
            _ = tls_fd_write(c, out.span.extracting(first: n).bytes)
        }
        if a.isProper {
            var out = [UInt8](repeating: 0, count: 64), o = out.mutableSpan
            let n = try s.sealCloseNotify(into: &o)
            _ = tls_fd_write(c, out.span.extracting(first: n).bytes)
        }
        // Closing with something unread would throw away what is still on the way.
        shutdown(c, SHUT_WR)
        var span = part.mutableSpan, raw = span.mutableBytes
        while tls_fd_read(c, &raw) > 0 {}
    }
}
