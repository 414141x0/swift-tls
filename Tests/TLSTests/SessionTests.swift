import CryptoX509
import Testing
@testable import TLSCore
import TLSTypes

@Suite(.serialized) struct SessionTests {
    static let identity = Identity()

    func client(hybrid: Bool = false, host: String = "localhost", at: Int64 = 1_800_000_000) -> TLSClientSession {
        var policy = CertificateTrustPolicy.tlsServer(hostname: host, evaluationTime: at)
        policy.maxChainDepth = 60
        return TLSClientSession(configuration: TLSConfiguration(hostname: host, trustStore: Self.identity.store, trustPolicy: policy, enablePostQuantumHybrid: hybrid))
    }
    /// What the server answers, with the first message changed.
    func meet(_ c: inout TLSClientSession, _ s: inout TLSServerSession, _ change: (inout [UInt8]) -> Void = { _ in }) throws(TLSError) {
        var wire: [UInt8] = []
        c.drainOutbound(into: &wire)
        s.feedInbound(wire.span)
        _ = try Self.identity.step(&s)
        wire = []
        s.drainOutbound(into: &wire)
        change(&wire)
        c.feedInbound(wire.span)
        while c.connectionInfo == nil { if case .needMoreData = try c.step() { throw .unexpectedEOF } }
        wire = []
        c.drainOutbound(into: &wire)
        s.feedInbound(wire.span)
        guard case .handshakeComplete = try s.step() else { throw .invalidState }
    }
    func pass(_ s: inout TLSServerSession, _ c: inout TLSClientSession, _ text: [UInt8]) throws(TLSError) -> [UInt8] {
        var wire = [UInt8](repeating: 0, count: 20000), w = wire.mutableSpan
        let n = try s.sealApplicationData(text.span, into: &w)
        return try c.processInbound(wire.span.extracting(first: n)).applicationDataBytes
    }

    @Test(arguments: [false, true]) func `both sides understand each other, also with new keys and long chains`(hybrid: Bool) throws {
        var c = client(hybrid: hybrid), s = Self.identity.server(chain: 60)
        try meet(&c, &s)
        #expect(c.connectionInfo?.keyExchangeGroup == (hybrid ? .x25519MLKEM768 : .x25519))
        let long = (0..<100_000).map { UInt8(truncatingIfNeeded: $0 &* 7) }
        for round in 0..<4 {
            try c.writeApplicationData(long.span)
            if round > 0 { try c.initiateKeyUpdate(requestPeerUpdate: round > 1) }
            var wire: [UInt8] = [], got: [UInt8] = []
            c.drainOutbound(into: &wire)
            s.feedInbound(wire.span)
            loop: while true {
                switch try s.step() {
                case .applicationData(let d): got += d
                case .needMoreData: break loop
                default: break
                }
            }
            #expect(got == long)
            wire = []
            s.drainOutbound(into: &wire)
            _ = try c.processInbound(wire.span)
            let back = try pass(&s, &c, Array(long[..<9000]))
            #expect(back == Array(long[..<9000]))
        }
    }

    @Test func `the end is only believed when it is encrypted`() throws {
        var c = client(), s = Self.identity.server()
        try meet(&c, &s)
        let forged: [UInt8] = [0x15, 3, 3, 0, 2, 1, 0]
        c.feedInbound(forged.span)
        do { _ = try c.step(); Issue.record("believed") } catch { #expect(error == .handshakeProtocolError) }

        var c2 = client(), s2 = Self.identity.server(), wire = [UInt8](repeating: 0, count: 64)
        try meet(&c2, &s2)
        var w = wire.mutableSpan
        let n = try s2.sealCloseNotify(into: &w), closed = try c2.processInbound(wire.span.extracting(first: n)).peerClosed
        #expect(closed)
    }

    @Test func `the server's answer has to fit the question`() throws {
        // Byte 5 begins the message, 11 its random number, 43 the length of the session's name, 78 how it is compressed.
        for place in [9, 43, 44, 75, 78] {
            var c = client(), s = Self.identity.server()
            do { try meet(&c, &s) { $0[place] ^= 1 }; Issue.record("\(place) was taken") } catch {}
        }
        for (host, at) in [("example.com", Int64(1_800_000_000)), ("localhost", 4_000_000_001), ("localhost", 1_600_000_000)] {
            var c = client(host: host, at: at), s = Self.identity.server()
            do { try meet(&c, &s); Issue.record("\(host) was trusted") } catch { #expect(error == .certificateVerificationFailed) }
        }
    }

    @Test func `another group can be asked for once`() throws {
        func retry(_ session: [UInt8], _ extensions: [UInt8]) -> [UInt8] {
            let random: [UInt8] = [0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 2, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 7, 0x9E, 9, 0xE2, 0xC8, 0xA8, 0x33, 0x9C]
            let e: [UInt8] = [0, 0x2B, 0, 2, 3, 4] + extensions, body: [UInt8] = [3, 3] + random + [32] + session + [0x13, 1, 0, 0, UInt8(e.count)] + e
            return [0x16, 3, 3, 0, UInt8(body.count + 4), 2, 0, 0, UInt8(body.count)] + body
        }
        // P-256 and P-384 are offered without a key. X25519 was sent already, the last isn't offered, and none changes nothing.
        for (group, isRight) in [([0, 0x17] as [UInt8], true), ([0, 0x18], true), ([0, 0x1D], false), ([0x11, 0xEC], false), ([], false)] {
            var c = client(), hello: [UInt8] = []
            c.drainOutbound(into: &hello)
            let answer = retry(Array(hello[44..<76]), group.isEmpty ? [] : [0, 0x33, 0, 2] + group)
            c.feedInbound(answer.span)
            do {
                _ = try c.step()
                #expect(isRight)
                var second: [UInt8] = []
                c.drainOutbound(into: &second)
                let point: [UInt8] = group == [0, 0x17] ? [0, 0x17, 0, 65, 4] : [0, 0x18, 0, 97, 4]
                #expect(second.contains(point))
                c.feedInbound(answer.span)
                do { _ = try c.step(); Issue.record("asked twice") } catch {}
            } catch { #expect(!isRight) }
        }
    }

    @Test func `no changed byte goes unnoticed, and none crashes`() throws {
        var c = client(), s = Self.identity.server(), all: [UInt8] = []
        try meet(&c, &s) { all = $0 }
        #if DEBUG
        let step = 41, rounds = 100
        #else
        let step = 1, rounds = 5000
        #endif
        for i in stride(from: 0, to: all.count, by: step) where i != 1 && i != 2 { // Those are a version that has to be ignored (RFC 8446, 5.1).
            var c = client(), s = Self.identity.server()
            do { try meet(&c, &s) { $0[i] ^= UInt8(1 << (i % 8)) }; Issue.record("\(i) was taken") } catch {}
        }
        var random = SystemRandomNumberGenerator()
        for _ in 0..<rounds {
            var c = client(), junk = all
            for _ in 0..<4 { junk[Int.random(in: 0..<140, using: &random)] = UInt8.random(in: 0...255, using: &random) }
            do { _ = try c.processInbound(junk.span) } catch {}
            var s = Self.identity.server(), hello: [UInt8] = []
            var c2 = client()
            c2.drainOutbound(into: &hello)
            for _ in 0..<4 { hello[Int.random(in: 5..<hello.count, using: &random)] = UInt8.random(in: 0...255, using: &random) }
            s.feedInbound(hello.span)
            do { _ = try s.step() } catch {}
        }
    }
}
