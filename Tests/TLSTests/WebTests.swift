import ByteCodecs
import CryptoCore
import Foundation
import Testing
@testable import TLS
import TLSCore

@Suite(.serialized) struct WebTests {
    @Test func `addresses are read as they are sent`() throws {
        for (url, name, path) in [("https://a.b", "a.b", "/"), ("HTTPS://A.b:8443/X?y=/#z", "a.b:8443", "/X?y=/"), ("https://a?b", "a", "/?b"), ("https://[::1]:9/", "[::1]:9", "/")] {
            let w = try #require(WebAddress(url, scheme: "https"))
            #expect(w.name == name && w.path == path)
        }
        for bad in ["", "http://a.b", "https://", "https:///x", "https://a b/", "https://a/\r\nX: y", "https://good.com@evil.com/", "https://a:0/", "https://a:65536/", "https://a:9x/", "https://[1.2.3.4]/", "https://é.fr/"] {
            #expect(WebAddress(bad, scheme: "https") == nil, "\(bad)")
        }
        let here = try #require(WebAddress("https://a.b:81/c/d?e", scheme: "https"))
        for (to, url) in [("/x", "https://a.b:81/x"), ("x", "https://a.b:81/c/x"), ("?x", "https://a.b:81/c/d?x"), ("//x/y", "https://x/y"), ("https://x/y", "https://x/y")] {
            #expect(here.following(to) == WebAddress(url, scheme: "https"), "\(to)")
        }
        for no in ["http://a.b/", "file:///etc", "javascript:x", "", "/\n"] { #expect(here.following(no) == nil) }
    }

    func read(_ all: [UInt8], by k: Int, limit: Int = 1000, isProper: Bool = false) throws(TLSError) -> [UInt8] {
        var r = HTTPReader(maxBytes: limit)
        for i in stride(from: 0, to: all.count, by: k) where !r.isDone { try r.take(Array(all[i..<min(all.count, i + k)])) }
        if !r.isDone { try r.end(isProper: isProper) }
        return try r.unpacked()
    }
    @Test func `a body is whole, or it is an error`() throws {
        let plain = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello", chunks = "HTTP/1.1 103 Early\r\nLink: x\r\n\r\nHTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nHel\r\n02\r\nlo\r\n0\r\nT: x\r\n\r\n"
        for text in [plain, chunks] {
            let all = Array(text.utf8)
            for k in 1...all.count {
                let body = try read(all, by: k)
                #expect(body == Array("Hello".utf8))
            }
            for cut in 0..<all.count { #expect(throws: TLSError.unexpectedEOF) { _ = try read(Array(all[..<cut]), by: 7) } }
        }
        let open = Array("HTTP/1.1 200 OK\r\n\r\nHello".utf8), whole = try read(open, by: 9, isProper: true)
        #expect(whole.count == 5)
        #expect(throws: TLSError.unexpectedEOF) { _ = try read(open, by: 9) }
        #expect(throws: TLSError.responseTooLarge) { _ = try read(Array(plain.utf8), by: 9, limit: 4) }
        #expect(throws: TLSError.responseTooLarge) { _ = try read(Array(chunks.utf8), by: 9, limit: 4) }
        for bad in ["HTTP/1.1 2x0 OK\r\n\r\n", "SSH-2.0-OpenSSH\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n", "HTTP/1.1 200 OK\r\n : x\r\n\r\n"] {
            #expect(throws: TLSError.httpProtocolError, "\(bad)") { _ = try read(Array(bad.utf8), by: 99, isProper: true) }
        }
        let zeros = Brotli.compress([UInt8](repeating: 0, count: 900)), packed = Array("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: \(zeros.count)\r\n\r\n".utf8) + zeros
        let out = try read(packed, by: 99)
        #expect(out.count == 900)
        #expect(throws: TLSError.httpProtocolError) { _ = try read(packed, by: 99, limit: 899) }
    }

    func send(_ s: LocalServer, _ i: Identity, _ headers: [HTTPHeader] = [], method: String = "GET", body: [UInt8] = []) throws(TLSError) -> HTTPSResponse {
        try HTTPSClient.send(method: method, url: "https://localhost:\(s.port)/a", headers: headers, body: body, authorization: "secret", trustStore: i.store)
    }
    @Test func `requests go where they should, with what they may`() throws {
        let i = Identity(), big = String(repeating: "x", count: 50_000)
        let s = LocalServer(i, [.init("HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n" + big), .init("HTTP/1.1 302 Go\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"), .init("HTTP/1.1 200 OK\r\nX-Y: z\r\n\r\nok"), .init("HTTP/1.1 200 OK\r\n\r\ncut", isProper: false), .init("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ncut")])
        let first = try send(s, i)
        #expect(first.body.count == 50_000)
        let second = try send(s, i, [HTTPHeader(name: "X-Key", value: "k")], method: "POST", body: [65])
        #expect(second.body == Array("ok".utf8) && second.header("x-y") == "z")
        #expect(s.requests[1].hasPrefix("POST /a HTTP/1.1\r\nHost: localhost:\(s.port)\r\n") && s.requests[1].hasSuffix("\r\n\r\nA") && s.requests[1].contains("X-Key: k"))
        #expect(s.requests[2].hasPrefix("GET /b HTTP/1.1") && s.requests[2].contains("Authorization: secret") && s.requests[2].contains("X-Key: k"))
        #expect(throws: TLSError.unexpectedEOF) { _ = try send(s, i) }
        #expect(throws: TLSError.unexpectedEOF) { _ = try send(s, i) }

        let there = LocalServer(i, [.init("HTTP/1.1 200 OK\r\n\r\n")]), away = LocalServer(i, [.init("HTTP/1.1 307 Go\r\nLocation: https://127.0.0.1:\(there.port)/c\r\n\r\n")])
        _ = try send(away, i, [HTTPHeader(name: "Cookie", value: "k"), HTTPHeader(name: "Accept", value: "text/plain")])
        #expect(!there.requests[0].contains("secret") && !there.requests[0].contains("Cookie") && there.requests[0].contains("Accept: text/plain"))
        for bad in [HTTPHeader(name: "A", value: "b\r\nC: d"), HTTPHeader(name: "A b", value: ""), HTTPHeader(name: "Host", value: "x")] { #expect(throws: TLSError.invalidRequest) { _ = try send(s, i, [bad]) } }
    }
    @Test func `certificates that ran out aren't trusted, without being asked`() throws {
        for i in [Identity(to: 1_750_000_000), Identity(from: 3_900_000_000)] {
            let s = LocalServer(i, [.init("HTTP/1.1 200 OK\r\n\r\n"), .init("")])
            #expect(throws: TLSError.certificateVerificationFailed) { _ = try send(s, i) }
            do { _ = try WebSocketConnection(url: "wss://localhost:\(s.port)", trustStore: i.store); Issue.record("trusted") } catch { #expect(error == .tls(.certificateVerificationFailed)) }
        }
    }

    func frame(_ o: WebSocketOpcode, _ p: [UInt8], fin: Bool = true, mask: Bool = false) -> [UInt8] { WebSocketCodec.encodeFrame(opcode: o, payload: p.span, fin: fin, maskKey: mask ? [1, 2, 3, 4] : nil) }
    @Test func `messages come whole, and what isn't right ends it`() throws {
        let i = Identity(), close = WebSocketCodec.encodeClosePayload(code: 4004, reason: "why"), long = [UInt8](repeating: 65, count: 70_000)
        let s = LocalServer(i, [.init(bytes: frame(.text, [0xC3], fin: false) + frame(.ping, [1]) + frame(.continuation, [0xA9]) + frame(.binary, long) + frame(.close, close))])
        var w = try WebSocketConnection(url: "wss://localhost:\(s.port)/x", trustStore: i.store), all: [WebSocketMessage] = []
        for _ in 0..<3 { if let m = try w.receive(timeoutMilliseconds: 5000) { all.append(m) } }
        #expect(all == [.text("é"), .binary(long), .close(code: 4004, reason: "why")])
        do { _ = try w.receive(); Issue.record("not closed") } catch { #expect(error == .closed) }

        let bad: [([UInt8], WebSocketError)] = [(frame(.text, [65], mask: true), .protocolViolation), (frame(.text, [0xFF]), .invalidText), (frame(.continuation, []), .protocolViolation), (frame(.close, [3]), .protocolViolation),
                                                (frame(.close, [3, 0xED]), .protocolViolation), (frame(.text, [], fin: false) + frame(.text, []), .protocolViolation), (frame(.ping, [], fin: false), .protocolViolation), (frame(.binary, long), .payloadTooLarge), ([0xC1, 0], .protocolViolation)]
        let worse = LocalServer(i, bad.map { .init(bytes: $0.0) })
        for (_, error) in bad {
            var w = try WebSocketConnection(url: "wss://localhost:\(worse.port)/x", maxPayloadBytes: 69_999, trustStore: i.store)
            do { _ = try w.receive(timeoutMilliseconds: 5000); Issue.record("taken") } catch let e { #expect(e == error) }
        }
    }
    @Test func `frames of any length come back`() throws {
        var d = WebSocketFrameDecoder(isServer: true)
        for n in [0, 1, 15, 16, 17, 125, 126, 127, 65535, 65536, 100_000] {
            let p = (0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31) }, wire = frame(.binary, p, mask: true)
            for part in stride(from: 0, to: wire.count, by: 1000) { d.feed(wire.span.extracting(part..<min(wire.count, part + 1000))) }
            let back = try d.nextFrame()
            #expect(back?.payload == p)
        }
        #expect(WebSocketCodec.encodeClosePayload(code: 1000, reason: String(repeating: "é", count: 100)).count == 124)
    }

    @Test func `only the page that was asked logs in`() async throws {
        let l = try LoginListener()
        #expect(l.state.utf8.count == 32 && l.verifier.utf8.count == 64 && l.challenge.utf8.count == 43)
        let base = l.redirect, state = l.state
        async let answers = Self.visit([base + "?code=evil", base + "?code=evil&state=x", base + "?state=\(state)&code=a%2Fb%20c&x=y"])
        let code = l.waitForCode(appName: "<b>", seconds: 10), said = try await answers
        #expect(code == "a/b c" && said == [404, 404, 200])
        for bad in ["file:///Applications", "-a Terminal", "https://a\n", "ssh://x", ""] { #expect(!Browser.open(bad)) }
    }
    @concurrent static func visit(_ urls: [String]) async throws -> [Int] {
        var all: [Int] = []
        for u in urls { all.append((try await URLSession.shared.data(from: URL(string: u)!).1 as! HTTPURLResponse).statusCode) }
        return all
    }
}
