// HTTPSClient.swift — Pure Embedded Swift HTTP/1.1 client over TLSConnection + ByteCodecs (gzip/deflate).
// Zero curl, zero URLSession, zero Foundation, zero Security.framework.

import ByteCodecs
import CTLSNet
public import CryptoX509
import SIMDKit
public import TLSCore
public import TLSTypes

/// A single HTTP/1.1 header name-value pair.
public struct HTTPHeader: Equatable, Hashable, Sendable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

/// Parsed HTTPS response returned by ``HTTPSClient``.
public struct HTTPSResponse: Sendable {
    public let statusCode: Int
    public let body: [UInt8]
    public let location: String
    public let cipherSuite: TLSCipherSuite
    public let headers: [HTTPHeader]

    public init(
        statusCode: Int,
        body: [UInt8],
        location: String,
        cipherSuite: TLSCipherSuite,
        headers: [HTTPHeader] = []
    ) {
        self.statusCode = statusCode
        self.body = body
        self.location = location
        self.cipherSuite = cipherSuite
        self.headers = headers
    }

    /// Returns the first response header value matching `name` (case-insensitive ASCII).
    public func header(_ name: String) -> String? {
        let needle = name.utf8Span.span
        for h in headers {
            let hs = h.name.utf8Span.span
            guard hs.count == needle.count else { continue }
            var match = true
            for i in 0..<hs.count {
                let a = (hs[i] >= 0x41 && hs[i] <= 0x5A) ? (hs[i] | 0x20) : hs[i]
                let b = (needle[i] >= 0x41 && needle[i] <= 0x5A) ? (needle[i] | 0x20) : needle[i]
                if a != b { match = false; break }
            }
            if match { return h.value }
        }
        return nil
    }
}

/// Pure Embedded Swift HTTPS/1.1 client backed by ``TLSConnection``, ``X509TrustStore``,
/// and `ByteCodecs` (`Inflate.gzip` / `Inflate.zlib`).
public enum HTTPSClient {
    /// Cached root CA store loaded directly from `/etc/ssl/cert.pem` via POSIX `open`/`read`.
    public static let systemTrustStore: X509TrustStore = {
        let path = "/etc/ssl/cert.pem"
        var pathBytes = [UInt8](path.utf8)
        pathBytes.append(0)
        var buf = [UInt8](repeating: 0, count: 1024 * 1024)
        var ms = buf.mutableSpan
        var raw = ms.mutableBytes
        let n = tls_read_file(pathBytes.span.bytes, &raw)
        if n > 0 {
            return X509TrustStore(pemBytes: buf.span.extracting(first: Int(n)))
        }
        return X509TrustStore()
    }()

    /// Current POSIX UNIX epoch time in seconds.
    public static func wallTimeSeconds() -> Int64 {
        tls_wall_time_seconds()
    }

    /// Executes an HTTPS/1.1 request (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`) with arbitrary
    /// headers, raw `Authorization`, and custom `Content-Type` / body bytes over our pure
    /// Embedded Swift TLS 1.3 stack.
    @inline(never)
    public static func send(
        method: String = "GET",
        url: String,
        headers: [HTTPHeader] = [],
        body: [UInt8] = [],
        contentType: String = "application/json",
        authorization: String = "",
        userAgent: String = "SwiftTLS/1.0 (EmbeddedSwift)",
        maxBytes: Int = 4 * 1024 * 1024,
        trustStore: X509TrustStore = systemTrustStore,
        evaluationTime: Int64? = nil
    ) throws(TLSError) -> HTTPSResponse {
        var currentURL = url
        var currentMethod = method
        var currentBody = body
        var currentAuth = authorization

        for _ in 0..<5 {
            guard let parsed = parseHTTPSURL(currentURL) else { throw .invalidURL }
            let policy = CertificateTrustPolicy.tlsServer(hostname: parsed.host, evaluationTime: evaluationTime)
            let config = TLSConfiguration(
                hostname: parsed.host,
                trustStore: trustStore,
                trustPolicy: policy,
                alpnProtocols: ["http/1.1"]
            )
            var conn = try TLSConnection(configuration: config, port: parsed.port)

            let reqBytes = buildHTTPRequest(
                method: currentMethod,
                host: parsed.host,
                path: parsed.path,
                authorization: currentAuth,
                userAgent: userAgent,
                headers: headers,
                body: currentBody,
                contentType: contentType
            )
            try conn.writeAll(reqBytes.span)

            var rawResp: [UInt8] = []
            rawResp.reserveCapacity(16384)
            while rawResp.count < maxBytes &+ 65536 {
                let chunk = try conn.readChunk()
                if chunk.isEmpty { break }
                rawResp += chunk
            }
            let suite = conn.cipherSuite
            conn.close()

            let parsedResp = try decodeHTTPResponse(rawResp.span, cipherSuite: suite)
            if (parsedResp.statusCode == 301 || parsedResp.statusCode == 302 || parsedResp.statusCode == 303 || parsedResp.statusCode == 307 || parsedResp.statusCode == 308),
               !parsedResp.location.isEmpty
            {
                if parsedResp.location.hasPrefix("https://") {
                    // Never leak credentials across origin redirects
                    if let next = parseHTTPSURL(parsedResp.location), next.host != parsed.host {
                        currentAuth = ""
                    }
                    currentURL = parsedResp.location
                } else if parsedResp.location.hasPrefix("/") {
                    currentURL = "https://\(parsed.host)\(parsedResp.location)"
                } else {
                    return parsedResp
                }
                if parsedResp.statusCode == 303 {
                    currentMethod = "GET"
                    currentBody = []
                }
                continue
            }
            return parsedResp
        }
        throw .tooManyRedirects
    }

    /// Convenience HTTPS/1.1 request using Bearer `accessToken` and JSON payload.
    @inline(never)
    public static func request(
        method: String = "GET",
        url: String,
        accessToken: String = "",
        jsonBody: [UInt8] = [],
        maxBytes: Int = 2 * 1024 * 1024,
        trustStore: X509TrustStore = systemTrustStore,
        evaluationTime: Int64? = nil
    ) throws(TLSError) -> HTTPSResponse {
        try send(
            method: method,
            url: url,
            body: jsonBody,
            contentType: "application/json",
            authorization: accessToken.isEmpty ? "" : "Bearer \(accessToken)",
            maxBytes: maxBytes,
            trustStore: trustStore,
            evaluationTime: evaluationTime
        )
    }

    // MARK: OAuth 2.0 Loopback Callback Helpers (Pure POSIX)

    /// Opens an ephemeral loopback OAuth listener on `127.0.0.1:0`.
    public static func startLoopbackOAuthListener() -> (listenFD: Int32, port: UInt16)? {
        var portBuf = InlineArray<2, UInt8>(repeating: 0)
        var ms = portBuf.mutableSpan
        var raw = ms.mutableBytes
        let fd = tls_loopback_listen(&raw)
        let port = (UInt16(portBuf[0]) &<< 8) | UInt16(portBuf[1])
        guard fd >= 0, port > 0 else { return nil }
        return (fd, port)
    }

    /// Closes a loopback OAuth listener descriptor if it was not passed to ``waitForOAuthCode(listenFD:appName:)``.
    public static func closeLoopbackListener(_ fd: Int32) {
        if fd >= 0 { tls_fd_close(fd) }
    }

    /// Launches the system browser to `url` via `posix_spawn("/usr/bin/open")`.
    @discardableResult
    public static func openBrowser(url: String) -> Bool {
        var bytes = [UInt8](url.utf8)
        bytes.append(0)
        return tls_open_browser(bytes.span.bytes)
    }

    /// Waits for the OAuth redirect on `listenFD`, replies with a confirmation page, closes `listenFD`,
    /// and returns the extracted `code` query parameter if present.
    public static func waitForOAuthCode(listenFD: Int32, appName: String = "App") -> String? {
        defer { tls_fd_close(listenFD) }
        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<!doctype html><html><body style='font-family:-apple-system,sans-serif;text-align:center;padding:48px'><h2>Signed in to \(appName)</h2><p>You can close this tab and return to \(appName).</p></body></html>"
        let htmlBytes = [UInt8](html.utf8)
        var reqBuf = [UInt8](repeating: 0, count: 4096)
        var ms = reqBuf.mutableSpan
        var raw = ms.mutableBytes
        let n = tls_loopback_accept_http(listenFD, &raw, htmlBytes.span.bytes)
        guard n > 0 else { return nil }
        let reqConst = reqBuf
        let reqSpan = reqConst.span.extracting(first: Int(n))
        let keyLiteral = "code="
        let key = keyLiteral.utf8Span.span
        var i = 0
        while i &+ key.count < reqSpan.count {
            var match = true
            for k in 0..<key.count where reqSpan[i &+ k] != key[k] { match = false; break }
            if match {
                let start = i &+ key.count
                var end = start
                while end < reqSpan.count {
                    let b = reqSpan[end]
                    if b == 0x26 || b == 0x20 || b == 0x0D || b == 0x0A { break }
                    end &+= 1
                }
                let codeBytes = [UInt8](capacity: end &- start) { out in
                    for j in start..<end { out.append(reqSpan[j]) }
                }
                return String(decoding: codeBytes, as: UTF8.self)
            }
            i &+= 1
        }
        return nil
    }

    // MARK: Internal HTTP/1.1 Codec

    private static func parseHTTPSURL(_ url: String) -> (host: String, port: UInt16, path: String)? {
        let s = url.utf8Span.span
        guard s.count > 8 else { return nil }
        let prefix = "https://".utf8Span.span
        for i in 0..<8 where s[i] != prefix[i] { return nil }
        var slashIdx = s.count
        for i in 8..<s.count where s[i] == 0x2F { slashIdx = i; break }
        let hostPortSpan = s.extracting(8..<slashIdx)
        var colonIdx = hostPortSpan.count
        for i in 0..<hostPortSpan.count where hostPortSpan[i] == 0x3A { colonIdx = i; break }

        let hostBytes = [UInt8](capacity: colonIdx) { out in
            for i in 0..<colonIdx { out.append(hostPortSpan[i]) }
        }
        let host = String(decoding: hostBytes, as: UTF8.self)
        guard !host.isEmpty else { return nil }

        var port: UInt16 = 443
        if colonIdx &+ 1 < hostPortSpan.count {
            var p = 0
            for i in (colonIdx &+ 1)..<hostPortSpan.count {
                let c = hostPortSpan[i]
                guard c >= 0x30 && c <= 0x39 else { return nil }
                p = p &* 10 &+ Int(c &- 0x30)
            }
            if p > 0 && p <= 65535 { port = UInt16(p) }
        }

        let path: String
        if slashIdx < s.count {
            let pBytes = [UInt8](capacity: s.count &- slashIdx) { out in
                for i in slashIdx..<s.count { out.append(s[i]) }
            }
            path = String(decoding: pBytes, as: UTF8.self)
        } else {
            path = "/"
        }
        return (host, port, path)
    }

    private static func buildHTTPRequest(
        method: String,
        host: String,
        path: String,
        authorization: String,
        userAgent: String,
        headers: [HTTPHeader],
        body: [UInt8],
        contentType: String
    ) -> [UInt8] {
        var hasUA = false
        var hasAccept = false
        var hasContentType = false
        for h in headers {
            let ns = h.name.utf8Span.span
            if asciiEqualsCI(ns, "user-agent") { hasUA = true }
            else if asciiEqualsCI(ns, "accept") { hasAccept = true }
            else if asciiEqualsCI(ns, "content-type") { hasContentType = true }
        }

        var req = "\(method) \(path) HTTP/1.1\r\n"
        req += "Host: \(host)\r\n"
        if !hasUA { req += "User-Agent: \(userAgent)\r\n" }
        if !hasAccept { req += "Accept: application/json, image/*, video/*, audio/*, */*;q=0.8\r\n" }
        req += "Accept-Encoding: gzip\r\n"
        if !authorization.isEmpty {
            req += "Authorization: \(authorization)\r\n"
        }
        for h in headers {
            req += "\(h.name): \(h.value)\r\n"
        }
        if !body.isEmpty {
            if !hasContentType && !contentType.isEmpty {
                req += "Content-Type: \(contentType)\r\n"
            }
            req += "Content-Length: \(body.count)\r\n"
        } else if method == "POST" || method == "PUT" || method == "PATCH" {
            req += "Content-Length: 0\r\n"
        }
        req += "Connection: close\r\n\r\n"
        var out = [UInt8](req.utf8)
        if !body.isEmpty { out += body }
        return out
    }

    private static func decodeHTTPResponse(_ raw: borrowing Span<UInt8>, cipherSuite: TLSCipherSuite) throws(TLSError) -> HTTPSResponse {
        // Locate "\r\n\r\n" via 16-byte SIMD scan for '\r'
        var headerEnd = -1
        var scan = 0
        while scan &+ 3 < raw.count {
            guard let cr = raw.bytes.firstByte(from: scan, where: { $0 .== 0x0D }) else { break }
            if cr &+ 3 < raw.count && raw[cr &+ 1] == 0x0A && raw[cr &+ 2] == 0x0D && raw[cr &+ 3] == 0x0A {
                headerEnd = cr &+ 4
                break
            }
            scan = cr &+ 1
        }
        guard headerEnd > 12 else { throw .httpProtocolError }

        // Parse HTTP status code (e.g. "HTTP/1.1 200 OK")
        guard let sp = raw.bytes.firstByte(from: 0, where: { $0 .== 0x20 }), sp &+ 4 <= headerEnd else {
            throw .httpProtocolError
        }
        var status = 0
        for i in 0..<3 {
            let c = raw[sp &+ 1 &+ i]
            guard c >= 0x30 && c <= 0x39 else { throw .httpProtocolError }
            status = status &* 10 &+ Int(c &- 0x30)
        }

        // Parse headers (Location, Transfer-Encoding, Content-Encoding, plus full header list)
        var isChunked = false
        var isGzip = false
        var isDeflate = false
        var location = ""
        var parsedHeaders: [HTTPHeader] = []
        parsedHeaders.reserveCapacity(16)

        var lineStart = 0
        while lineStart < headerEnd &- 2 {
            var lineEnd = lineStart
            while lineEnd < headerEnd &- 1 && !(raw[lineEnd] == 0x0D && raw[lineEnd &+ 1] == 0x0A) { lineEnd &+= 1 }
            let line = raw.extracting(lineStart..<lineEnd)
            if let colon = findColon(line) {
                let name = line.extracting(0..<colon)
                var valStart = colon &+ 1
                while valStart < line.count && (line[valStart] == 0x20 || line[valStart] == 0x09) { valStart &+= 1 }
                let val = line.extracting(valStart..<line.count)

                let nameStr = String(decoding: [UInt8](capacity: name.count) { out in
                    for i in 0..<name.count { out.append(name[i]) }
                }, as: UTF8.self)
                let valStr = String(decoding: [UInt8](capacity: val.count) { out in
                    for i in 0..<val.count { out.append(val[i]) }
                }, as: UTF8.self)
                parsedHeaders.append(HTTPHeader(name: nameStr, value: valStr))

                if asciiEqualsCI(name, "transfer-encoding") && asciiContainsCI(val, "chunked") {
                    isChunked = true
                } else if asciiEqualsCI(name, "content-encoding") {
                    if asciiContainsCI(val, "gzip") { isGzip = true }
                    else if asciiContainsCI(val, "deflate") { isDeflate = true }
                } else if asciiEqualsCI(name, "location") {
                    location = valStr
                }
            }
            lineStart = lineEnd &+ 2
        }

        let bodySpan = raw.extracting(headerEnd..<raw.count)
        var payload: [UInt8]
        if isChunked {
            payload = decodeChunked(bodySpan)
        } else {
            payload = [UInt8](capacity: bodySpan.count) { out in
                for i in 0..<bodySpan.count { out.append(bodySpan[i]) }
            }
        }

        // Decompress using OUR OWN ByteCodecs (swift-cg)!
        if isGzip && !payload.isEmpty {
            if let inflated = try? Inflate.gzip(payload.span) {
                payload = inflated
            }
        } else if isDeflate && !payload.isEmpty {
            if let inflated = try? Inflate.zlib(payload.span) {
                payload = inflated
            }
        }

        return HTTPSResponse(
            statusCode: status,
            body: payload,
            location: location,
            cipherSuite: cipherSuite,
            headers: parsedHeaders
        )
    }

    private static func decodeChunked(_ s: borrowing Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(s.count)
        var pos = 0
        while pos < s.count {
            var lineEnd = pos
            while lineEnd &+ 1 < s.count && !(s[lineEnd] == 0x0D && s[lineEnd &+ 1] == 0x0A) { lineEnd &+= 1 }
            var chunkSize = 0
            for i in pos..<lineEnd {
                let c = s[i]
                if c == 0x3B || c == 0x20 { break }
                if c >= 0x30 && c <= 0x39 { chunkSize = (chunkSize &<< 4) | Int(c &- 0x30) }
                else if c >= 0x61 && c <= 0x66 { chunkSize = (chunkSize &<< 4) | Int(c &- 0x61 &+ 10) }
                else if c >= 0x41 && c <= 0x46 { chunkSize = (chunkSize &<< 4) | Int(c &- 0x41 &+ 10) }
            }
            pos = lineEnd &+ 2
            if chunkSize == 0 { break }
            let avail = min(chunkSize, max(0, s.count &- pos))
            for i in 0..<avail { out.append(s[pos &+ i]) }
            pos &+= avail &+ 2
        }
        return out
    }

    private static func findColon(_ s: borrowing Span<UInt8>) -> Int? {
        for i in 0..<s.count where s[i] == 0x3A { return i }
        return nil
    }

    private static func asciiEqualsCI(_ s: borrowing Span<UInt8>, _ lit: String) -> Bool {
        let l = lit.utf8Span.span
        guard s.count == l.count else { return false }
        for i in 0..<s.count {
            let a = (s[i] >= 0x41 && s[i] <= 0x5A) ? (s[i] | 0x20) : s[i]
            if a != l[i] { return false }
        }
        return true
    }

    private static func asciiContainsCI(_ hay: borrowing Span<UInt8>, _ lit: String) -> Bool {
        let n = lit.utf8Span.span
        guard n.count > 0, hay.count >= n.count else { return false }
        for i in 0...(hay.count &- n.count) {
            var ok = true
            for j in 0..<n.count {
                let a = (hay[i &+ j] >= 0x41 && hay[i &+ j] <= 0x5A) ? (hay[i &+ j] | 0x20) : hay[i &+ j]
                if a != n[j] { ok = false; break }
            }
            if ok { return true }
        }
        return false
    }
}
