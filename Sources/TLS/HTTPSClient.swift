// Requests over HTTPS.

import CTLSNet
public import CryptoX509
public import TLSCore
public import TLSTypes

/// What a server answered.
public struct HTTPSResponse: Sendable {
    public let statusCode: Int
    public let body: [UInt8]
    public let headers: [HTTPHeader]
    public let cipherSuite: TLSCipherSuite
    /// Where else to look, or empty.
    public var location: String { header("location") ?? "" }

    public init(statusCode: Int, body: [UInt8], cipherSuite: TLSCipherSuite, headers: [HTTPHeader] = []) {
        self.statusCode = statusCode
        self.body = body
        self.cipherSuite = cipherSuite
        self.headers = headers
    }

    /// The first field with this name, large or small.
    public func header(_ name: String) -> String? { headers.first { $0.isNamed(name) }?.value }
}

/// Requests over HTTPS (HTTP/1.1 over TLS 1.3).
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

    /// Asks a server, and follows up to five times where it leads.
    ///
    /// What isn't whole is an error, and never a short body. When it leads to another host, `authorization` and `headers` stay behind.
    /// - Parameters:
    ///   - maxBytes: How large the body may be, also after unpacking.
    ///   - evaluationTime: When certificates have to be valid: now, if nil.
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
        guard var place = WebAddress(url, scheme: "https") else { throw .invalidURL }
        var method = method, body = body, headers = headers, authorization = authorization
        for _ in 0...5 {
            let request = try write(method: method, place, headers: headers, body: body, contentType: contentType, authorization: authorization, userAgent: userAgent)
            let policy = CertificateTrustPolicy.tlsServer(hostname: place.host, evaluationTime: evaluationTime)
            var connection = try TLSConnection(configuration: TLSConfiguration(hostname: place.host, trustStore: trustStore, trustPolicy: policy), port: place.port)
            try connection.writeAll(request.span)
            var reader = HTTPReader(maxBytes: maxBytes, isHead: method == "HEAD")
            while !reader.isDone {
                let part = try connection.readChunk()
                if part.isEmpty { try reader.end(isProper: connection.isClosedProperly) } else { try reader.take(part) }
            }
            let suite = connection.cipherSuite
            connection.close()
            guard let head = reader.head else { throw .httpProtocolError }

            guard [301, 302, 303, 307, 308].contains(head.status), let location = head.value("location"), let next = place.following(location) else {
                return HTTPSResponse(statusCode: head.status, body: try reader.unpacked(), cipherSuite: suite, headers: head.headers)
            }
            if next.host != place.host || next.port != place.port {
                authorization = ""
                headers.removeAll { h in !["accept", "accept-language", "user-agent", "range"].contains { h.isNamed($0) } }
            }
            if head.status == 303 && method != "HEAD" || head.status < 303 && method == "POST" { method = "GET"; body = [] }
            place = next
        }
        throw .tooManyRedirects
    }

    /// Asks with a token and JSON.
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
        try send(method: method, url: url, body: jsonBody, authorization: accessToken.isEmpty ? "" : "Bearer \(accessToken)", maxBytes: maxBytes, trustStore: trustStore, evaluationTime: evaluationTime)
    }

    static func write(method: String, _ place: WebAddress, headers: [HTTPHeader], body: [UInt8], contentType: String, authorization: String, userAgent: String) throws(TLSError) -> [UInt8] {
        var all = [HTTPHeader(name: "Host", value: place.name)]
        func add(_ name: String, _ value: String) { if !value.isEmpty, !headers.contains(where: { $0.isNamed(name) }) { all.append(HTTPHeader(name: name, value: value)) } }
        add("User-Agent", userAgent)
        add("Accept", "application/json, image/*, video/*, audio/*, */*;q=0.8")
        add("Authorization", authorization)
        all += headers
        if !body.isEmpty { add("Content-Type", contentType) }
        // These say how this client reads, so they aren't for others to change.
        all.append(HTTPHeader(name: "Accept-Encoding", value: "gzip, br"))
        if !body.isEmpty || ["POST", "PUT", "PATCH"].contains(method) { all.append(HTTPHeader(name: "Content-Length", value: "\(body.count)")) }
        all.append(HTTPHeader(name: "Connection", value: "close"))
        guard !method.isEmpty, method.utf8.allSatisfy({ $0 >= 0x41 && $0 <= 0x5A }), all.allSatisfy({ $0.isRight }),
              !headers.contains(where: { h in ["host", "accept-encoding", "content-length", "connection", "transfer-encoding"].contains { h.isNamed($0) } })
        else { throw .invalidRequest }
        return Array((all.reduce(into: "\(method) \(place.path) HTTP/1.1\r\n") { $0 += "\($1.name): \($1.value)\r\n" } + "\r\n").utf8) + body
    }
}
