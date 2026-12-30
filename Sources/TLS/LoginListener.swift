// Logging in with a browser (OAuth 2.0 for apps, RFC 8252, with the proof of RFC 7636).

import ASN1
import CryptoCore
import CTLSNet
import NetTypes

/// Waits on this computer for the browser to come back from a login page.
///
/// ```swift
/// let login = try LoginListener()
/// Browser.open("https://…/authorize?response_type=code&redirect_uri=\(login.redirect)&state=\(login.state)&code_challenge=\(login.challenge)&code_challenge_method=S256&…")
/// guard let code = login.waitForCode(appName: "My App") else { return }
/// // Ask for the token with `code` and `login.verifier`.
/// ```
public struct LoginListener: ~Copyable {
    private let file: Int32
    /// Where the login page has to send the browser.
    public let redirect: String
    /// Comes back with the code. So a page that wasn't asked can't log anybody in.
    public let state: String
    /// Proves that whoever wants the token is who asked for the code.
    public let verifier: String
    /// What the login page is told of ``verifier``.
    public let challenge: String

    public init() throws(LoginError) {
        var number = InlineArray<2, UInt8>(repeating: 0), span = number.mutableSpan, raw = span.mutableBytes
        let file = tls_loopback_listen(&raw)
        guard file >= 0 else { throw .cannotListen }
        self.file = file
        redirect = "http://127.0.0.1:\(Int(number[0]) &<< 8 | Int(number[1]))/callback"
        state = Self.text(secureRandomBytes(count: 24))
        verifier = Self.text(secureRandomBytes(count: 48))
        var hash: [UInt8] = []
        SHA256.hash(data: Array(verifier.utf8).span).copyBytes(into: &hash)
        challenge = Self.text(hash)
    }
    deinit { tls_fd_close(file) }

    /// Base64 as it can be in a URL.
    private static func text(_ bytes: [UInt8]) -> String {
        String(decoding: SIMDBase64.encode(bytes.span).compactMap { $0 == 0x2B ? 0x2D : $0 == 0x2F ? 0x5F : $0 == 0x3D ? nil : $0 }, as: UTF8.self)
    }

    /// Waits, and shows the browser that it went well.
    /// - Returns: The code, or nil if it was refused, or took too long.
    public borrowing func waitForCode(appName: String, seconds: Int = 180) -> String? {
        let end = tls_monotonic_ms() &+ Int64(seconds) &* 1000
        while true {
            let left = end &- tls_monotonic_ms()
            guard left > 0 else { return nil }
            let client = tls_accept(file, Int32(clamping: left))
            guard client >= 0 else { continue }
            defer { tls_fd_close(client) }
            // Browsers also ask for the page's icon, and others on this computer can ask for anything.
            guard let query = Self.query(Self.request(client)), Self.field("state", query) == state else {
                Self.answer(client, "404 Not Found", "")
                continue
            }
            let code = Self.field("code", query), name = Self.escaped(appName)
            Self.answer(client, "200 OK", "<!doctype html><meta charset=utf-8><title>\(name)</title><body style='font:17px -apple-system,sans-serif;text-align:center;padding:4em'><h2>\(code == nil ? "Not signed in" : "Signed in to \(name)")</h2><p>You can close this and go back to \(name).")
            return code
        }
    }

    private static func request(_ client: Int32) -> [UInt8] {
        var all: [UInt8] = [], part = [UInt8](repeating: 0, count: 4096)
        while all.count < 16384, HTTPHead.end(in: all.span) == nil {
            var span = part.mutableSpan, raw = span.mutableBytes
            let n = tls_fd_read(client, &raw)
            guard n > 0 else { break }
            all += part[..<n]
        }
        return all
    }
    private static func answer(_ client: Int32, _ status: String, _ page: String) {
        let all = Array("HTTP/1.1 \(status)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(page.utf8.count)\r\nConnection: close\r\n\r\n\(page)".utf8)
        _ = tls_fd_write(client, all.span.bytes)
    }
    private static func escaped(_ s: String) -> String {
        s.reduce(into: "") { $0 += $1 == "<" ? "&lt;" : $1 == "&" ? "&amp;" : String($1) }
    }

    /// What is behind the ? of a request for our page.
    static func query(_ request: [UInt8]) -> [UInt8]? {
        let start = Array("GET /callback?".utf8)
        guard request.starts(with: start), let end = request[start.count...].firstIndex(of: 0x20) else { return nil }
        return Array(request[start.count..<end])
    }
    static func field(_ name: String, _ query: [UInt8]) -> String? {
        for part in query.split(separator: 0x26) {
            let equals = part.firstIndex(of: 0x3D) ?? part.endIndex
            guard part[..<equals].elementsEqual(name.utf8), equals < part.endIndex else { continue }
            var value: [UInt8] = [], i = equals &+ 1
            while i < part.endIndex {
                if part[i] == 0x25, i &+ 2 < part.endIndex, let a = Character(Unicode.Scalar(part[i &+ 1])).hexDigitValue, let b = Character(Unicode.Scalar(part[i &+ 2])).hexDigitValue {
                    value.append(UInt8(a &<< 4 | b))
                    i &+= 3
                } else { value.append(part[i] == 0x2B ? 0x20 : part[i]); i &+= 1 }
            }
            return String(validating: value, as: UTF8.self)
        }
        return nil
    }
}

/// Why no login can be begun.
public enum LoginError: Error, Equatable, Sendable { case cannotListen }

/// The one that is chosen in the settings.
public enum Browser {
    /// Opens a page. Only addresses on the web are, since others can start any app, and links often come from others.
    /// - Returns: Whether it did.
    @discardableResult
    public static func open(_ url: String) -> Bool {
        let u = Array(url.utf8), start = u.prefix(8).map { $0 | 0x20 }
        guard start.starts(with: "https://".utf8) || start.starts(with: "http://".utf8), u.allSatisfy({ $0 > 0x20 && $0 != 0x7F }) else { return false }
        return tls_open_browser((u + [0]).span.bytes)
    }
}
