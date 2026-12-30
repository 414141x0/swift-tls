// Where to connect to, and what to ask for there.

import NetTypes

/// The parts of a URL that a request needs. What can't be sent as it is doesn't become one.
struct WebAddress: Equatable {
    var host = ""
    var port: UInt16 = 443
    /// With the query, but without the part for the reader, after #.
    var path = "/"

    /// - Parameter scheme: `https` or `wss`.
    init?(_ url: String, scheme: String) {
        let s = Array(url.utf8), start = scheme.utf8.count &+ 3
        guard s.count > start, Self.lower(s[..<start]) == scheme + "://", s.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else { return nil }
        let end = s[start...].firstIndex { $0 == 0x2F || $0 == 0x3F || $0 == 0x23 } ?? s.count, place = s[start..<end]
        var hostEnd = place.lastIndex(of: 0x3A) ?? end
        if place.first == 0x5B { // An address of IPv6 is in brackets.
            guard let close = place.firstIndex(of: 0x5D), close &+ 1 == end || s[close &+ 1] == 0x3A else { return nil }
            hostEnd = close &+ 1
            host = String(decoding: s[(start &+ 1)..<close], as: UTF8.self)
            guard IPv6Address(host) != nil else { return nil }
        } else {
            // Names before an @ aren't taken: they are mostly there to make another host look right.
            guard hostEnd > start, s[start..<hostEnd].allSatisfy({ $0 | 0x20 >= 0x61 && $0 | 0x20 <= 0x7A || $0 >= 0x30 && $0 <= 0x39 || $0 == 0x2D || $0 == 0x2E || $0 == 0x5F }) else { return nil }
            host = Self.lower(s[start..<hostEnd])
        }
        if hostEnd &+ 1 < end {
            var n = 0
            for c in s[(hostEnd &+ 1)..<end] {
                guard c >= 0x30, c <= 0x39, n < 65536 else { return nil }
                n = n &* 10 &+ Int(c &- 0x30)
            }
            guard n > 0, n < 65536 else { return nil }
            port = UInt16(n)
        }
        path = Self.path(s[end...])
    }

    private static func path(_ s: ArraySlice<UInt8>) -> String {
        let shown = s[..<(s.firstIndex(of: 0x23) ?? s.endIndex)]
        return (shown.first == 0x2F ? "" : "/") + String(decoding: shown, as: UTF8.self)
    }
    private static func lower(_ s: ArraySlice<UInt8>) -> String { String(decoding: s.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }, as: UTF8.self) }

    /// As the `Host` field has it.
    var name: String { (host.utf8.contains(0x3A) ? "[\(host)]" : host) + (port == 443 ? "" : ":\(port)") }

    /// Where a `Location` field leads from here, or nil if that isn't by HTTPS.
    func following(_ location: String) -> WebAddress? {
        if let there = WebAddress(location, scheme: "https") { return there }
        let l = Array(location.utf8)
        guard !l.isEmpty, l.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else { return nil }
        if l.starts(with: [0x2F, 0x2F]) { return WebAddress("https:" + location, scheme: "https") }
        // With another scheme, such as http or mailto.
        if let colon = l.firstIndex(of: 0x3A), !l[..<colon].contains(where: { $0 == 0x2F || $0 == 0x3F || $0 == 0x23 }) { return nil }
        var there = self
        if l[0] == 0x2F { there.path = Self.path(l[...]); return there }
        let here = Array(path.utf8), withoutQuery = here[..<(here.firstIndex(of: 0x3F) ?? here.count)]
        let folder = l[0] == 0x3F ? withoutQuery : withoutQuery[...(withoutQuery.lastIndex(of: 0x2F) ?? 0)]
        there.path = Self.path((Array(folder) + l)[...])
        return there
    }
}
