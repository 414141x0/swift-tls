// Reading and writing HTTP/1.1 (RFC 9112), without a network.

import ByteCodecs
import SIMDKit
import TLSCore

/// A field in the head of a request or a response.
public struct HTTPHeader: Equatable, Hashable, Sendable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }

    func isNamed(_ other: String) -> Bool { Self.same(name.utf8, other.utf8) }
    static func same(_ a: some Collection<UInt8>, _ b: some Collection<UInt8>) -> Bool {
        func lower(_ c: UInt8) -> UInt8 { c >= 0x41 && c <= 0x5A ? c | 0x20 : c }
        return a.count == b.count && zip(a, b).allSatisfy { lower($0) == lower($1) }
    }
    /// Whether a word is in the value, which can be a list.
    func has(_ word: String) -> Bool {
        value.utf8.split { $0 == 0x2C || $0 == 0x20 || $0 == 0x09 || $0 == 0x3B }.contains { Self.same($0, word.utf8) }
    }
    /// Whether it can be sent. A line break in it would begin another field, or another request.
    var isRight: Bool {
        !name.utf8.isEmpty && name.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F && $0 != 0x3A } && value.utf8.allSatisfy { $0 >= 0x20 && $0 != 0x7F || $0 == 0x09 }
    }
}

/// The first line of a response, and its fields.
struct HTTPHead {
    /// Longer ones aren't read.
    static let longest = 1 << 16
    var status = 0
    var headers: [HTTPHeader] = []

    /// Where the body begins, or nil if not all of the head is there.
    static func end(in raw: Span<UInt8>, from: Int = 0) -> Int? {
        var at = max(0, from)
        while let cr = raw.bytes.firstByte(from: at, where: { $0 .== 0x0D }), cr &+ 3 < raw.count {
            if raw[cr &+ 1] == 0x0A, raw[cr &+ 2] == 0x0D, raw[cr &+ 3] == 0x0A { return cr &+ 4 }
            at = cr &+ 1
        }
        return nil
    }

    /// - Parameter raw: All until the empty line.
    init(_ raw: [UInt8]) throws(TLSError) {
        let lines = raw.split(separator: 0x0A).map { $0.last == 0x0D ? $0.dropLast() : $0 }
        guard let first = lines.first, first.count >= 12, first.starts(with: "HTTP/1.".utf8) else { throw .httpProtocolError }
        for c in first.dropFirst(9).prefix(3) {
            guard c >= 0x30, c <= 0x39 else { throw .httpProtocolError }
            status = status &* 10 &+ Int(c &- 0x30)
        }
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: 0x3A), colon > line.startIndex, line[..<colon].allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else { throw .httpProtocolError }
            var value = line[(colon &+ 1)...]
            while let c = value.first, c == 0x20 || c == 0x09 { value.removeFirst() }
            while let c = value.last, c == 0x20 || c == 0x09 { value.removeLast() }
            headers.append(HTTPHeader(name: String(decoding: line[..<colon], as: UTF8.self), value: String(decoding: value, as: UTF8.self)))
        }
    }

    func value(_ name: String) -> String? { headers.first { $0.isNamed(name) }?.value }
    func has(_ name: String, _ word: String) -> Bool { headers.contains { $0.isNamed(name) && $0.has(word) } }
}

/// Puts a response together from what comes, and knows when that was all.
struct HTTPReader {
    private enum Body { case unknown, rest(Int), chunked, untilEnd, done }

    let maxBytes: Int, isHead: Bool
    private(set) var head: HTTPHead? = nil
    private(set) var body: [UInt8] = []
    private var raw: [UInt8] = [], at = 0, state = Body.unknown, chunk = -1

    /// - Parameter isHead: Whether it answers a request for the head alone.
    init(maxBytes: Int, isHead: Bool = false) { self.maxBytes = maxBytes; self.isHead = isHead }

    var isDone: Bool { if case .done = state { true } else { false } }

    mutating func take(_ bytes: [UInt8]) throws(TLSError) {
        let before = raw.count
        raw += bytes
        while case .unknown = state {
            guard let end = HTTPHead.end(in: raw.span, from: max(at, before &- 3)) else {
                guard raw.count &- at <= HTTPHead.longest else { throw .httpProtocolError }
                return
            }
            let h = try HTTPHead(Array(raw[at..<end]))
            at = end
            // Those with 1 in front only say that the right one comes.
            if h.status / 100 == 1, h.status != 101 { continue }
            head = h
            state = try Self.framing(h, isHead: isHead)
        }
        switch state {
        case .unknown, .done: break
        case .rest(let n):
            let k = min(n, raw.count &- at)
            guard n <= maxBytes &- body.count else { throw .responseTooLarge }
            append(k)
            state = k == n ? .done : .rest(n &- k)
        case .untilEnd: try add(raw.count &- at)
        case .chunked: try takeChunks()
        }
        // What was read makes room.
        if at == raw.count { raw.removeAll(keepingCapacity: true); at = 0 }
    }

    /// The connection was closed.
    /// - Parameter isProper: Whether the other side said so. Anybody can cut a connection.
    mutating func end(isProper: Bool) throws(TLSError) {
        if case .untilEnd = state, isProper { state = .done }
        guard isDone else { throw .unexpectedEOF }
    }

    private static func framing(_ h: HTTPHead, isHead: Bool) throws(TLSError) -> Body {
        if isHead || h.status == 204 || h.status == 304 || h.status == 101 { return .done }
        if h.has("transfer-encoding", "chunked") { return .chunked }
        var length: Int? = nil
        for f in h.headers where f.isNamed("content-length") {
            guard let n = Int(f.value), n >= 0, length == nil || length == n else { throw .httpProtocolError }
            length = n
        }
        return length.map { $0 == 0 ? .done : .rest($0) } ?? .untilEnd
    }

    private mutating func append(_ k: Int) { body += raw[at..<(at &+ k)]; at &+= k }
    private mutating func add(_ k: Int) throws(TLSError) {
        guard k <= maxBytes &- body.count else { throw .responseTooLarge }
        append(k)
    }

    private mutating func takeChunks() throws(TLSError) {
        while true {
            if chunk > 0 {
                let k = min(chunk, raw.count &- at)
                try add(k)
                chunk &-= k
                if chunk > 0 { return }
            }
            // The line break behind a chunk, and the line with the size of the next one.
            if chunk == 0 {
                guard raw.count &- at >= 2 else { return }
                guard raw[at] == 0x0D, raw[at &+ 1] == 0x0A else { throw .httpProtocolError }
                at &+= 2
                chunk = -1
            }
            guard let end = raw[at...].firstIndex(of: 0x0A) else {
                guard raw.count &- at < 4096 else { throw .httpProtocolError }
                return
            }
            if chunk == -2 { // Fields after the last chunk, until an empty line.
                let isLast = end &- at <= 1
                at = end &+ 1
                if isLast { state = .done; return }
                continue
            }
            var n = 0, digits = 0
            for c in raw[at..<end] {
                let d = c >= 0x30 && c <= 0x39 ? c &- 0x30 : c | 0x20 >= 0x61 && c | 0x20 <= 0x66 ? (c | 0x20) &- 0x57 : 16
                guard d < 16 else {
                    guard c == 0x0D || c == 0x3B || c == 0x20 || c == 0x09 else { throw .httpProtocolError }
                    break
                }
                n = n &<< 4 | Int(d)
                digits &+= 1
            }
            guard digits > 0, digits <= 15 else { throw .httpProtocolError }
            at = end &+ 1
            chunk = n == 0 ? -2 : n
        }
    }

    /// The body without what it was packed with.
    consuming func unpacked() throws(TLSError) -> [UInt8] {
        guard let head, !body.isEmpty, let kind = head.value("content-encoding") else { return body }
        let field = HTTPHeader(name: "", value: kind)
        do throws(CodecError) {
            if field.has("gzip") || field.has("x-gzip") { return try Inflate.gzip(body.span, limit: maxBytes) }
            if field.has("br") { return try Brotli.decompress(body.span, limit: maxBytes) }
            if field.has("deflate") { return try Inflate.zlib(body.span, limit: maxBytes) }
        } catch { throw .httpProtocolError }
        return body
    }
}
