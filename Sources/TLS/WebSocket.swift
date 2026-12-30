// WebSocket.swift — Pure Embedded Swift RFC 6455 WebSocket codec & TLS 1.3 transport.
// Uses 16-byte NEON SIMD XOR masking (SIMDKit), CryptoCore Insecure.SHA1 + CSPRNG,
// ASN1.SIMDBase64, and TLSConnection. Zero Apple frameworks, zero unsafe, zero external deps.

import ASN1
import CryptoCore
public import CryptoX509
import SIMDKit
public import TLSCore

// MARK: - WebSocket Vocabulary Types

/// Typed errors produced by ``WebSocketCodec`` and ``WebSocketConnection``.
@frozen
public enum WebSocketError: Error, Equatable, Hashable, Sendable {
    /// Target URL did not start with `wss://` or had a malformed host/port.
    case invalidURL
    /// Underlying TLS 1.3 connection or I/O error.
    case tls(TLSError)
    /// HTTP/1.1 Upgrade handshake did not return `101 Switching Protocols`.
    case upgradeRejected(statusCode: Int)
    /// Server `Sec-WebSocket-Accept` digest did not match the RFC 6455 SHA-1 proof.
    case invalidAcceptHeader
    /// Received malformed RFC 6455 frame header, reserved bits, or unexpected continuation.
    case protocolViolation
    /// Frame exceeded the configured maximum payload limit.
    case payloadTooLarge
    /// Connection was already closed.
    case closed
}

/// RFC 6455 §5.2 WebSocket frame opcodes.
@frozen
public enum WebSocketOpcode: UInt8, Equatable, Hashable, Sendable {
    case continuation = 0x0
    case text = 0x1
    case binary = 0x2
    case close = 0x8
    case ping = 0x9
    case pong = 0xA
}

/// Standard RFC 6455 §7.4.1 WebSocket close status codes.
@frozen
public enum WebSocketCloseCode: UInt16, Equatable, Hashable, Sendable {
    case normalClosure = 1000
    case goingAway = 1001
    case protocolError = 1002
    case unsupportedData = 1003
    case noStatusReceived = 1005
    case abnormalClosure = 1006
    case invalidPayloadData = 1007
    case policyViolation = 1008
    case messageTooBig = 1009
    case internalError = 1011
}

/// A reassembled RFC 6455 WebSocket application or close message.
public enum WebSocketMessage: Equatable, Sendable {
    /// A UTF-8 text message (recombined across any continuation frames).
    case text(String)
    /// A raw binary payload (recombined across any continuation frames).
    case binary([UInt8])
    /// A peer close control frame carrying an RFC 6455 or application close code and UTF-8 reason.
    case close(code: UInt16, reason: String)
}

/// A single parsed RFC 6455 wire frame emitted by ``WebSocketFrameDecoder``.
public struct WebSocketFrame: Equatable, Sendable {
    public let fin: Bool
    public let opcode: WebSocketOpcode
    public let payload: [UInt8]

    public init(fin: Bool, opcode: WebSocketOpcode, payload: [UInt8]) {
        self.fin = fin
        self.opcode = opcode
        self.payload = payload
    }
}

// MARK: - Pure Sans-I/O RFC 6455 Codec + 16-Byte SIMD XOR Masking

/// Pure sans-I/O RFC 6455 framing, handshake digest, and SIMD-accelerated masking primitives.
public enum WebSocketCodec {
    private static let acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    /// Applies RFC 6455 4-byte rotating XOR mask in place using 16-byte SIMD vector loads/stores.
    public static func maskPayload(_ payload: inout MutableSpan<UInt8>, mask: InlineArray<4, UInt8>) {
        let count = payload.count
        guard count > 0 else { return }
        let maskVec = SIMD16<UInt8>(
            mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3]
        )
        var raw = payload.mutableBytes
        var pos = 0
        while pos &+ 16 <= count {
            let v = raw.bytes.load(fromByteOffset: pos, as: SIMD16<UInt8>.self) ^ maskVec
            raw.storeBytes(of: v, toByteOffset: pos, as: SIMD16<UInt8>.self)
            pos &+= 16
        }
        while pos < count {
            payload[pos] ^= mask[pos & 3]
            pos &+= 1
        }
    }

    /// Computes the RFC 6455 §1.3 `Sec-WebSocket-Accept` Base64 header value for `clientKey`.
    public static func computeAcceptKey(for clientKey: borrowing Span<UInt8>) -> [UInt8] {
        var sha1 = Insecure.SHA1()
        sha1.update(data: clientKey)
        sha1.update(data: acceptGUID.utf8Span.span)
        let digest = sha1.finalize()
        return SIMDBase64.encode(digest.span)
    }

    /// Generates a fresh 16-byte CSPRNG `Sec-WebSocket-Key` encoded as 24-byte Base64 ASCII.
    public static func generateClientKey() -> [UInt8] {
        var nonce = InlineArray<16, UInt8>(repeating: 0)
        do {
            var ms = nonce.mutableSpan
            fillSecureRandom(&ms)
        }
        return SIMDBase64.encode(nonce.span)
    }

    /// Encodes a single RFC 6455 frame. Client frames MUST supply a 4-byte `maskKey` (pass `nil` only for server/unmasked testing).
    public static func encodeFrame(
        opcode: WebSocketOpcode,
        payload: borrowing Span<UInt8>,
        fin: Bool = true,
        maskKey: InlineArray<4, UInt8>? = nil
    ) -> [UInt8] {
        let len = payload.count
        let headerExtra = len < 126 ? 0 : (len <= Int(UInt16.max) ? 2 : 8)
        let maskLen = maskKey != nil ? 4 : 0
        var out = [UInt8](repeating: 0, count: 2 &+ headerExtra &+ maskLen &+ len)

        out[0] = (fin ? 0x80 : 0x00) | (opcode.rawValue & 0x0F)
        let maskBit: UInt8 = maskKey != nil ? 0x80 : 0x00
        var cursor = 2
        if len < 126 {
            out[1] = maskBit | UInt8(len)
        } else if len <= Int(UInt16.max) {
            out[1] = maskBit | 126
            out[2] = UInt8((len &>> 8) & 0xFF)
            out[3] = UInt8(len & 0xFF)
            cursor = 4
        } else {
            out[1] = maskBit | 127
            let u64 = UInt64(len)
            for i in 0..<8 {
                out[2 &+ i] = UInt8(truncatingIfNeeded: u64 &>> UInt64(56 &- i &* 8))
            }
            cursor = 10
        }

        if let key = maskKey {
            out[cursor] = key[0]
            out[cursor &+ 1] = key[1]
            out[cursor &+ 2] = key[2]
            out[cursor &+ 3] = key[3]
            cursor &+= 4
        }

        if len > 0 {
            for i in 0..<len { out[cursor &+ i] = payload[i] }
            if let key = maskKey {
                var full = out.mutableSpan
                var slice = full._mutatingExtracting(cursor..<(cursor &+ len))
                maskPayload(&slice, mask: key)
            }
        }
        return out
    }

    /// Encodes an RFC 6455 close payload (`2-byte big-endian code` + optional UTF-8 reason).
    public static func encodeClosePayload(code: UInt16, reason: String = "") -> [UInt8] {
        let rs = reason.utf8Span.span
        let take = min(rs.count, 123)
        var out = [UInt8](repeating: 0, count: 2 &+ take)
        out[0] = UInt8((code &>> 8) & 0xFF)
        out[1] = UInt8(code & 0xFF)
        for i in 0..<take { out[2 &+ i] = rs[i] }
        return out
    }
}

/// Incremental sans-I/O RFC 6455 frame parser supporting arbitrary TCP/TLS chunk boundaries.
public struct WebSocketFrameDecoder: Sendable {
    private var buffer: [UInt8] = []
    private var readOffset: Int = 0
    public let maxPayloadBytes: Int

    public init(maxPayloadBytes: Int = 16 * 1024 * 1024) {
        self.maxPayloadBytes = maxPayloadBytes
        self.buffer.reserveCapacity(16384)
    }

    /// Number of unread wire bytes currently buffered.
    public var bufferedCount: Int { buffer.count &- readOffset }

    /// Appends raw decrypted TLS stream bytes into the decoder buffer.
    public mutating func feed(_ bytes: borrowing Span<UInt8>) {
        guard !bytes.isEmpty else { return }
        if readOffset > 0 && readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            readOffset = 0
        } else if readOffset >= 65536 {
            let rem = buffer.count &- readOffset
            for i in 0..<rem { buffer[i] = buffer[readOffset &+ i] }
            buffer.removeLast(readOffset)
            readOffset = 0
        }
        buffer.reserveCapacity(buffer.count &+ bytes.count)
        for i in 0..<bytes.count { buffer.append(bytes[i]) }
    }

    /// Decodes the next complete RFC 6455 wire frame, or returns `nil` if more wire bytes are needed.
    public mutating func nextFrame() throws(WebSocketError) -> WebSocketFrame? {
        let avail = buffer.count &- readOffset
        guard avail >= 2 else { return nil }

        let b0 = buffer[readOffset]
        let b1 = buffer[readOffset &+ 1]
        let fin = (b0 & 0x80) != 0
        guard (b0 & 0x70) == 0 else { throw .protocolViolation }
        guard let opcode = WebSocketOpcode(rawValue: b0 & 0x0F) else { throw .protocolViolation }

        let masked = (b1 & 0x80) != 0
        let len7 = Int(b1 & 0x7F)
        var cursor = readOffset &+ 2

        let payloadLen: Int
        if len7 < 126 {
            payloadLen = len7
        } else if len7 == 126 {
            guard avail >= 4 else { return nil }
            payloadLen = (Int(buffer[cursor]) &<< 8) | Int(buffer[cursor &+ 1])
            cursor &+= 2
        } else {
            guard avail >= 10 else { return nil }
            var u64: UInt64 = 0
            for i in 0..<8 { u64 = (u64 &<< 8) | UInt64(buffer[cursor &+ i]) }
            guard u64 <= UInt64(maxPayloadBytes) else { throw .payloadTooLarge }
            payloadLen = Int(u64)
            cursor &+= 8
        }

        guard payloadLen <= maxPayloadBytes else { throw .payloadTooLarge }
        // Control frames (opcode >= 0x8) MUST NOT exceed 125 bytes and MUST have FIN=1.
        if opcode.rawValue >= 0x8 && (payloadLen > 125 || !fin) {
            throw .protocolViolation
        }

        var maskKey: InlineArray<4, UInt8>? = nil
        if masked {
            guard cursor &+ 4 <= buffer.count else { return nil }
            maskKey = [buffer[cursor], buffer[cursor &+ 1], buffer[cursor &+ 2], buffer[cursor &+ 3]]
            cursor &+= 4
        }

        guard cursor &+ payloadLen <= buffer.count else { return nil }
        var payload = [UInt8](capacity: payloadLen) { out in
            for i in 0..<payloadLen { out.append(buffer[cursor &+ i]) }
        }
        if let key = maskKey, !payload.isEmpty {
            var ms = payload.mutableSpan
            WebSocketCodec.maskPayload(&ms, mask: key)
        }
        readOffset = cursor &+ payloadLen
        if readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            readOffset = 0
        }
        return WebSocketFrame(fin: fin, opcode: opcode, payload: payload)
    }
}

// MARK: - Stateful RFC 6455 WebSocket over TLS 1.3 (~Copyable)

/// Single-owner RFC 6455 WebSocket client running directly over ``TLSConnection`` (`wss://`).
///
/// Handles the HTTP/1.1 Upgrade handshake with constant-time SHA-1 `Sec-WebSocket-Accept`
/// verification, SIMD-masked client frames, automatic Pong responses to server Pings,
/// continuation frame reassembly, and bounded `poll(2)` timeouts for full-duplex event loops.
public struct WebSocketConnection: ~Copyable {
    private var tls: TLSConnection
    private var decoder: WebSocketFrameDecoder
    private var fragmentOpcode: WebSocketOpcode? = nil
    private var fragmentBuffer: [UInt8] = []
    private var isClosed: Bool = false

    /// Negotiated underlying TLS 1.3 connection details (cipher suite, key-exchange group, hostname).
    public var connectionInfo: TLSConnectionInfo { tls.connectionInfo }

    /// Connects to a `wss://` endpoint and completes both the TLS 1.3 and RFC 6455 Upgrade handshakes.
    @inline(never)
    public init(
        url: String,
        headers: [HTTPHeader] = [],
        subprotocols: [String] = [],
        userAgent: String = "SwiftTLS/1.0 (EmbeddedSwift)",
        maxPayloadBytes: Int = 16 * 1024 * 1024,
        trustStore: X509TrustStore = HTTPSClient.systemTrustStore,
        evaluationTime: Int64? = nil
    ) throws(WebSocketError) {
        guard let parsed = Self.parseWSSURL(url) else { throw .invalidURL }
        let policy = CertificateTrustPolicy.tlsServer(hostname: parsed.host, evaluationTime: evaluationTime)
        let tlsConfig = TLSConfiguration(
            hostname: parsed.host,
            trustStore: trustStore,
            trustPolicy: policy,
            alpnProtocols: ["http/1.1"]
        )
        var conn: TLSConnection
        do {
            conn = try TLSConnection(configuration: tlsConfig, port: parsed.port)
        } catch {
            throw .tls(error)
        }

        let clientKey = WebSocketCodec.generateClientKey()
        let keyStr = String(decoding: clientKey, as: UTF8.self)

        var req = "GET \(parsed.path) HTTP/1.1\r\n"
        req += "Host: \(parsed.host)\r\n"
        req += "Upgrade: websocket\r\n"
        req += "Connection: Upgrade\r\n"
        req += "Sec-WebSocket-Key: \(keyStr)\r\n"
        req += "Sec-WebSocket-Version: 13\r\n"
        if !subprotocols.isEmpty {
            var joined = ""
            for (idx, proto) in subprotocols.enumerated() {
                if idx > 0 { joined += ", " }
                joined += proto
            }
            req += "Sec-WebSocket-Protocol: \(joined)\r\n"
        }
        var hasUA = false
        for h in headers {
            if Self.asciiEqualsCI(h.name.utf8Span.span, "user-agent") { hasUA = true }
            req += "\(h.name): \(h.value)\r\n"
        }
        if !hasUA { req += "User-Agent: \(userAgent)\r\n" }
        req += "\r\n"

        let reqBytes = [UInt8](req.utf8)
        do {
            try conn.writeAll(reqBytes.span)
        } catch {
            conn.close()
            throw .tls(error)
        }

        // Read HTTP/1.1 101 response headers, preserving any immediate WebSocket frames arriving behind \r\n\r\n
        var handshakeBuf: [UInt8] = []
        handshakeBuf.reserveCapacity(2048)
        var headerEnd = -1
        while headerEnd < 0 {
            let chunk: [UInt8]
            do {
                chunk = try conn.readChunk()
            } catch {
                conn.close()
                throw .tls(error)
            }
            guard !chunk.isEmpty else {
                conn.close()
                throw .tls(.unexpectedEOF)
            }
            handshakeBuf += chunk
            headerEnd = Self.findHeaderEnd(handshakeBuf.span)
            if handshakeBuf.count > 32768 && headerEnd < 0 {
                conn.close()
                throw .protocolViolation
            }
        }

        let hsSpan = handshakeBuf.span
        let status = Self.parseStatusCode(hsSpan.extracting(first: headerEnd))
        guard status == 101 else {
            conn.close()
            throw .upgradeRejected(statusCode: status)
        }

        let expectedAccept = WebSocketCodec.computeAcceptKey(for: clientKey.span)
        guard let actualAccept = Self.extractHeader(hsSpan.extracting(first: headerEnd), name: "sec-websocket-accept"),
              constantTimeEqual(actualAccept.span, expectedAccept.span)
        else {
            conn.close()
            throw .invalidAcceptHeader
        }

        var dec = WebSocketFrameDecoder(maxPayloadBytes: maxPayloadBytes)
        if headerEnd < handshakeBuf.count {
            dec.feed(hsSpan.extracting(headerEnd..<handshakeBuf.count))
        }
        // Long-lived full-duplex stream: rely on explicit poll timeouts rather than 10s read socket timeout.
        conn.setTimeouts(readMilliseconds: 0, writeMilliseconds: 15_000)

        self.tls = conn
        self.decoder = dec
    }

    /// Sends a masked UTF-8 text WebSocket message.
    public mutating func sendText(_ text: String) throws(WebSocketError) {
        try sendFrame(opcode: .text, payload: text.utf8Span.span)
    }

    /// Sends a masked binary WebSocket message.
    public mutating func sendBinary(_ data: borrowing Span<UInt8>) throws(WebSocketError) {
        try sendFrame(opcode: .binary, payload: data)
    }

    /// Sends a masked Ping control frame (payload <= 125 bytes).
    public mutating func sendPing(_ payload: borrowing Span<UInt8>) throws(WebSocketError) {
        guard payload.count <= 125 else { throw .payloadTooLarge }
        try sendFrame(opcode: .ping, payload: payload)
    }

    /// Sends a masked Pong control frame (payload <= 125 bytes).
    public mutating func sendPong(_ payload: borrowing Span<UInt8>) throws(WebSocketError) {
        guard payload.count <= 125 else { throw .payloadTooLarge }
        try sendFrame(opcode: .pong, payload: payload)
    }

    /// Receives the next complete application or close message, waiting at most `timeoutMilliseconds`.
    ///
    /// Automatically replies to server Ping frames with Pong. Returns `nil` when `timeoutMilliseconds`
    /// elapses with no complete message ready; returns `.close` on clean close or peer EOF.
    public mutating func receive(timeoutMilliseconds: Int32 = -1) throws(WebSocketError) -> WebSocketMessage? {
        guard !isClosed else { throw .closed }

        while true {
            if let frame = try decoder.nextFrame() {
                switch frame.opcode {
                case .ping:
                    try sendPong(frame.payload.span)
                    continue
                case .pong:
                    continue
                case .close:
                    isClosed = true
                    var code: UInt16 = WebSocketCloseCode.noStatusReceived.rawValue
                    var reason = ""
                    if frame.payload.count >= 2 {
                        code = (UInt16(frame.payload[0]) &<< 8) | UInt16(frame.payload[1])
                        if frame.payload.count > 2 {
                            let rBytes = [UInt8](capacity: frame.payload.count &- 2) { out in
                                for i in 2..<frame.payload.count { out.append(frame.payload[i]) }
                            }
                            reason = String(decoding: rBytes, as: UTF8.self)
                        }
                    }
                    // Echo close frame per RFC 6455 §5.5.1 (best-effort)
                    let closePayload = WebSocketCodec.encodeClosePayload(code: code)
                    let key = Self.randomMaskKey()
                    let wire = WebSocketCodec.encodeFrame(opcode: .close, payload: closePayload.span, fin: true, maskKey: key)
                    try? tls.writeAll(wire.span)
                    return .close(code: code, reason: reason)

                case .text, .binary:
                    guard fragmentOpcode == nil else { throw .protocolViolation }
                    if frame.fin {
                        if frame.opcode == .text {
                            return .text(String(decoding: frame.payload, as: UTF8.self))
                        } else {
                            return .binary(frame.payload)
                        }
                    } else {
                        fragmentOpcode = frame.opcode
                        fragmentBuffer = frame.payload
                        continue
                    }

                case .continuation:
                    guard let startOp = fragmentOpcode else { throw .protocolViolation }
                    fragmentBuffer += frame.payload
                    if fragmentBuffer.count > decoder.maxPayloadBytes {
                        fragmentBuffer.removeAll(keepingCapacity: false)
                        fragmentOpcode = nil
                        throw .payloadTooLarge
                    }
                    if frame.fin {
                        let assembled = fragmentBuffer
                        fragmentBuffer.removeAll(keepingCapacity: true)
                        fragmentOpcode = nil
                        if startOp == .text {
                            return .text(String(decoding: assembled, as: UTF8.self))
                        } else {
                            return .binary(assembled)
                        }
                    }
                    continue
                }
            }

            // Need more TLS plaintext bytes
            let chunk: [UInt8]?
            do {
                chunk = try tls.readChunk(timeoutMilliseconds: timeoutMilliseconds)
            } catch {
                isClosed = true
                throw .tls(error)
            }
            guard let bytes = chunk else {
                // Poll timed out cleanly — caller can send heartbeat/outbound commands now
                return nil
            }
            if bytes.isEmpty {
                isClosed = true
                return .close(code: WebSocketCloseCode.abnormalClosure.rawValue, reason: "EOF")
            }
            decoder.feed(bytes.span)
        }
    }

    /// Sends an RFC 6455 close control frame, tears down TLS 1.3 with `close_notify`, and closes the socket.
    public consuming func close(code: WebSocketCloseCode = .normalClosure, reason: String = "") {
        if !isClosed {
            let payload = WebSocketCodec.encodeClosePayload(code: code.rawValue, reason: reason)
            let key = Self.randomMaskKey()
            let wire = WebSocketCodec.encodeFrame(opcode: .close, payload: payload.span, fin: true, maskKey: key)
            try? tls.writeAll(wire.span)
        }
        tls.close()
    }

    // MARK: Private Helpers

    private mutating func sendFrame(opcode: WebSocketOpcode, payload: borrowing Span<UInt8>) throws(WebSocketError) {
        guard !isClosed else { throw .closed }
        let key = Self.randomMaskKey()
        let wire = WebSocketCodec.encodeFrame(opcode: opcode, payload: payload, fin: true, maskKey: key)
        do {
            try tls.writeAll(wire.span)
        } catch {
            isClosed = true
            throw .tls(error)
        }
    }

    private static func randomMaskKey() -> InlineArray<4, UInt8> {
        var key = InlineArray<4, UInt8>(repeating: 0)
        var ms = key.mutableSpan
        fillSecureRandom(&ms)
        return key
    }

    private static func parseWSSURL(_ url: String) -> (host: String, port: UInt16, path: String)? {
        let s = url.utf8Span.span
        guard s.count > 6 else { return nil }
        let prefix = "wss://".utf8Span.span
        for i in 0..<6 where s[i] != prefix[i] { return nil }

        var pathIdx = s.count
        for i in 6..<s.count where s[i] == 0x2F || s[i] == 0x3F { pathIdx = i; break }
        let hostPort = s.extracting(6..<pathIdx)
        var colonIdx = hostPort.count
        for i in 0..<hostPort.count where hostPort[i] == 0x3A { colonIdx = i; break }

        let hostBytes = [UInt8](capacity: colonIdx) { out in
            for i in 0..<colonIdx { out.append(hostPort[i]) }
        }
        let host = String(decoding: hostBytes, as: UTF8.self)
        guard !host.isEmpty else { return nil }

        var port: UInt16 = 443
        if colonIdx &+ 1 < hostPort.count {
            var p = 0
            for i in (colonIdx &+ 1)..<hostPort.count {
                let c = hostPort[i]
                guard c >= 0x30 && c <= 0x39 else { return nil }
                p = p &* 10 &+ Int(c &- 0x30)
            }
            if p > 0 && p <= 65535 { port = UInt16(p) }
        }

        let path: String
        if pathIdx < s.count {
            if s[pathIdx] == 0x3F {
                let pBytes = [UInt8](capacity: 1 &+ (s.count &- pathIdx)) { out in
                    out.append(0x2F)
                    for i in pathIdx..<s.count { out.append(s[i]) }
                }
                path = String(decoding: pBytes, as: UTF8.self)
            } else {
                let pBytes = [UInt8](capacity: s.count &- pathIdx) { out in
                    for i in pathIdx..<s.count { out.append(s[i]) }
                }
                path = String(decoding: pBytes, as: UTF8.self)
            }
        } else {
            path = "/"
        }
        return (host, port, path)
    }

    private static func findHeaderEnd(_ raw: borrowing Span<UInt8>) -> Int {
        var scan = 0
        while scan &+ 3 < raw.count {
            guard let cr = raw.bytes.firstByte(from: scan, where: { $0 .== 0x0D }) else { break }
            if cr &+ 3 < raw.count && raw[cr &+ 1] == 0x0A && raw[cr &+ 2] == 0x0D && raw[cr &+ 3] == 0x0A {
                return cr &+ 4
            }
            scan = cr &+ 1
        }
        return -1
    }

    private static func parseStatusCode(_ head: borrowing Span<UInt8>) -> Int {
        guard let sp = head.bytes.firstByte(from: 0, where: { $0 .== 0x20 }), sp &+ 4 <= head.count else {
            return 0
        }
        var status = 0
        for i in 0..<3 {
            let c = head[sp &+ 1 &+ i]
            guard c >= 0x30 && c <= 0x39 else { return 0 }
            status = status &* 10 &+ Int(c &- 0x30)
        }
        return status
    }

    private static func extractHeader(_ head: borrowing Span<UInt8>, name targetName: String) -> [UInt8]? {
        var lineStart = 0
        while lineStart < head.count &- 2 {
            var lineEnd = lineStart
            while lineEnd < head.count &- 1 && !(head[lineEnd] == 0x0D && head[lineEnd &+ 1] == 0x0A) { lineEnd &+= 1 }
            let line = head.extracting(lineStart..<lineEnd)
            var colon = -1
            for i in 0..<line.count where line[i] == 0x3A { colon = i; break }
            if colon > 0 {
                let name = line.extracting(0..<colon)
                if asciiEqualsCI(name, targetName) {
                    var valStart = colon &+ 1
                    while valStart < line.count && (line[valStart] == 0x20 || line[valStart] == 0x09) { valStart &+= 1 }
                    var valEnd = line.count
                    while valEnd > valStart && (line[valEnd &- 1] == 0x20 || line[valEnd &- 1] == 0x09) { valEnd &-= 1 }
                    return [UInt8](capacity: valEnd &- valStart) { out in
                        for i in valStart..<valEnd { out.append(line[i]) }
                    }
                }
            }
            lineStart = lineEnd &+ 2
        }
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
}
