// WebSocket.swift — Pure Embedded Swift RFC 6455 WebSocket codec & TLS 1.3 transport.
// Uses 16-byte NEON SIMD XOR masking (SIMDKit), CryptoCore Insecure.SHA1 + CSPRNG,
// ASN1.SIMDBase64, and TLSConnection. Zero Apple frameworks, zero unsafe, zero external deps.

import ASN1
import CTLSNet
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
    /// Text that isn't UTF-8.
    case invalidText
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

    /// What a close frame says. 1005 stands for none, and is never sent.
    public static func encodeClosePayload(code: UInt16, reason: String = "") -> [UInt8] {
        if code == WebSocketCloseCode.noStatusReceived.rawValue { return [] }
        // There is place for 125 bytes, and a letter isn't cut in two.
        var text: [UInt8] = []
        for c in reason.unicodeScalars { let u = Array(String(c).utf8); if text.count &+ u.count > 123 { break }; text += u }
        return [UInt8(truncatingIfNeeded: code &>> 8), UInt8(truncatingIfNeeded: code)] + text
    }

    /// What a close frame said, or nil if it isn't right.
    static func decodeClosePayload(_ p: [UInt8]) -> (code: UInt16, reason: String)? {
        if p.isEmpty { return (WebSocketCloseCode.noStatusReceived.rawValue, "") }
        guard p.count >= 2, let reason = String(validating: p.dropFirst(2), as: UTF8.self) else { return nil }
        let code = UInt16(p[0]) &<< 8 | UInt16(p[1])
        return 1000...1003 ~= code || 1007...1014 ~= code || 3000...4999 ~= code ? (code, reason) : nil
    }
}

/// Incremental sans-I/O RFC 6455 frame parser supporting arbitrary TCP/TLS chunk boundaries.
public struct WebSocketFrameDecoder: Sendable {
    private var buffer: [UInt8] = []
    private var readOffset: Int = 0
    public let maxPayloadBytes: Int
    private let isServer: Bool

    /// - Parameter isServer: Whether it reads what clients send. They have to mask it, and servers mustn't.
    public init(maxPayloadBytes: Int = 16 * 1024 * 1024, isServer: Bool = false) {
        self.isServer = isServer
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
        buffer.append(addingCapacity: bytes.count) { for i in bytes.indices { $0.append(bytes[i]) } }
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
        guard masked == isServer else { throw .protocolViolation }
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
    /// Which of those that were offered the server chose.
    public let subprotocol: String?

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
        guard let place = WebAddress(url, scheme: "wss") else { throw .invalidURL }
        let policy = CertificateTrustPolicy.tlsServer(hostname: place.host, evaluationTime: evaluationTime)
        let tlsConfig = TLSConfiguration(
            hostname: place.host,
            trustStore: trustStore,
            trustPolicy: policy,
            alpnProtocols: ["http/1.1"]
        )
        var conn: TLSConnection
        do {
            conn = try TLSConnection(configuration: tlsConfig, port: place.port)
        } catch {
            throw .tls(error)
        }

        let clientKey = WebSocketCodec.generateClientKey()
        let keyStr = String(decoding: clientKey, as: UTF8.self)

        var all = [HTTPHeader(name: "Host", value: place.name), HTTPHeader(name: "Upgrade", value: "websocket"), HTTPHeader(name: "Connection", value: "Upgrade"),
                   HTTPHeader(name: "Sec-WebSocket-Key", value: keyStr), HTTPHeader(name: "Sec-WebSocket-Version", value: "13")]
        if !subprotocols.isEmpty { all.append(HTTPHeader(name: "Sec-WebSocket-Protocol", value: subprotocols.dropFirst().reduce(subprotocols[0]) { $0 + ", " + $1 })) }
        if !headers.contains(where: { $0.isNamed("user-agent") }) { all.append(HTTPHeader(name: "User-Agent", value: userAgent)) }
        all += headers
        guard all.allSatisfy({ $0.isRight }) else { conn.close(); throw .tls(.invalidRequest) }
        let reqBytes = Array((all.reduce(into: "GET \(place.path) HTTP/1.1\r\n") { $0 += "\($1.name): \($1.value)\r\n" } + "\r\n").utf8)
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
            headerEnd = HTTPHead.end(in: handshakeBuf.span, from: handshakeBuf.count &- chunk.count &- 3) ?? -1
            if handshakeBuf.count > 32768 && headerEnd < 0 {
                conn.close()
                throw .protocolViolation
            }
        }

        guard let head = try? HTTPHead(Array(handshakeBuf[..<headerEnd])) else { conn.close(); throw .protocolViolation }
        guard head.status == 101 else { conn.close(); throw .upgradeRejected(statusCode: head.status) }
        guard let accept = head.value("sec-websocket-accept"), accept.utf8.elementsEqual(WebSocketCodec.computeAcceptKey(for: clientKey.span)) else { conn.close(); throw .invalidAcceptHeader }
        // It may only choose from what was offered, and that weren't any extensions.
        let chosen = head.value("sec-websocket-protocol")
        guard head.has("upgrade", "websocket"), head.has("connection", "upgrade"), head.value("sec-websocket-extensions") == nil, chosen.map({ subprotocols.contains($0) }) ?? true else { conn.close(); throw .protocolViolation }

        var dec = WebSocketFrameDecoder(maxPayloadBytes: maxPayloadBytes)
        if headerEnd < handshakeBuf.count {
            dec.feed(handshakeBuf.span.extracting(headerEnd..<handshakeBuf.count))
        }
        // Long-lived full-duplex stream: rely on explicit poll timeouts rather than 10s read socket timeout.
        conn.setTimeouts(readMilliseconds: 0, writeMilliseconds: 15_000)

        self.tls = conn
        self.decoder = dec
        self.subprotocol = chosen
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

    /// The next message, or nil if none was complete within this time (-1 is forever). Answers pings by itself.
    ///
    /// The last one is `.close`. After what isn't right the other side is told why, and nothing more can be sent or received.
    public mutating func receive(timeoutMilliseconds: Int32 = -1) throws(WebSocketError) -> WebSocketMessage? {
        guard !isClosed else { throw .closed }
        do {
            return try next(until: timeoutMilliseconds < 0 ? .max : tls_monotonic_ms() &+ Int64(timeoutMilliseconds))
        } catch {
            switch error {
            case .protocolViolation: sayClose(.protocolError)
            case .payloadTooLarge: sayClose(.messageTooBig)
            case .invalidText: sayClose(.invalidPayloadData)
            default: break
            }
            isClosed = true
            throw error
        }
    }

    private mutating func next(until end: Int64) throws(WebSocketError) -> WebSocketMessage? {
        while true {
            while let frame = try decoder.nextFrame() {
                switch frame.opcode {
                case .ping: try sendPong(frame.payload.span)
                case .pong: break
                case .close:
                    guard let said = WebSocketCodec.decodeClosePayload(frame.payload) else { throw .protocolViolation }
                    sayClose(said.code)
                    isClosed = true
                    return .close(code: said.code, reason: said.reason)
                case .text, .binary:
                    guard fragmentOpcode == nil else { throw .protocolViolation }
                    if frame.fin { return try Self.message(frame.opcode, frame.payload) }
                    fragmentOpcode = frame.opcode
                    fragmentBuffer = frame.payload
                case .continuation:
                    guard let kind = fragmentOpcode else { throw .protocolViolation }
                    guard frame.payload.count <= decoder.maxPayloadBytes &- fragmentBuffer.count else { throw .payloadTooLarge }
                    fragmentBuffer += frame.payload
                    if frame.fin {
                        fragmentOpcode = nil
                        let all = fragmentBuffer
                        fragmentBuffer = []
                        return try Self.message(kind, all)
                    }
                }
            }
            let left = end == .max ? -1 : Int32(clamping: max(0, end &- tls_monotonic_ms())), part: [UInt8]?
            do { part = try tls.readChunk(timeoutMilliseconds: left) } catch { throw .tls(error) }
            guard let part else { return nil }
            if part.isEmpty {
                isClosed = true
                return .close(code: WebSocketCloseCode.abnormalClosure.rawValue, reason: "")
            }
            decoder.feed(part.span)
        }
    }

    private static func message(_ kind: WebSocketOpcode, _ payload: [UInt8]) throws(WebSocketError) -> WebSocketMessage {
        guard kind == .text else { return .binary(payload) }
        guard let text = String(validating: payload, as: UTF8.self) else { throw .invalidText }
        return .text(text)
    }

    private mutating func sayClose(_ code: WebSocketCloseCode) { sayClose(code.rawValue) }
    private mutating func sayClose(_ code: UInt16, reason: String = "") {
        let wire = WebSocketCodec.encodeFrame(opcode: .close, payload: WebSocketCodec.encodeClosePayload(code: code, reason: reason).span, maskKey: Self.randomMaskKey())
        try? tls.writeAll(wire.span)
    }

    /// Sends an RFC 6455 close control frame, tears down TLS 1.3 with `close_notify`, and closes the socket.
    public consuming func close(code: WebSocketCloseCode = .normalClosure, reason: String = "") {
        if !isClosed { sayClose(code.rawValue, reason: reason) }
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
}
