// TLSConnection.swift — Thin POSIX TCP transport adapter driving the pure sans-I/O `TLSClientSession`.
// Zero Apple frameworks, zero curl, zero unsafe.

import CTLSNet
public import CryptoX509
public import TLSCore
public import TLSTypes

// MARK: - RAII POSIX TCP Socket

/// Single-owner POSIX TCP stream socket closed automatically in `deinit` or explicitly via `discard self`.
@frozen
public struct TCPConnection: ~Copyable {
    public let fd: Int32

    /// Connects a TCP socket to `host:port`.
    public init(host: String, port: UInt16) throws(TLSError) {
        var hostBytes = [UInt8](host.utf8)
        guard !hostBytes.isEmpty else { throw .invalidURL }
        hostBytes.append(0)
        let raw = tls_tcp_connect(hostBytes.span.bytes, port)
        guard raw >= 0 else { throw .connectFailed }
        self.fd = raw
    }

    public borrowing func writeAll(_ bytes: borrowing Span<UInt8>) throws(TLSError) {
        var sent = 0
        while sent < bytes.count {
            let chunk = bytes.extracting(sent..<bytes.count)
            let w = tls_fd_write(fd, chunk.bytes)
            guard w > 0 else { throw .ioError }
            sent &+= Int(w)
        }
    }

    /// Reads up to `buffer.count` bytes from the socket in a single `read(2)` call (`0` indicates clean EOF).
    public borrowing func readSome(into buffer: inout MutableSpan<UInt8>) throws(TLSError) -> Int {
        var raw = buffer.mutableBytes
        let r = tls_fd_read(fd, &raw)
        if r == 0 { return 0 }
        guard r > 0 else { throw .ioError }
        return Int(r)
    }

    public borrowing func readExact(into buffer: inout MutableSpan<UInt8>) throws(TLSError) {
        var got = 0
        while got < buffer.count {
            var slice = buffer._mutatingExtracting(got..<buffer.count)
            var raw = slice.mutableBytes
            let r = tls_fd_read(fd, &raw)
            if r == 0 { throw .unexpectedEOF }
            guard r > 0 else { throw .ioError }
            got &+= Int(r)
        }
    }

    /// Waits up to `timeoutMilliseconds` for readable socket bytes (`-1` waits indefinitely).
    /// Returns `true` if `readSome` can proceed immediately without blocking, `false` on timeout.
    public borrowing func pollReadable(timeoutMilliseconds: Int32) throws(TLSError) -> Bool {
        let r = tls_fd_poll(fd, timeoutMilliseconds)
        if r == 0 { return false }
        guard r > 0 else { throw .ioError }
        return true
    }

    /// Configures socket-level receive and send timeouts (`0` disables the timeout for long-lived streams).
    public borrowing func setTimeouts(readMilliseconds: Int32, writeMilliseconds: Int32) {
        tls_tcp_set_timeouts(fd, readMilliseconds, writeMilliseconds)
    }

    public consuming func close() {
        if fd >= 0 { tls_fd_close(fd) }
        discard self
    }

    deinit {
        if fd >= 0 { tls_fd_close(fd) }
    }
}

// MARK: - Synchronous POSIX Transport Adapter for TLSClientSession

/// Synchronous POSIX TCP TLS 1.3 client connection built as a thin adapter over sans-I/O ``TLSClientSession``.
public struct TLSConnection: ~Copyable {
    private var tcp: TCPConnection
    private var session: TLSClientSession
    private var ioScratch: [UInt8]
    private var peerClosed: Bool = false

    /// Negotiated TLS 1.3 session metadata (cipher suite, ALPN, key-exchange group, hostname).
    public let connectionInfo: TLSConnectionInfo

    /// Negotiated TLS 1.3 cipher suite.
    public var cipherSuite: TLSCipherSuite { connectionInfo.cipherSuite }

    /// Server hostname verified against the leaf certificate.
    public var hostname: String { connectionInfo.hostname }

    /// Connects to `host:port` using default TLS 1.3 settings and `trustStore`.
    public init(host: String, port: UInt16 = 443, trustStore: X509TrustStore) throws(TLSError) {
        try self.init(configuration: TLSConfiguration(hostname: host, trustStore: trustStore), port: port)
    }

    /// Connects to `configuration.hostname:port` and drives the sans-I/O ``TLSClientSession`` handshake to completion.
    @inline(never)
    public init(configuration: TLSConfiguration, port: UInt16 = 443) throws(TLSError) {
        let tcp = try TCPConnection(host: configuration.hostname, port: port)
        var session = TLSClientSession(configuration: configuration)
        var scratch = [UInt8](repeating: 0, count: 16384)
        var outScratch: [UInt8] = []
        outScratch.reserveCapacity(1024)

        var negotiated: TLSConnectionInfo? = nil
        while negotiated == nil {
            if session.hasPendingOutbound {
                outScratch.removeAll(keepingCapacity: true)
                session.drainOutbound(into: &outScratch)
                try tcp.writeAll(outScratch.span)
            }
            var needIO = false
            while !needIO && negotiated == nil {
                let event = try session.step()
                if session.hasPendingOutbound {
                    outScratch.removeAll(keepingCapacity: true)
                    session.drainOutbound(into: &outScratch)
                    try tcp.writeAll(outScratch.span)
                }
                switch event {
                case .needMoreData:
                    needIO = true
                case .handshakeProgress:
                    continue
                case .capabilityRequired:
                    throw .invalidState
                case .handshakeComplete(let info):
                    negotiated = info
                case .closeNotify:
                    throw .unexpectedEOF
                case .applicationData:
                    throw .handshakeProtocolError
                }
            }
            if negotiated == nil {
                var ms = scratch.mutableSpan
                let n = try tcp.readSome(into: &ms)
                guard n > 0 else { throw .unexpectedEOF }
                session.feedInbound(scratch.span.extracting(first: n))
            }
        }

        // Flush Client Finished (and any middlebox CCS) before returning
        if session.hasPendingOutbound {
            outScratch.removeAll(keepingCapacity: true)
            session.drainOutbound(into: &outScratch)
            try tcp.writeAll(outScratch.span)
        }

        guard let info = negotiated else { throw .handshakeProtocolError }
        self.tcp = tcp
        self.session = session
        self.ioScratch = scratch
        self.connectionInfo = info
    }

    /// Encrypts and transmits `data` in RFC 8446 16 KB TLS records.
    public mutating func writeAll(_ data: borrowing Span<UInt8>) throws(TLSError) {
        try session.writeApplicationData(data)
        try flushOutbound()
    }

    /// Reads the next decrypted application data chunk (returns empty array on clean EOF / `close_notify`).
    public mutating func readChunk() throws(TLSError) -> [UInt8] {
        if peerClosed { return [] }
        while true {
            let event = try session.step()
            if session.hasPendingOutbound {
                try flushOutbound()
            }
            switch event {
            case .applicationData(let data):
                return data
            case .closeNotify:
                peerClosed = true
                return []
            case .handshakeProgress, .handshakeComplete, .capabilityRequired:
                continue
            case .needMoreData:
                var ms = ioScratch.mutableSpan
                let n = try tcp.readSome(into: &ms)
                if n == 0 {
                    peerClosed = true
                    return []
                }
                session.feedInbound(ioScratch.span.extracting(first: n))
            }
        }
    }

    /// Configures socket-level receive and send timeouts (`0` disables timeouts for persistent WebSockets).
    public borrowing func setTimeouts(readMilliseconds: Int32, writeMilliseconds: Int32) {
        tcp.setTimeouts(readMilliseconds: readMilliseconds, writeMilliseconds: writeMilliseconds)
    }

    /// Reads the next decrypted application data chunk, waiting at most `timeoutMilliseconds` for wire data.
    ///
    /// - Returns: `nil` on poll timeout, `[]` on clean EOF / `close_notify`, or decrypted bytes.
    public mutating func readChunk(timeoutMilliseconds: Int32) throws(TLSError) -> [UInt8]? {
        if peerClosed { return [] }
        while true {
            let event = try session.step()
            if session.hasPendingOutbound {
                try flushOutbound()
            }
            switch event {
            case .applicationData(let data):
                return data
            case .closeNotify:
                peerClosed = true
                return []
            case .handshakeProgress, .handshakeComplete, .capabilityRequired:
                continue
            case .needMoreData:
                let ready = try tcp.pollReadable(timeoutMilliseconds: timeoutMilliseconds)
                if !ready { return nil }
                var ms = ioScratch.mutableSpan
                let n = try tcp.readSome(into: &ms)
                if n == 0 {
                    peerClosed = true
                    return []
                }
                session.feedInbound(ioScratch.span.extracting(first: n))
            }
        }
    }

    /// Initiates an RFC 8446 §4.6.3 `KeyUpdate` over the active TLS 1.3 connection.
    public mutating func updateKeys(requestPeerUpdate: Bool = false) throws(TLSError) {
        try session.initiateKeyUpdate(requestPeerUpdate: requestPeerUpdate)
        try flushOutbound()
    }

    /// Sends an encrypted `close_notify` alert, wipes keys, and closes the underlying TCP socket.
    public consuming func close() {
        session.queueCloseNotify()
        try? flushOutbound()
        tcp.close()
    }

    private mutating func flushOutbound() throws(TLSError) {
        guard session.hasPendingOutbound else { return }
        var out: [UInt8] = []
        session.drainOutbound(into: &out)
        try tcp.writeAll(out.span)
    }
}
