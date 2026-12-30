# ``TLS``

POSIX TCP transport adapter and HTTP/1.1 client layered on top of the zero-dependency ``TLSTypes`` vocabulary, the pure sans-I/O ``TLSCore`` protocol engine, ``CryptoCore``, ``CryptoX509``, `ByteCodecs`, and `SIMDKit`.

## Overview

`TLS` binds ``TLSCore``'s pure sans-I/O RFC 8446 state machine to raw POSIX sockets (`CTLSNet`) with **zero external dependencies**, zero Apple frameworks, zero `/usr/bin/curl`, and zero `unsafe` code:

- **Thin Transport Layer**: ``TLSConnection`` drives ``TLSClientSession`` (including optional `X25519MLKEM768` hybrid post-quantum negotiation, SPKI pinning, ALPN, `poll(2)` timeout reads, and post-handshake `KeyUpdate`) over single-owner ``TCPConnection`` sockets.
- **HTTP/1.1**: ``HTTPSClient`` reads a response while it comes, knows when it is whole, unpacks gzip and Brotli up to a limit, and follows redirects without giving secrets to another host.
- **Logging in**: ``LoginListener`` waits for the browser, and only takes the page that was opened.
- **Pure Embedded RFC 6455 WebSocket**: ``WebSocketConnection`` and sans-I/O ``WebSocketCodec`` / ``WebSocketFrameDecoder`` implement full-duplex `wss://` over TLS 1.3 with 16-byte NEON SIMD XOR masking, `Sec-WebSocket-Accept` verification, continuation frame reassembly, and automatic Ping/Pong handling.

## Topics

### Connections & HTTPS
- ``TLSConnection``
- ``HTTPSClient``
- ``HTTPSResponse``
- ``HTTPHeader``
- ``TCPConnection``
- ``LoginListener``
- ``Browser``

### WebSocket (RFC 6455)
- ``WebSocketConnection``
- ``WebSocketCodec``
- ``WebSocketFrameDecoder``
- ``WebSocketFrame``
- ``WebSocketMessage``
- ``WebSocketOpcode``
- ``WebSocketCloseCode``
- ``WebSocketError``

### Re-exported Vocabulary & Sans-I/O Core
- ``TLSCipherSuite``
- ``TLSAlert``
- ``TLSKeyExchangeGroup``
- ``TLSClientSession``
- ``TLSServerSession``
- ``TLSConfiguration``
- ``TLSConnectionInfo``
- ``TLSRecordSizing``
- ``TLSOutput``
- ``QUICTLSKeySchedule``
- ``TLSError``
