# ``TLS``

POSIX TCP transport adapter and HTTP/1.1 client layered on top of the zero-dependency ``TLSTypes`` vocabulary, the pure sans-I/O ``TLSCore`` protocol engine, ``CryptoCore``, ``CryptoX509``, `ByteCodecs`, and `SIMDKit`.

## Overview

`TLS` binds ``TLSCore``'s pure sans-I/O RFC 8446 state machine to raw POSIX sockets (`CTLSNet`) with **zero external dependencies**, zero Apple frameworks, zero `/usr/bin/curl`, and zero `unsafe` code:

- **Thin Transport Layer**: ``TLSConnection`` drives ``TLSClientSession`` (including optional `X25519MLKEM768` hybrid post-quantum negotiation, SPKI pinning, ALPN, `poll(2)` timeout reads, and post-handshake `KeyUpdate`) over single-owner ``TCPConnection`` sockets.
- **Native Ecosystem HTTP/1.1**: ``HTTPSClient`` loads `/etc/ssl/cert.pem` via POSIX `open`/`read` into ``X509TrustStore`` (64-byte `SIMDKit` PEM framing + 16-byte NEON Base64), parses headers with `SIMDKit`, supports arbitrary headers/methods/authorization, and decompresses `Content-Encoding: gzip` / `deflate` via `ByteCodecs` (`Inflate`).
- **Pure Embedded RFC 6455 WebSocket**: ``WebSocketConnection`` and sans-I/O ``WebSocketCodec`` / ``WebSocketFrameDecoder`` implement full-duplex `wss://` over TLS 1.3 with 16-byte NEON SIMD XOR masking, constant-time `Insecure.SHA1` `Sec-WebSocket-Accept` verification, continuation frame reassembly, and automatic Ping/Pong handling.

## Topics

### Connections & HTTPS
- ``TLSConnection``
- ``HTTPSClient``
- ``HTTPSResponse``
- ``HTTPHeader``
- ``TCPConnection``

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
