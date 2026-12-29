# ``TLS13``

POSIX TCP transport adapter and HTTP/1.1 client layered on top of the zero-dependency ``TLSTypes`` vocabulary, the pure sans-I/O ``TLS13Core`` protocol engine, ``CryptoCore``, ``CryptoX509``, `ByteCodecs`, and `SIMDKit`.

## Overview

`TLS13` binds ``TLS13Core``'s pure sans-I/O RFC 8446 state machine to raw POSIX sockets (`CTLSNet`) with **zero external dependencies**, zero Apple frameworks, zero `/usr/bin/curl`, and zero `unsafe` code:

- **Thin Transport Layer**: ``TLS13Connection`` drives ``TLSClientSession`` (including optional `X25519MLKEM768` hybrid post-quantum negotiation, SPKI pinning, ALPN, and post-handshake `KeyUpdate`) over single-owner ``TCPConnection`` sockets.
- **Native Ecosystem HTTP/1.1**: ``HTTPSClient`` loads `/etc/ssl/cert.pem` via POSIX `open`/`read` into ``X509TrustStore`` (64-byte `SIMDKit` PEM framing + 16-byte NEON Base64), parses headers with `SIMDKit`, and decompresses `Content-Encoding: gzip` / `deflate` via `ByteCodecs` (`Inflate`).

## Topics

### Connections & HTTPS
- ``TLS13Connection``
- ``HTTPSClient``
- ``HTTPSResponse``
- ``TCPConnection``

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
- ``TLS13Error``
