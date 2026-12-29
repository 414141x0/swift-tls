# ``TLS13``

POSIX TCP transport adapter and HTTP/1.1 client layered on top of the sans-I/O ``TLS13Core`` protocol engine, ``CryptoCore``, ``CryptoX509``, `ByteCodecs`, and `SIMDKit`.

## Overview

`TLS13` binds ``TLS13Core``'s pure sans-I/O RFC 8446 state machine to raw POSIX sockets (`CTLSNet`) with zero Apple frameworks, zero `/usr/bin/curl`, and zero `unsafe` code:

- **Thin Transport Layer**: ``TLS13Connection`` drives ``TLSClientSession`` over single-owner ``TCPConnection`` sockets with buffered 16 KB `read(2)` feeding and post-handshake `KeyUpdate` support.
- **Native Ecosystem HTTP/1.1**: ``HTTPSClient`` loads `/etc/ssl/cert.pem` via POSIX `open`/`read` into ``X509TrustStore``, parses headers with `SIMDKit`, and decompresses `Content-Encoding: gzip` / `deflate` via `ByteCodecs` (`Inflate`).

## Topics

### Connections & HTTPS
- ``TLS13Connection``
- ``HTTPSClient``
- ``HTTPSResponse``
- ``TCPConnection``

### Re-exported Sans-I/O Core
- ``TLSClientSession``
- ``TLSConfiguration``
- ``TLSConnectionInfo``
- ``TLS13CipherSuite``
- ``TLS13Error``
