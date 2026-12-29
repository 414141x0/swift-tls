# ``TLS13``

A pure Embedded Swift RFC 8446 TLS 1.3 and HTTP/1.1 client built exclusively on ``CryptoCore``, `ByteCodecs`, `SIMDKit`, and POSIX `libSystem`.

## Overview

`TLS13` implements a complete RFC 8446 TLS 1.3 client over raw POSIX TCP sockets (`CTLSNet`) with zero Apple frameworks, zero `/usr/bin/curl`, and zero `unsafe` code:

- **Full Verified Handshake**: X25519, NIST P-256 (`secp256r1`), and NIST P-384 (`secp384r1`) ECDHE key shares, `HelloRetryRequest` group negotiation, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, and `TLS_AES_256_GCM_SHA384`.
- **Real Certificate & Signature Validation**: Loads `/etc/ssl/cert.pem` into ``X509TrustStore``, validates leaf hostname SANs (including RFC 6125 wildcards) and X.509 issuer chains, and verifies `CertificateVerify` via ECDSA P-256/P-384, RSA-PSS (SHA-256/384/512), and Ed25519.
- **Native Ecosystem Compression**: Transparently decompresses `Content-Encoding: gzip` and `deflate` HTTP/1.1 responses using `swift-cg`'s `ByteCodecs` (`Inflate`).

## Topics

### Connections & HTTPS
- ``TLS13Connection``
- ``HTTPSClient``
- ``HTTPSResponse``
- ``TCPConnection``

### Configuration & Errors
- ``TLS13CipherSuite``
- ``TLS13Error``
