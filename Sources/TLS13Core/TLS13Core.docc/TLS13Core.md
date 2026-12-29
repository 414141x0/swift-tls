# ``TLS13Core``

A pure sans-I/O RFC 8446 TLS 1.3 protocol engine in Embedded Swift with zero sockets, zero file I/O, zero Apple frameworks, and zero `unsafe` code.

## Overview

`TLS13Core` separates the RFC 8446 TLS 1.3 cryptographic state machine from transport I/O. It depends exclusively on ``CryptoCore`` and ``CryptoX509`, allowing the exact same verified handshake and record layer to run over POSIX TCP (see ``TLS13``), QUIC, non-blocking event loops, or deterministic in-memory unit tests:

- **Sans-I/O State Machine**: ``TLSClientSession`` queues outbound records into an internal buffer drained via ``TLSClientSession/drainOutbound(into:)`` (including zero-copy `OutputSpan<UInt8>`), accepts arbitrary fragmented wire slices via ``TLSClientSession/feedInbound(_:)``, and emits typed ``TLSInboundEvent`` values from ``TLSClientSession/step()``.
- **Automatic Zeroization**: All ephemeral ECDHE private keys, handshake secrets, and AEAD traffic keys are owned by move-only `~Copyable` zeroizing types and wiped in place via `memset_s` on state transitions, errors, or `deinit`.
- **RFC 8446 Enforcement**: Strictly validates record length limits (§5.2), rejects 64-bit sequence-number overflow (§5.3), negotiates ALPN and `HelloRetryRequest` groups (`x25519`, `secp256r1`, `secp384r1`), evaluates declarative ``CertificateTrustPolicy`` rules, and handles post-handshake `KeyUpdate` (§4.6.3).

## Topics

### Protocol Engine
- ``TLSClientSession``
- ``TLSConfiguration``
- ``TLSConnectionInfo``
- ``TLSHandshakeState``
- ``TLSInboundEvent``

### Cipher Suites, Groups & Errors
- ``TLS13CipherSuite``
- ``TLSKeyExchangeGroup``
- ``TLS13Error``
