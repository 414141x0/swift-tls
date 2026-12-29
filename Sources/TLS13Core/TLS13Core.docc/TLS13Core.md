# ``TLS13Core``

Pure sans-I/O RFC 8446 TLS 1.3 (Client, Server, Hybrid Post-Quantum `X25519MLKEM768`, PSK `NewSessionTicket`, Capability Suspension) and RFC 9001 QUIC TLS key schedule in Embedded Swift with zero sockets, zero file I/O, zero Apple frameworks, and zero `unsafe` code.

## Topics

### Stream TLS Client & Server
- ``TLSClientSession``
- ``TLSServerSession``
- ``TLSConfiguration``
- ``TLSServerConfiguration``
- ``TLSConnectionInfo``
- ``TLSHandshakeState``
- ``TLSInboundEvent``

### Zero-Allocation Record I/O & Capabilities
- ``TLSRecordSizing``
- ``TLSOutput``
- ``TLSCapabilityRequest``
- ``TLSCapabilityResponse``
- ``TLSCapabilityToken``
- ``TLSResumptionTicket``

### QUIC TLS (RFC 9001)
- ``QUICTLSKeySchedule``
- ``QUICPacketKeys``
- ``QUICInitialKeyPair``
- ``QUICSecretDirection``

### Errors
- ``TLS13Error``
