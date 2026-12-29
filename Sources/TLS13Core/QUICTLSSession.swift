// QUICTLSSession.swift — Pure Embedded Swift RFC 9001 QUIC TLS 1.3 packet-protection key derivation
// sharing the exact same `CryptoCore` + `TLSTypes` + `TLS13KeySchedule` engine as Stream TLS 1.3.

public import CryptoCore
public import TLSTypes

/// Direction of a QUIC traffic secret (RFC 9001 §5).
@frozen
public enum QUICSecretDirection: UInt8, Equatable, Hashable, Sendable {
    case read = 0
    case write = 1
}

/// Auto-zeroizing RFC 9001 QUIC packet protection key set (`key`, `iv`, `hp` header-protection key).
public struct QUICPacketKeys: ~Copyable, Sendable {
    public let level: TLSEncryptionLevel
    public let direction: QUICSecretDirection
    public let cipherSuite: TLSCipherSuite
    public let key: SymmetricKey
    public let iv: SymmetricKey
    public let headerProtectionKey: SymmetricKey

    /// Derives RFC 9001 §5.1 packet protection keys (`"quic key"`, `"quic iv"`, `"quic hp"`) from `trafficSecret`.
    public init(
        level: TLSEncryptionLevel,
        direction: QUICSecretDirection,
        cipherSuite: TLSCipherSuite,
        trafficSecret: borrowing SymmetricKey
    ) {
        self.level = level
        self.direction = direction
        self.cipherSuite = cipherSuite
        let empty = InlineArray<0, UInt8>(repeating: 0)
        self.key = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: cipherSuite.usesSHA384,
            secret: trafficSecret,
            label: "quic key",
            context: empty.span,
            length: cipherSuite.keyLength
        )
        self.iv = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: cipherSuite.usesSHA384,
            secret: trafficSecret,
            label: "quic iv",
            context: empty.span,
            length: 12
        )
        self.headerProtectionKey = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: cipherSuite.usesSHA384,
            secret: trafficSecret,
            label: "quic hp",
            context: empty.span,
            length: cipherSuite.keyLength
        )
    }
}

/// Paired RFC 9001 §5.2 Initial client & server QUIC packet protection keys (`~Copyable`, auto-wiped on `deinit`).
@frozen
public struct QUICInitialKeyPair: ~Copyable, Sendable {
    public let clientKeys: QUICPacketKeys
    public let serverKeys: QUICPacketKeys

    public init(clientKeys: consuming QUICPacketKeys, serverKeys: consuming QUICPacketKeys) {
        self.clientKeys = clientKeys
        self.serverKeys = serverKeys
    }
}

/// RFC 9001 QUIC v1 (`0x00000001`) key schedule utilities built directly on ``CryptoCore``.
public enum QUICTLSKeySchedule {
    /// RFC 9001 §5.2 QUIC v1 Initial Salt (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
    private static let quicV1InitialSalt: InlineArray<20, UInt8> = [
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A,
    ]

    /// Derives the RFC 9001 §5.2 Initial client and server packet protection keys from `clientDestinationConnectionID`.
    public static func deriveV1InitialKeys(
        clientDestinationConnectionID dcid: borrowing Span<UInt8>,
        localRole: TLSRole
    ) -> QUICInitialKeyPair {
        let initialSecret = TLS13KeySchedule.hkdfExtract(
            usesSHA384: false,
            salt: quicV1InitialSalt.span,
            ikm: dcid
        )
        let empty = InlineArray<0, UInt8>(repeating: 0)
        let clientIn = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: false,
            secret: initialSecret,
            label: "client in",
            context: empty.span,
            length: 32
        )
        let serverIn = TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: false,
            secret: initialSecret,
            label: "server in",
            context: empty.span,
            length: 32
        )
        let cDir: QUICSecretDirection = (localRole == .client) ? .write : .read
        let sDir: QUICSecretDirection = (localRole == .client) ? .read : .write
        let cKeys = QUICPacketKeys(level: .initial, direction: cDir, cipherSuite: .aes128GCMSHA256, trafficSecret: clientIn)
        let sKeys = QUICPacketKeys(level: .initial, direction: sDir, cipherSuite: .aes128GCMSHA256, trafficSecret: serverIn)
        return QUICInitialKeyPair(clientKeys: cKeys, serverKeys: sKeys)
    }

    /// Derives the next RFC 9001 §6.1 Key Phase 1-RTT traffic secret (`"quic ku"`).
    public static func updateTrafficSecret(
        _ currentSecret: borrowing SymmetricKey,
        cipherSuite: TLSCipherSuite
    ) -> SymmetricKey {
        let empty = InlineArray<0, UInt8>(repeating: 0)
        return TLS13KeySchedule.hkdfExpandLabel(
            usesSHA384: cipherSuite.usesSHA384,
            secret: currentSecret,
            label: "quic ku",
            context: empty.span,
            length: cipherSuite.hashLength
        )
    }
}
