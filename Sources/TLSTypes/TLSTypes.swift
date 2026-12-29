// TLSTypes.swift — Zero-dependency pure Embedded Swift TLS protocol vocabulary shared across
// Stream TLS, DTLS, and QUIC TLS (`TLSAlert`, `TLSCipherSuite`, `TLSVersion`, `TLSRole`,
// `TLSEncryptionLevel`, `TLSKeyExchangeGroup`, `TLSServerName`, `TLSApplicationProtocol`).

// MARK: - TLSAlert (RFC 8446 §6.2)

/// Typed RFC 8446 TLS alert description codes.
@frozen
public enum TLSAlert: UInt8, Equatable, Hashable, Sendable {
    case closeNotify = 0
    case unexpectedMessage = 10
    case badRecordMAC = 20
    case recordOverflow = 22
    case handshakeFailure = 40
    case badCertificate = 42
    case unsupportedCertificate = 43
    case certificateRevoked = 44
    case certificateExpired = 45
    case certificateUnknown = 46
    case illegalParameter = 47
    case unknownCA = 48
    case accessDenied = 49
    case decodeError = 50
    case decryptError = 51
    case protocolVersion = 70
    case insufficientSecurity = 71
    case internalError = 80
    case userCanceled = 90
    case missingExtension = 109
    case unsupportedExtension = 110
    case unrecognizedName = 112
    case badCertificateStatusResponse = 113
    case unknownPSKIdentity = 115
    case certificateRequired = 116
    case noApplicationProtocol = 120
    case echRequired = 121

    /// Human-readable alert name usable in Embedded Swift without runtime reflection.
    public var name: String {
        switch self {
        case .closeNotify: "close_notify"
        case .unexpectedMessage: "unexpected_message"
        case .badRecordMAC: "bad_record_mac"
        case .recordOverflow: "record_overflow"
        case .handshakeFailure: "handshake_failure"
        case .badCertificate: "bad_certificate"
        case .unsupportedCertificate: "unsupported_certificate"
        case .certificateRevoked: "certificate_revoked"
        case .certificateExpired: "certificate_expired"
        case .certificateUnknown: "certificate_unknown"
        case .illegalParameter: "illegal_parameter"
        case .unknownCA: "unknown_ca"
        case .accessDenied: "access_denied"
        case .decodeError: "decode_error"
        case .decryptError: "decrypt_error"
        case .protocolVersion: "protocol_version"
        case .insufficientSecurity: "insufficient_security"
        case .internalError: "internal_error"
        case .userCanceled: "user_canceled"
        case .missingExtension: "missing_extension"
        case .unsupportedExtension: "unsupported_extension"
        case .unrecognizedName: "unrecognized_name"
        case .badCertificateStatusResponse: "bad_certificate_status_response"
        case .unknownPSKIdentity: "unknown_psk_identity"
        case .certificateRequired: "certificate_required"
        case .noApplicationProtocol: "no_application_protocol"
        case .echRequired: "ech_required"
        }
    }
}

// MARK: - TLSVersion, TLSRole & TLSEncryptionLevel

/// Wire protocol version identifier.
@frozen
public enum TLSVersion: UInt16, Equatable, Hashable, Sendable {
    case tls12 = 0x0303
    case tls13 = 0x0304
    case dtls12 = 0xFEFD
    case dtls13 = 0xFEFC
}

/// Endpoint role in a TLS handshake.
@frozen
public enum TLSRole: UInt8, Equatable, Hashable, Sendable {
    case client = 0
    case server = 1
}

/// RFC 8446 / RFC 9001 encryption epoch level shared by Stream TLS and QUIC TLS.
@frozen
public enum TLSEncryptionLevel: UInt8, Equatable, Hashable, Sendable {
    case initial = 0
    case earlyData = 1
    case handshake = 2
    case application = 3
}

// MARK: - Cipher Suites & Named Key Exchange Groups

/// TLS 1.3 AEAD cipher suites (RFC 8446 §B.4).
@frozen
public enum TLSCipherSuite: UInt16, Equatable, Hashable, CaseIterable, Sendable {
    /// `TLS_AES_128_GCM_SHA256` (0x1301)
    case aes128GCMSHA256 = 0x1301
    /// `TLS_AES_256_GCM_SHA384` (0x1302)
    case aes256GCMSHA384 = 0x1302
    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
    case chacha20Poly1305SHA256 = 0x1303

    public var keyLength: Int {
        switch self {
        case .aes128GCMSHA256: 16
        case .aes256GCMSHA384: 32
        case .chacha20Poly1305SHA256: 32
        }
    }

    public var hashLength: Int {
        switch self {
        case .aes256GCMSHA384: 48
        case .aes128GCMSHA256, .chacha20Poly1305SHA256: 32
        }
    }

    public var usesSHA384: Bool { self == .aes256GCMSHA384 }
}

/// Compatibility alias preserving `TLS13CipherSuite` source compatibility.
public typealias TLS13CipherSuite = TLSCipherSuite

/// TLS 1.3 NamedGroups including classical ECDHE and hybrid post-quantum `X25519MLKEM768` (`0x11EC`).
@frozen
public enum TLSKeyExchangeGroup: UInt16, Equatable, Hashable, Sendable {
    case secp256r1 = 0x0017
    case secp384r1 = 0x0018
    case x25519 = 0x001D
    /// IETF `draft-ietf-tls-ecdhe-mlkem` hybrid post-quantum key exchange (`ML-KEM-768 || X25519`).
    case x25519MLKEM768 = 0x11EC

    /// `true` when this named group combines classical ECDHE with a post-quantum KEM.
    public var isPostQuantumHybrid: Bool {
        self == .x25519MLKEM768
    }
}

// MARK: - Validated SNI & ALPN Vocabulary Types

/// Vocabulary validation errors for ``TLSServerName`` and ``TLSApplicationProtocol``.
@frozen
public enum TLSVocabularyError: Error, Equatable, Hashable, Sendable {
    case invalidLength(actual: Int)
}

/// Validated RFC 6066 Server Name Indication (SNI) identifier (`1...65535` bytes).
public struct TLSServerName: Equatable, Hashable, Sendable {
    private let storage: [UInt8]

    public init(bytes: borrowing Span<UInt8>) throws(TLSVocabularyError) {
        guard !bytes.isEmpty, bytes.count <= Int(UInt16.max) else {
            throw .invalidLength(actual: bytes.count)
        }
        self.storage = [UInt8](capacity: bytes.count) { out in
            for i in 0..<bytes.count { out.append(bytes[i]) }
        }
    }

    public init(_ hostname: String) throws(TLSVocabularyError) {
        try self.init(bytes: hostname.utf8Span.span)
    }

    public var byteCount: Int { storage.count }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { storage.span }
    }

    public var stringValue: String {
        String(decoding: storage, as: UTF8.self)
    }
}

/// Validated RFC 7301 ALPN protocol identifier (`1...255` bytes).
public struct TLSApplicationProtocol: Equatable, Hashable, Sendable {
    private let storage: [UInt8]

    public init(bytes: borrowing Span<UInt8>) throws(TLSVocabularyError) {
        guard !bytes.isEmpty, bytes.count <= Int(UInt8.max) else {
            throw .invalidLength(actual: bytes.count)
        }
        self.storage = [UInt8](capacity: bytes.count) { out in
            for i in 0..<bytes.count { out.append(bytes[i]) }
        }
    }

    public init(_ name: String) throws(TLSVocabularyError) {
        try self.init(bytes: name.utf8Span.span)
    }

    public var byteCount: Int { storage.count }

    public var span: Span<UInt8> {
        @_lifetime(borrow self)
        get { storage.span }
    }

    public var stringValue: String {
        String(decoding: storage, as: UTF8.self)
    }

    public static let http1_1 = try! TLSApplicationProtocol("http/1.1")
    public static let h2 = try! TLSApplicationProtocol("h2")
    public static let h3 = try! TLSApplicationProtocol("h3")
}
