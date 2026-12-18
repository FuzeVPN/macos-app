// SPDX-License-Identifier: MPL-2.0
//
// OpenVPN client identity material, built in the application without
// OpenSSL: a P-256 key (PKCS#8 PEM, as the Windows runner writes it with
// PEM_write_bio_PrivateKey) and a PKCS#10 certificate signing request encoded
// by hand in DEREncoder. The request matches the Windows one
// (openvpn_core_module.cpp CreateIdentity): version 0, a single common name,
// the P-256 public key, no attribute and no extension, ECDSA with SHA-256.
// Only the common name differs: "FuzeVPN macOS". The API derives the real
// certificate subject itself.

import CryptoKit
import Foundation

/// Minimal DER encoder for the structures built in this file.
enum DEREncoder {
    /// Definite-length octets for `count` content bytes.
    static func length(_ count: Int) -> [UInt8] {
        precondition(count >= 0, "negative DER length")
        if count < 0x80 { return [UInt8(count)] }
        var octets: [UInt8] = []
        var value = count
        while value > 0 {
            octets.insert(UInt8(value & 0xff), at: 0)
            value >>= 8
        }
        return [0x80 | UInt8(octets.count)] + octets
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        [tag] + length(content.count) + content
    }

    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        tlv(0x30, elements.flatMap { $0 })
    }

    /// SET OF: DER orders the encoded members.
    static func set(_ elements: [[UInt8]]) -> [UInt8] {
        let ordered = elements.sorted { $0.lexicographicallyPrecedes($1) }
        return tlv(0x31, ordered.flatMap { $0 })
    }

    /// Non-negative INTEGER.
    static func integer(_ value: Int) -> [UInt8] {
        precondition(value >= 0, "negative DER integer")
        var octets: [UInt8] = []
        var remaining = value
        repeat {
            octets.insert(UInt8(remaining & 0xff), at: 0)
            remaining >>= 8
        } while remaining > 0
        if octets[0] & 0x80 != 0 { octets.insert(0, at: 0) }
        return tlv(0x02, octets)
    }

    static func objectIdentifier(_ components: [UInt]) -> [UInt8] {
        precondition(components.count >= 2 && components[0] <= 2, "invalid object identifier")
        var content: [UInt8] = []
        let arcs = [components[0] * 40 + components[1]] + Array(components.dropFirst(2))
        for arc in arcs {
            var chunk: [UInt8] = [UInt8(arc & 0x7f)]
            var value = arc >> 7
            while value > 0 {
                chunk.insert(UInt8(value & 0x7f) | 0x80, at: 0)
                value >>= 7
            }
            content += chunk
        }
        return tlv(0x06, content)
    }

    static func utf8String(_ text: String) -> [UInt8] {
        tlv(0x0c, Array(text.utf8))
    }

    /// BIT STRING without unused bits.
    static func bitString(_ octets: [UInt8]) -> [UInt8] {
        tlv(0x03, [0x00] + octets)
    }

    /// Context-specific constructed tag `[number]`.
    static func contextConstructed(_ number: UInt8, _ content: [UInt8]) -> [UInt8] {
        precondition(number < 31, "high tag numbers are not used")
        return tlv(0xa0 | number, content)
    }
}

enum PEMText {
    /// PEM text with 64-character base64 lines and a final line feed, the
    /// layout OpenSSL writes.
    static func encode(_ der: [UInt8], label: String) -> String {
        let body = Data(der).base64EncodedString(
            options: [.lineLength64Characters, .endLineWithLineFeed]
        )
        return "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
    }

    /// DER contents of every `label` block of `text`, in order. A block whose
    /// body is not valid base64 is skipped. Line ends may be LF or CRLF;
    /// surrounding spaces are ignored.
    static func decodeAll(_ text: String, label: String) -> [Data] {
        let begin = "-----BEGIN \(label)-----"
        let end = "-----END \(label)-----"
        var blocks: [Data] = []
        var body: String?
        // Not split(separator: "\n"): "\r\n" is a single Character in Swift.
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }
            if body == nil {
                if line == begin { body = "" }
                continue
            }
            if line == end {
                if let collected = body, !collected.isEmpty,
                   let data = Data(base64Encoded: collected) {
                    blocks.append(data)
                }
                body = nil
                continue
            }
            body? += line
        }
        return blocks
    }
}

enum CSRBuilderError: Error {
    case keyEncodingMismatch
    case signatureCheckFailed
}

/// PKCS#10 request and PKCS#8 key for the OpenVPN client identity.
enum CSRBuilder {
    static let commonName = "FuzeVPN macOS"

    // 2.5.4.3 commonName
    private static let commonNameOID: [UInt] = [2, 5, 4, 3]
    // 1.2.840.10045.2.1 id-ecPublicKey
    private static let ecPublicKeyOID: [UInt] = [1, 2, 840, 10045, 2, 1]
    // 1.2.840.10045.3.1.7 prime256v1
    private static let prime256v1OID: [UInt] = [1, 2, 840, 10045, 3, 1, 7]
    // 1.2.840.10045.4.3.2 ecdsa-with-SHA256 (no parameters, RFC 5758)
    private static let ecdsaWithSHA256OID: [UInt] = [1, 2, 840, 10045, 4, 3, 2]

    /// Name ::= SEQUENCE OF RelativeDistinguishedName, one CN attribute.
    static func subject(commonName: String) -> [UInt8] {
        DEREncoder.sequence([
            DEREncoder.set([
                DEREncoder.sequence([
                    DEREncoder.objectIdentifier(commonNameOID),
                    DEREncoder.utf8String(commonName),
                ]),
            ]),
        ])
    }

    /// SubjectPublicKeyInfo of a P-256 key (uncompressed point).
    static func subjectPublicKeyInfo(_ publicKey: P256.Signing.PublicKey) -> [UInt8] {
        DEREncoder.sequence([
            DEREncoder.sequence([
                DEREncoder.objectIdentifier(ecPublicKeyOID),
                DEREncoder.objectIdentifier(prime256v1OID),
            ]),
            DEREncoder.bitString(Array(publicKey.x963Representation)),
        ])
    }

    /// CertificationRequestInfo with an empty attribute set (`A0 00`), as
    /// OpenSSL encodes an X509_REQ without attributes.
    static func certificationRequestInfo(
        publicKey: P256.Signing.PublicKey,
        commonName: String
    ) -> [UInt8] {
        DEREncoder.sequence([
            DEREncoder.integer(0),
            subject(commonName: commonName),
            subjectPublicKeyInfo(publicKey),
            DEREncoder.contextConstructed(0, []),
        ])
    }

    /// DER CertificationRequest signed with `key` (ECDSA, SHA-256).
    static func certificationRequest(
        for key: P256.Signing.PrivateKey,
        commonName: String = CSRBuilder.commonName
    ) throws -> [UInt8] {
        let info = certificationRequestInfo(publicKey: key.publicKey, commonName: commonName)
        let message = Data(info)
        let signature = try key.signature(for: message)
        guard key.publicKey.isValidSignature(signature, for: message) else {
            throw CSRBuilderError.signatureCheckFailed
        }
        return DEREncoder.sequence([
            info,
            DEREncoder.sequence([DEREncoder.objectIdentifier(ecdsaWithSHA256OID)]),
            DEREncoder.bitString(Array(signature.derRepresentation)),
        ])
    }

    /// A new client identity: PKCS#8 "PRIVATE KEY" PEM and the matching
    /// "CERTIFICATE REQUEST" PEM.
    static func makeIdentity() throws -> (privateKeyPem: String, csrPem: String) {
        let key = P256.Signing.PrivateKey()
        let privateKeyPem = key.pemRepresentation
        // The PEM is what the extension later hands to OpenVPN: make sure it
        // reloads to the same key before it is stored.
        let reloaded = try P256.Signing.PrivateKey(pemRepresentation: privateKeyPem)
        guard reloaded.publicKey.x963Representation == key.publicKey.x963Representation else {
            throw CSRBuilderError.keyEncodingMismatch
        }
        let request = try certificationRequest(for: key)
        return (privateKeyPem, PEMText.encode(request, label: "CERTIFICATE REQUEST"))
    }
}
