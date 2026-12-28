import CryptoKit
import Foundation

enum DeviceCryptoError: Error {
    case invalidKey
}

struct DeviceKeys: Codable {
    var deviceId: String?
    var email: String?
    var api: String?
    var signPrivateKey: String
    var signPublicKey: String
    var hpkePrivateKey: String
    var hpkePublicKey: String
}

enum DeviceCrypto {
    static func generate() -> DeviceKeys {
        let signing = Curve25519.Signing.PrivateKey()
        let wrapping = Curve25519.KeyAgreement.PrivateKey()
        return DeviceKeys(
            signPrivateKey: signing.rawRepresentation.base64EncodedString(),
            signPublicKey: signing.publicKey.rawRepresentation.base64EncodedString(),
            hpkePrivateKey: wrapping.rawRepresentation.base64EncodedString(),
            hpkePublicKey: wrapping.publicKey.rawRepresentation.base64EncodedString()
        )
    }

    static func fingerprint(_ signPublicKey: String) throws -> String {
        let digest = SHA256.hash(data: try decode(signPublicKey))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        let prefix = String(hex.prefix(16))
        return stride(from: 0, to: 16, by: 4).map { index in
            let start = prefix.index(prefix.startIndex, offsetBy: index)
            let end = prefix.index(start, offsetBy: 4)
            return String(prefix[start..<end])
        }.joined(separator: " ")
    }

    static func signRequest(
        privateKey: String,
        method: String,
        path: String,
        timestamp: String,
        nonce: String,
        body: Data
    ) throws -> String {
        let digest = SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
        let message = "\(method.uppercased())\n\(path)\n\(timestamp)\n\(nonce)\n\(digest)"
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: decode(privateKey))
        return try key.signature(for: Data(message.utf8)).base64EncodedString()
    }

    static func decode(_ value: String) throws -> Data {
        guard let data = Data(base64Encoded: value) else {
            throw DeviceCryptoError.invalidKey
        }
        return data
    }
}
