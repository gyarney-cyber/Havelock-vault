import CryptoKit
import Foundation

enum HV1Error: Error, LocalizedError {
    case invalid
    case unlockFailed
    case recoveryFailed

    var errorDescription: String? {
        switch self {
        case .invalid: return "The vault envelope is not valid."
        case .unlockFailed: return "The master password could not unlock this vault."
        case .recoveryFailed: return "The recovery code could not unlock this vault."
        }
    }
}

struct WrappedKey: Codable {
    var kdf: String
    var memoryKib: Int
    var timeCost: Int
    var parallelism: Int
    var salt: String
    var nonce: String
    var ciphertext: String
}

struct RecoveryWrap: Codable {
    var id: String
    var kdf: String
    var memoryKib: Int
    var timeCost: Int
    var parallelism: Int
    var salt: String
    var nonce: String
    var ciphertext: String

    var wrapped: WrappedKey {
        WrappedKey(
            kdf: kdf,
            memoryKib: memoryKib,
            timeCost: timeCost,
            parallelism: parallelism,
            salt: salt,
            nonce: nonce,
            ciphertext: ciphertext
        )
    }
}

struct SealedBlob: Codable {
    var nonce: String
    var ciphertext: String
}

struct HV1Item: Codable {
    var id: String
    var revision: Int
    var deleted: Bool
    var nonce: String
    var ciphertext: String
}

struct HV1Envelope: Codable {
    var format: String
    var userId: String
    var vaultId: String
    var revision: Int
    var updatedAt: String
    var passwordWrappedUvk: WrappedKey
    var recoveryWrappedUvk: [RecoveryWrap]
    var collections: [String]
    var devices: [String]
    var auditHead: String
    var meta: SealedBlob
    var items: [HV1Item]
}

struct VaultAccount: Codable, Identifiable, Hashable {
    var id: String
    var service: String
    var username: String
    var password: String
    var url: String
    var notes: String
    var totpSecret: String
    var uris: [String]?
    var updatedAt: String?

    init(
        id: String,
        service: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        totpSecret: String,
        uris: [String]? = nil,
        updatedAt: String? = nil
    ) {
        self.id = id
        self.service = service
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes
        self.totpSecret = totpSecret
        self.uris = uris
        self.updatedAt = updatedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
        service = try container.decodeIfPresent(String.self, forKey: .service) ?? ""
        username = try container.decodeIfPresent(String.self, forKey: .username) ?? ""
        password = try container.decodeIfPresent(String.self, forKey: .password) ?? ""
        url = try container.decodeIfPresent(String.self, forKey: .url) ?? ""
        notes = try container.decodeIfPresent(String.self, forKey: .notes) ?? ""
        totpSecret = try container.decodeIfPresent(String.self, forKey: .totpSecret) ?? ""
        uris = try container.decodeIfPresent([String].self, forKey: .uris)
        updatedAt = try container.decodeIfPresent(String.self, forKey: .updatedAt)
    }
}

struct VaultContents {
    var accounts: [VaultAccount]
    var tombstones: [HV1Item]
    var billingEmail: String
    var rotationDays: Int
}

enum HV1 {
    static let format = "hv1"

    static func open(_ envelope: HV1Envelope, password: String) throws -> (VaultContents, Data) {
        let uvk = try unwrap(envelope.passwordWrappedUvk, secret: password, vaultId: envelope.vaultId, kind: "password-wrap")
        return (try decrypt(envelope, uvk: uvk), uvk)
    }

    static func decrypt(_ envelope: HV1Envelope, uvk: Data) throws -> VaultContents {
        guard envelope.format == format else { throw HV1Error.invalid }
        let metaData = try openSealed(uvk, nonce: envelope.meta.nonce, ciphertext: envelope.meta.ciphertext, aad: aad("meta", envelope.vaultId, envelope.revision))
        let meta = (try JSONSerialization.jsonObject(with: metaData) as? [String: Any]) ?? [:]
        var accounts: [VaultAccount] = []
        var tombstones: [HV1Item] = []
        for item in envelope.items {
            let plain = try openSealed(uvk, nonce: item.nonce, ciphertext: item.ciphertext, aad: aad("item", item.id, item.revision))
            if item.deleted {
                tombstones.append(item)
                continue
            }
            accounts.append(try JSONDecoder().decode(VaultAccount.self, from: plain))
        }
        return VaultContents(
            accounts: accounts,
            tombstones: tombstones,
            billingEmail: meta["billingEmail"] as? String ?? "",
            rotationDays: meta["rotationDays"] as? Int ?? 90
        )
    }

    static func openRecovery(_ envelope: HV1Envelope, recovery: String) throws -> (VaultContents, Data) {
        let candidates = recovery.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let codes = candidates.isEmpty ? [recovery.trimmingCharacters(in: .whitespaces)] : candidates
        for code in codes {
            for wrapped in envelope.recoveryWrappedUvk {
                if let uvk = try? unwrap(wrapped.wrapped, secret: code, vaultId: envelope.vaultId, kind: "recovery-wrap") {
                    return (try decrypt(envelope, uvk: uvk), uvk)
                }
            }
        }
        throw HV1Error.recoveryFailed
    }

    static func bump(_ envelope: HV1Envelope, uvk: Data, vault: VaultContents) throws -> HV1Envelope {
        var next = envelope
        next.revision += 1
        return try reseal(next, uvk: uvk, vault: vault)
    }

    static func resetPassword(_ envelope: HV1Envelope, recovery: String, newPassword: String) throws -> HV1Envelope {
        let (vault, uvk) = try openRecovery(envelope, recovery: recovery)
        var next = envelope
        next.passwordWrappedUvk = try wrap(uvk, secret: newPassword, vaultId: envelope.vaultId, kind: "password-wrap")
        next.revision += 1
        return try reseal(next, uvk: uvk, vault: vault)
    }

    private static func reseal(_ envelope: HV1Envelope, uvk: Data, vault: VaultContents) throws -> HV1Envelope {
        var next = envelope
        var items: [HV1Item] = []
        for account in vault.accounts {
            let payload = try JSONEncoder.sorted.encode(account)
            let sealed = try seal(uvk, plaintext: payload, aad: aad("item", account.id, next.revision))
            items.append(HV1Item(id: account.id, revision: next.revision, deleted: false, nonce: sealed.nonce, ciphertext: sealed.ciphertext))
        }
        for tombstone in vault.tombstones {
            let sealed = try seal(uvk, plaintext: Data(), aad: aad("item", tombstone.id, next.revision))
            items.append(HV1Item(id: tombstone.id, revision: next.revision, deleted: true, nonce: sealed.nonce, ciphertext: sealed.ciphertext))
        }
        let meta: [String: Any] = [
            "totpSecret": "",
            "unlockCredentialId": "",
            "billingEmail": vault.billingEmail,
            "rotationDays": vault.rotationDays,
        ]
        let metaData = try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys])
        next.meta = try seal(uvk, plaintext: metaData, aad: aad("meta", next.vaultId, next.revision))
        next.items = items
        next.updatedAt = ISO8601DateFormatter().string(from: Date())
        return next
    }

    private static func wrap(_ uvk: Data, secret: String, vaultId: String, kind: String) throws -> WrappedKey {
        var salt = Data(count: 16)
        salt.withUnsafeMutableBytes { _ = SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        let wrapping = try derive(secret, salt: salt, memory: 65_536, time: 3, parallelism: 4)
        let sealed = try seal(wrapping, plaintext: uvk, aad: aad(kind, vaultId, 0))
        return WrappedKey(
            kdf: "argon2id",
            memoryKib: 65_536,
            timeCost: 3,
            parallelism: 4,
            salt: salt.base64EncodedString(),
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext
        )
    }

    private static func unwrap(_ wrapped: WrappedKey, secret: String, vaultId: String, kind: String) throws -> Data {
        guard let salt = Data(base64Encoded: wrapped.salt) else { throw HV1Error.invalid }
        let wrapping = try derive(secret, salt: salt, memory: wrapped.memoryKib, time: wrapped.timeCost, parallelism: wrapped.parallelism)
        let uvk = try openSealed(wrapping, nonce: wrapped.nonce, ciphertext: wrapped.ciphertext, aad: aad(kind, vaultId, 0))
        guard uvk.count == 32 else { throw HV1Error.unlockFailed }
        return uvk
    }

    private static func derive(_ secret: String, salt: Data, memory: Int, time: Int, parallelism: Int) throws -> Data {
        guard !secret.isEmpty else { throw HV1Error.unlockFailed }
        var hash = Data(count: 32)
        let password = Array(secret.utf8)
        let status = hash.withUnsafeMutableBytes { hashBytes in
            salt.withUnsafeBytes { saltBytes in
                argon2id_hash_raw(
                    UInt32(time),
                    UInt32(memory),
                    UInt32(parallelism),
                    password,
                    password.count,
                    saltBytes.baseAddress,
                    salt.count,
                    hashBytes.baseAddress,
                    32
                )
            }
        }
        guard status == ARGON2_OK.rawValue else { throw HV1Error.unlockFailed }
        return hash
    }

    private static func seal(_ key: Data, plaintext: Data, aad: Data) throws -> SealedBlob {
        let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), authenticating: aad)
        return SealedBlob(
            nonce: Data(sealed.nonce).base64EncodedString(),
            ciphertext: (sealed.ciphertext + sealed.tag).base64EncodedString()
        )
    }

    private static func openSealed(_ key: Data, nonce: String, ciphertext: String, aad: Data) throws -> Data {
        guard let nonceData = Data(base64Encoded: nonce), let token = Data(base64Encoded: ciphertext), token.count >= 16 else {
            throw HV1Error.invalid
        }
        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: nonceData),
            ciphertext: token.dropLast(16),
            tag: token.suffix(16)
        )
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    private static func aad(_ kind: String, _ objectId: String, _ revision: Int) -> Data {
        Data("hv1|\(kind)|\(objectId)|\(revision)".utf8)
    }
}

private extension JSONEncoder {
    static var sorted: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}
