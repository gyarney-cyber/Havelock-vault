import Foundation
import Security

enum DeviceStoreError: Error {
    case keychain(OSStatus)
}

enum DeviceStore {
    private static let service = "com.gyarneymedia.havelockvault.device"
    private static let account = "device-keys"

    static func loadOrCreate() throws -> DeviceKeys {
        if let existing = try load() {
            return existing
        }
        let created = DeviceCrypto.generate()
        try save(created)
        return created
    }

    static func load() throws -> DeviceKeys? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw DeviceStoreError.keychain(status)
        }
        return try JSONDecoder().decode(DeviceKeys.self, from: data)
    }

    static func save(_ keys: DeviceKeys) throws {
        let data = try JSONEncoder().encode(keys)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw DeviceStoreError.keychain(status)
        }
    }
}
