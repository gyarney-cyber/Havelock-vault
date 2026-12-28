import Foundation

enum VaultCache {
    static let appGroup = "group.com.gyarneymedia.havelockvault"

    static func save(_ envelope: HV1Envelope, email: String) throws {
        let data = try JSONEncoder().encode(envelope)
        try write(data, name: fileName(email))
        UserDefaults.standard.set(envelope.revision, forKey: revisionKey(email))
        groupDefaults()?.set(envelope.revision, forKey: revisionKey(email))
        groupDefaults()?.set(email.lowercased(), forKey: "havelock-email")
        UserDefaults.standard.set(email.lowercased(), forKey: "havelock-email")
    }

    static func load(email: String) throws -> HV1Envelope? {
        guard let data = try read(name: fileName(email)) else { return nil }
        return try JSONDecoder().decode(HV1Envelope.self, from: data)
    }

    static func cachedEmail() -> String? {
        groupDefaults()?.string(forKey: "havelock-email") ?? UserDefaults.standard.string(forKey: "havelock-email")
    }

    static func lastRevision(email: String) -> Int {
        let local = UserDefaults.standard.integer(forKey: revisionKey(email))
        let grouped = groupDefaults()?.integer(forKey: revisionKey(email)) ?? 0
        return max(local, grouped)
    }

    private static func fileName(_ email: String) -> String {
        let safe = email.lowercased().replacingOccurrences(of: "/", with: "_")
        return "vault-\(safe).hv1.json"
    }

    private static func revisionKey(_ email: String) -> String {
        "havelock-revision-\(email.lowercased())"
    }

    private static func write(_ data: Data, name: String) throws {
        for directory in directories() {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let url = directory.appendingPathComponent(name)
            try data.write(to: url, options: [.atomic, .completeFileProtection])
        }
    }

    private static func read(name: String) throws -> Data? {
        for directory in directories() {
            let url = directory.appendingPathComponent(name)
            if FileManager.default.fileExists(atPath: url.path) {
                return try Data(contentsOf: url)
            }
        }
        return nil
    }

    private static func directories() -> [URL] {
        var urls: [URL] = []
        if let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) {
            urls.append(group)
        }
        if let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            urls.append(support.appendingPathComponent("HavelockVault", isDirectory: true))
        }
        return urls
    }

    private static func groupDefaults() -> UserDefaults? {
        UserDefaults(suiteName: appGroup)
    }
}
