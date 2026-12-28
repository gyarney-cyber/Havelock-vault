import Foundation
import SwiftUI

@MainActor
final class VaultModel: ObservableObject {
    enum Screen {
        case pair, unlock, vault, edit
    }

    @Published var screen: Screen = .pair
    @Published var qrText = ""
    @Published var caPEM = ""
    @Published var api = "https://127.0.0.1:8443"
    @Published var email = ""
    @Published var password = ""
    @Published var recovery = ""
    @Published var newPassword = ""
    @Published var status = "Pair this phone from the desktop QR."
    @Published var matchCode = ""
    @Published var phoneFingerprint = ""
    @Published var desktopFingerprint = ""
    @Published var accounts: [VaultAccount] = []
    @Published var draft = VaultAccount(id: "", service: "", username: "", password: "", url: "", notes: "", totpSecret: "")
    @Published var query = ""
    @Published var showScanner = false
    @Published var hideSecrets = true

    var visibleAccounts: [VaultAccount] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if needle.isEmpty { return accounts }
        return accounts.filter {
            $0.service.lowercased().contains(needle) || $0.username.lowercased().contains(needle)
        }
    }

    private let client = APIClient()
    private var keys: DeviceKeys?
    private var envelope: HV1Envelope?
    private var vault: VaultContents?
    private var uvk: Data?
    private var lastRevision = 0
    private var lockTask: Task<Void, Never>?
    @Published var totpCode = ""

    init() {
        keys = try? DeviceStore.loadOrCreate()
        if let keys {
            phoneFingerprint = (try? DeviceCrypto.fingerprint(keys.signPublicKey)) ?? ""
            api = keys.api ?? api
            email = keys.email ?? email
            if keys.deviceId != nil, keys.email != nil {
                screen = .unlock
                lastRevision = VaultCache.lastRevision(email: keys.email ?? "")
                status = "Unlock the vault with the master password."
            }
        }
    }

    func pair() async {
        do {
            let ticket = try JSONDecoder().decode(PairTicket.self, from: Data(qrText.utf8))
            client.caPEM = caPEM
            var current = try DeviceStore.loadOrCreate()
            phoneFingerprint = try DeviceCrypto.fingerprint(current.signPublicKey)
            matchCode = ticket.matchCode
            desktopFingerprint = ticket.fingerprint
            status = "Confirm match code \(ticket.matchCode) on both screens."
            let deviceId = try await client.claim(ticket: ticket, keys: current)
            current.deviceId = deviceId
            current.email = ticket.email
            current.api = ticket.api
            try DeviceStore.save(current)
            keys = current
            api = ticket.api
            email = ticket.email
            UserDefaults.standard.set(ticket.email, forKey: "havelock-email")
            UserDefaults(suiteName: VaultCache.appGroup)?.set(ticket.email, forKey: "havelock-email")
            for _ in 0..<80 {
                if try await client.pairStatus(ticket: ticket) {
                    screen = .unlock
                    status = "This phone is trusted. Unlock with the master password."
                    return
                }
                try await Task.sleep(nanoseconds: 1_500_000_000)
            }
            status = "Desktop approval timed out."
        } catch {
            status = error.localizedDescription
        }
    }

    func unlock() async {
        do {
            client.caPEM = caPEM
            guard var current = keys, current.deviceId != nil else {
                throw APIError.message("Pair this phone before unlocking.")
            }
            current.api = api
            current.email = email
            try DeviceStore.save(current)
            keys = current
            let remote = try await loadEnvelope(email: email, keys: current)
            if lastRevision > 0 && remote.revision < lastRevision {
                throw APIError.message("The server sent an older vault revision.")
            }
            let opened = try HV1.open(remote, password: password)
            let allowed = await BiometricGate.confirm(reason: "Unlock HAVELOCK Vault")
            guard allowed else {
                throw APIError.message("Device authentication was cancelled.")
            }
            envelope = remote
            vault = opened.0
            uvk = opened.1
            lastRevision = remote.revision
            accounts = opened.0.accounts
            password = ""
            hideSecrets = true
            screen = .vault
            try? VaultCache.save(remote, email: email)
            armLock()
            status = "Vault unlocked on this phone."
        } catch {
            status = error.localizedDescription
        }
    }

    func recover() async {
        do {
            client.caPEM = caPEM
            guard let current = keys else { throw APIError.message("Pair this phone first.") }
            let remote = try await loadEnvelope(email: email, keys: current)
            let reset = try HV1.resetPassword(remote, recovery: recovery, newPassword: newPassword)
            try await client.pushVault(api: api, email: email, keys: current, envelope: reset)
            try? VaultCache.save(reset, email: email)
            status = "Master password reset. Unlock with the new password."
        } catch {
            status = error.localizedDescription
        }
    }

    func startNew() {
        draft = VaultAccount(id: UUID().uuidString, service: "", username: "", password: "", url: "", notes: "", totpSecret: "")
        refreshTOTP()
        screen = .edit
        armLock()
    }

    func edit(_ account: VaultAccount) {
        draft = account
        refreshTOTP()
        screen = .edit
        armLock()
    }

    func saveDraft() async {
        guard var vault, let uvk, let envelope, let keys else { return }
        draft.updatedAt = ISO8601DateFormatter().string(from: Date())
        vault.accounts.removeAll { $0.id == draft.id }
        vault.accounts.append(draft)
        vault.tombstones.removeAll { $0.id == draft.id }
        await persist(vault: vault, uvk: uvk, envelope: envelope, keys: keys)
    }

    func deleteDraft() async {
        guard var vault, let uvk, let envelope, let keys else { return }
        vault.accounts.removeAll { $0.id == draft.id }
        vault.tombstones.append(HV1Item(id: draft.id, revision: envelope.revision, deleted: true, nonce: "", ciphertext: ""))
        await persist(vault: vault, uvk: uvk, envelope: envelope, keys: keys)
    }

    func sync() async {
        await unlockAfterSync()
    }

    func lock() {
        vault = nil
        uvk = nil
        envelope = nil
        accounts = []
        password = ""
        screen = keys?.deviceId == nil ? .pair : .unlock
        status = "Vault locked."
        hideSecrets = true
        totpCode = ""
        lockTask?.cancel()
    }

    func refreshTOTP() {
        totpCode = TOTP.code(secret: draft.totpSecret)
    }

    func armLock() {
        lockTask?.cancel()
        lockTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 120_000_000_000)
            guard !Task.isCancelled else { return }
            await MainActor.run { self?.lock() }
        }
    }

    func copy(_ value: String, label: String) async {
        let allowed = await BiometricGate.confirm(reason: "Copy \(label)")
        guard allowed else {
            status = "Device authentication was cancelled."
            return
        }
        Clipboard.copy(value)
        status = "\(label) copied. The clipboard clears in 30 seconds."
    }

    func applyScannedCode(_ value: String) {
        qrText = value
        showScanner = false
        status = "QR captured. Confirm the match code, then request pairing."
    }

    private func persist(vault: VaultContents, uvk: Data, envelope: HV1Envelope, keys: DeviceKeys) async {
        do {
            let next = try HV1.bump(envelope, uvk: uvk, vault: vault)
            try? VaultCache.save(next, email: email)
            self.vault = vault
            self.envelope = next
            self.uvk = uvk
            lastRevision = next.revision
            accounts = vault.accounts
            screen = .vault
            armLock()
            do {
                try await client.pushVault(api: api, email: email, keys: keys, envelope: next)
                status = "Saved and synced."
            } catch {
                status = "Saved on this phone. Sync when the server is reachable."
            }
        } catch {
            status = error.localizedDescription
        }
    }

    private func unlockAfterSync() async {
        do {
            guard let current = keys, let passwordData = uvk else {
                screen = .unlock
                return
            }
            let remote = try await loadEnvelope(email: email, keys: current)
            if remote.revision < lastRevision {
                throw APIError.message("The server sent an older vault revision.")
            }
            let opened = try HV1.decrypt(remote, uvk: passwordData)
            envelope = remote
            vault = opened
            lastRevision = remote.revision
            accounts = opened.accounts
            try? VaultCache.save(remote, email: email)
            armLock()
            status = "Synced."
        } catch {
            status = error.localizedDescription
        }
    }

    private func loadEnvelope(email: String, keys: DeviceKeys) async throws -> HV1Envelope {
        do {
            return try await client.pullVault(api: api, email: email, keys: keys)
        } catch {
            if let cached = try VaultCache.load(email: email) {
                status = "Using the encrypted vault cached on this phone."
                return cached
            }
            throw error
        }
    }
}
