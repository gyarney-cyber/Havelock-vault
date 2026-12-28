import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: VaultModel
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            ZStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        Text("Havelock Vault")
                            .font(.largeTitle.bold())
                        Text("Passwords")
                            .font(.title2.bold())
                            .foregroundStyle(Brand.accent)
                        Text("Unlock happens on this phone. The server stores ciphertext only.")
                            .foregroundStyle(.secondary)
                        switch model.screen {
                        case .pair: pairForm
                        case .unlock: unlockForm
                        case .vault: vaultList
                        case .edit: editForm
                        }
                        Text(model.status)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    .padding()
                }
                if scenePhase != .active && (model.screen == .vault || model.screen == .edit) {
                    Color.black.ignoresSafeArea()
                    Text("Locked")
                        .font(.title.bold())
                }
            }
            .background(Brand.background.ignoresSafeArea())
            .foregroundStyle(Brand.text)
            .sheet(isPresented: $model.showScanner) {
                QRScanner { value in
                    model.applyScannedCode(value)
                }
                .ignoresSafeArea()
            }
        }
        .preferredColorScheme(.dark)
    }

    private var pairForm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Scan the desktop pairing QR, or paste the JSON.")
            Button("Scan QR") { model.showScanner = true }
                .buttonStyle(.borderedProminent)
            darkEditor(text: $model.qrText, minHeight: 120)
            Text("Optional local CA certificate")
            darkEditor(text: $model.caPEM, minHeight: 80)
            if !model.matchCode.isEmpty {
                Text("Match code \(model.matchCode)").font(.title2.bold())
                Text("Desktop fingerprint \(model.desktopFingerprint)")
                Text("This phone \(model.phoneFingerprint)")
            }
            Button("Request pairing") {
                Task { await model.pair() }
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private var unlockForm: some View {
        VStack(alignment: .leading, spacing: 12) {
            darkField("Server URL", text: $model.api)
            darkField("Email", text: $model.email)
                .textInputAutocapitalization(.never)
            darkSecure("Master password", text: $model.password)
            Button("Unlock") { Task { await model.unlock() } }
                .buttonStyle(.borderedProminent)
            darkField("Recovery code", text: $model.recovery)
            darkSecure("New master password", text: $model.newPassword)
            Button("Reset with recovery code") { Task { await model.recover() } }
        }
    }

    private var vaultList: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button("New") { model.startNew() }
                Button("Sync") { Task { await model.sync() } }
                Button("Lock") { model.lock() }
            }
            darkField("Search", text: $model.query)
            ForEach(model.visibleAccounts) { account in
                Button {
                    model.edit(account)
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(account.service.isEmpty ? "Login" : account.service)
                            .font(.body.weight(.semibold))
                            .foregroundStyle(Brand.text)
                        Text(account.username.isEmpty ? "Only you" : account.username)
                            .font(.subheadline)
                            .foregroundStyle(Brand.muted)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(18)
                    .background(Brand.field)
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                }
            }
        }
    }

    private var editForm: some View {
        VStack(alignment: .leading, spacing: 12) {
            darkField("Service", text: $model.draft.service)
            darkField("Username", text: $model.draft.username)
            if model.hideSecrets {
                darkSecure("Password", text: $model.draft.password)
            } else {
                darkField("Password", text: $model.draft.password)
            }
            Button(model.hideSecrets ? "Show password" : "Hide password") {
                Task {
                    if model.hideSecrets {
                        let allowed = await BiometricGate.confirm(reason: "Show password")
                        if allowed { model.hideSecrets = false }
                    } else {
                        model.hideSecrets = true
                    }
                }
            }
            darkField("URL", text: $model.draft.url)
            darkField("Notes", text: $model.draft.notes)
            darkField("Item authenticator secret", text: $model.draft.totpSecret)
            if !model.draft.totpSecret.isEmpty {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let code = TOTP.code(secret: model.draft.totpSecret, date: context.date)
                    HStack {
                        Text(code.isEmpty ? "No code" : code)
                            .font(.title2.monospaced())
                        Spacer()
                        Button("Copy code") {
                            Task { await model.copy(code, label: "Code") }
                        }
                    }
                }
            }
            HStack {
                Button("Copy username") {
                    Task { await model.copy(model.draft.username, label: "Username") }
                }
                Button("Copy password") {
                    Task { await model.copy(model.draft.password, label: "Password") }
                }
            }
            Button("Save") { Task { await model.saveDraft() } }
                .buttonStyle(.borderedProminent)
            Button("Delete") { Task { await model.deleteDraft() } }
            Button("Back") { model.screen = .vault }
        }
    }

    private func darkEditor(text: Binding<String>, minHeight: CGFloat) -> some View {
        TextEditor(text: text)
            .scrollContentBackground(.hidden)
            .foregroundStyle(.white)
            .frame(minHeight: minHeight)
            .padding(8)
            .background(Brand.field)
            .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func darkField(_ title: String, text: Binding<String>) -> some View {
        TextField(title, text: text)
            .padding(12)
            .background(Brand.field)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .foregroundStyle(Brand.text)
    }

    private func darkSecure(_ title: String, text: Binding<String>) -> some View {
        SecureField(title, text: text)
            .padding(12)
            .background(Brand.field)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .foregroundStyle(Brand.text)
    }
}
