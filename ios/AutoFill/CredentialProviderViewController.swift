import AuthenticationServices
import SwiftUI
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var serviceIdentifiers: [ASCredentialServiceIdentifier] = []

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        self.serviceIdentifiers = serviceIdentifiers
        showUnlock()
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        showUnlock(preselected: credentialIdentity)
    }

    private func showUnlock(preselected: ASPasswordCredentialIdentity? = nil) {
        let view = AutoFillUnlockView(
            serviceIdentifiers: serviceIdentifiers,
            preselected: preselected,
            onFill: { [weak self] user, password in
                let credential = ASPasswordCredential(user: user, password: password)
                self?.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            },
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                ))
            }
        )
        let host = UIHostingController(rootView: view)
        addChild(host)
        host.view.frame = self.view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        self.view.addSubview(host.view)
        host.didMove(toParent: self)
    }
}

struct AutoFillUnlockView: View {
    let serviceIdentifiers: [ASCredentialServiceIdentifier]
    let preselected: ASPasswordCredentialIdentity?
    let onFill: (String, String) -> Void
    let onCancel: () -> Void

    @State private var password = ""
    @State private var status = "Unlock HAVELOCK Vault to fill this login."
    @State private var accounts: [VaultAccount] = []

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                if accounts.isEmpty {
                    SecureField("Master password", text: $password)
                        .textFieldStyle(.roundedBorder)
                    Button("Unlock") { unlock() }
                        .buttonStyle(.borderedProminent)
                } else {
                    List(matchingAccounts) { account in
                        Button(account.service.isEmpty ? account.username : account.service) {
                            onFill(account.username, account.password)
                        }
                    }
                }
                Text(status).font(.footnote).foregroundStyle(.secondary)
                Spacer()
            }
            .padding()
            .navigationTitle("Havelock Vault")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private var matchingAccounts: [VaultAccount] {
        let hosts = serviceIdentifiers.map { $0.identifier.lowercased() }
        if hosts.isEmpty { return accounts }
        let matched = accounts.filter { account in
            let haystack = ([account.url] + (account.uris ?? []) + [account.service]).joined(separator: " ").lowercased()
            return hosts.contains { haystack.contains($0) || $0.contains(haystack) }
        }
        return matched.isEmpty ? accounts : matched
    }

    private func unlock() {
        do {
            guard let email = VaultCache.cachedEmail() else {
                status = "Pair this phone in the Havelock Vault app first."
                return
            }
            guard let envelope = try VaultCache.load(email: email) else {
                status = "Open the app once to cache the encrypted vault."
                return
            }
            let opened = try HV1.open(envelope, password: password)
            accounts = opened.0.accounts
            password = ""
            if let preselected, let match = accounts.first(where: { $0.username == preselected.user }) {
                onFill(match.username, match.password)
                return
            }
            status = "Choose a login to fill."
        } catch {
            status = "The master password could not unlock this vault."
        }
    }
}
