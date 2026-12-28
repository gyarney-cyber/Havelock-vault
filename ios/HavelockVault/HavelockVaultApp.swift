import SwiftUI

@main
struct HavelockVaultApp: App {
    @StateObject private var model = VaultModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .preferredColorScheme(.dark)
                .onChange(of: scenePhase) { _, phase in
                    if phase != .active, model.screen == .vault || model.screen == .edit {
                        model.lock()
                    }
                }
        }
    }
}
