// Nido Inbox: a thin SwiftUI shell over the Rust core (see AppModel.swift).
// Three tabs: chats (Nido-to-Nido messages), aliases, and mail.
import SwiftUI

@main
struct NidoInboxApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .task { await model.start() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            if model.testKey {
                Text("TEST KEY: not a passkey, never for real mail")
                    .font(.caption.bold())
                    .frame(maxWidth: .infinity)
                    .padding(6)
                    .background(Color.red)
                    .foregroundColor(.white)
                    .accessibilityIdentifier("test-key-banner")
            }
            TabView {
                ChatsView()
                    .tabItem { Label("Chats", systemImage: "bubble.left.and.bubble.right") }
                AliasesView()
                    .tabItem { Label("Aliases", systemImage: "at") }
                MailView()
                    .tabItem { Label("Mail", systemImage: "tray") }
            }
        }
        .alert(
            "Something went wrong",
            isPresented: Binding(get: { model.problem != nil }, set: { if !$0 { model.problem = nil } })
        ) {
            Button("OK") { model.problem = nil }
        } message: {
            Text(model.problem ?? "")
        }
    }
}
