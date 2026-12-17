// The app's state, over the two Rust objects the ffi exports: Messenger
// (chat) and AliasInbox (mail aliases). Every call into Rust can block on the
// relay, so each runs off the main actor and only the results come back.
import Foundation
import SwiftUI

/// Settings, from launch arguments first (`-relay http://...`), so a test
/// script can drive the app with `simctl launch` and no UI scripting.
struct Settings {
    var relay: String
    var gateway: String
    var mailDomain: String
    var adminToken: String?
    var name: String?
    /// Debug: import this card on launch, as `contactName`, then send `send`.
    var importCard: String?
    var contactName: String
    var send: String?
    /// Debug: send `send` to this existing contact on launch.
    var sendTo: String?
    /// Debug: print a new card to the console on launch.
    var printCard: Bool

    static func fromLaunch(_ d: UserDefaults = .standard) -> Settings {
        let relay = d.string(forKey: "relay") ?? "http://127.0.0.1:8790"
        return Settings(
            relay: relay,
            gateway: d.string(forKey: "gateway") ?? relay,
            mailDomain: d.string(forKey: "mailDomain") ?? "mail.nido.fyi",
            adminToken: d.string(forKey: "adminToken"),
            name: d.string(forKey: "name"),
            importCard: d.string(forKey: "importCard"),
            contactName: d.string(forKey: "contactName") ?? "contact",
            send: d.string(forKey: "send"),
            sendTo: d.string(forKey: "sendTo"),
            printCard: d.bool(forKey: "printCard")
        )
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var contacts: [Contact] = []
    @Published var history: [ChatMessage] = []
    @Published var aliases: [Alias] = []
    @Published var mail: [Mail] = []
    @Published var myCard: String?
    @Published var fingerprint = ""
    @Published var problem: String?
    @Published var aliasesUnavailable: String?

    let settings: Settings
    let testKey = testStandInsEnabled()
    private var messenger: Messenger?
    private var inbox: AliasInbox?
    private var polling: Task<Void, Never>?

    init(settings: Settings = .fromLaunch()) {
        self.settings = settings
    }

    nonisolated private static func dataDir(_ name: String) -> String {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent(name, isDirectory: true).path
    }

    /// Run `work` off the main actor; show its error, if any.
    private func call<T>(_ work: @escaping @Sendable () throws -> T) async -> T? {
        do {
            return try await Task.detached { try work() }.value
        } catch {
            problem = "\(error.localizedDescription)"
            log("error: \(error)")
            return nil
        }
    }

    func log(_ line: String) {
        print("[nido] \(line)")
    }

    func start() async {
        let relay = settings.relay
        guard let m = await call({ try Messenger.open(dataDir: Self.dataDir("messaging"), relayUrl: relay) }) else {
            return
        }
        messenger = m
        if let name = settings.name {
            _ = await call { try m.setName(name: name) }
        }
        fingerprint = m.fingerprint()
        await openInbox()
        await runLaunchActions()
        await refresh()
        startPolling()
    }

    private func openInbox() async {
        guard testKey else {
            aliasesUnavailable = "Aliases unlock with your passkey; this build has no passkey unlock yet."
            return
        }
        guard let token = settings.adminToken else {
            aliasesUnavailable = "No gateway admin token: launch with -adminToken <hex>."
            return
        }
        let dir = Self.dataDir("inbox")
        let config = InboxConfig(
            gatewayUrl: settings.gateway, relayUrl: settings.relay,
            mailDomain: settings.mailDomain, adminToken: token)
        let exists = (try? storedPrfSalt(dataDir: dir)) != nil
        inbox = await call {
            exists
                ? try AliasInbox.unlockWithTestKey(dataDir: dir)
                : try AliasInbox.createWithTestKey(dataDir: dir, config: config)
        }
    }

    private func runLaunchActions() async {
        guard let m = messenger else { return }
        if settings.printCard, let card = await call({ try m.newCard() }) {
            myCard = card
            log("card: \(card)")
        }
        if let card = settings.importCard {
            let name = settings.contactName
            if await call({ try m.addContact(card: card, name: name) }) != nil {
                log("added contact \(name)")
            }
        }
        if let text = settings.send {
            let to = settings.sendTo ?? settings.contactName
            for line in text.components(separatedBy: "|") {
                if let seq = await call({ try m.send(contact: to, text: line) }) {
                    log("sent to \(to) #\(seq): \(line)")
                }
            }
        }
    }

    func startPolling() {
        polling?.cancel()
        polling = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    func poll() async {
        guard let m = messenger else { return }
        if let result = await call({ try m.poll() }) {
            for name in result.newContacts { log("new contact: \(name)") }
            for msg in result.messages { log("received [\(msg.contact)] \(msg.text)") }
            if !result.newContacts.isEmpty || !result.messages.isEmpty {
                await refresh()
            }
        }
        if let inbox, let fetched = await call({ try inbox.fetchMail(acknowledge: false) }) {
            mail = fetched
        }
    }

    func refresh() async {
        guard let m = messenger else { return }
        contacts = m.contacts()
        history = m.history(contact: nil)
        aliases = inbox?.aliases() ?? []
    }

    // MARK: chat

    func newCard() async {
        guard let m = messenger else { return }
        myCard = await call { try m.newCard() }
    }

    func addContact(card: String, name: String) async -> Bool {
        guard let m = messenger else { return false }
        let ok = await call { try m.addContact(card: card, name: name) } != nil
        await refresh()
        return ok
    }

    func send(_ text: String, to contact: String) async {
        guard let m = messenger else { return }
        _ = await call { try m.send(contact: contact, text: text) }
        await refresh()
    }

    func remove(contact: String) async {
        guard let m = messenger else { return }
        _ = await call { try m.removeContact(contact: contact) }
        await refresh()
    }

    func conversation(with contact: String) -> [ChatMessage] {
        history.filter { $0.contact == contact }
    }

    // MARK: aliases

    func createAlias(label: String?) async {
        guard let inbox else { return }
        if let address = await call({ try inbox.createAlias(label: label) }) {
            log("alias created: \(address)")
        }
        await refresh()
    }

    func revoke(alias: String) async {
        guard let inbox else { return }
        _ = await call { try inbox.revokeAlias(address: alias) }
        await refresh()
    }
}
