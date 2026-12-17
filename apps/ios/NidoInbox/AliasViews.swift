// Aliases and the mail that arrives through them.
import SwiftUI

struct AliasesView: View {
    @EnvironmentObject var model: AppModel
    @State private var label = ""

    var body: some View {
        NavigationStack {
            List {
                if let why = model.aliasesUnavailable {
                    Text(why).foregroundColor(.secondary)
                } else {
                    Section {
                        HStack {
                            TextField("Who is it for? (optional)", text: $label)
                            Button("Create") {
                                let l = label
                                label = ""
                                Task { await model.createAlias(label: l.isEmpty ? nil : l) }
                            }
                        }
                    }
                    ForEach(model.aliases, id: \.address) { alias in
                        VStack(alignment: .leading) {
                            Text(alias.address).font(.body.monospaced())
                            HStack {
                                Text(alias.active ? "active" : "revoked")
                                    .foregroundColor(alias.active ? .green : .red)
                                if let l = alias.label { Text(l).foregroundColor(.secondary) }
                            }
                            .font(.caption)
                        }
                        .swipeActions {
                            if alias.active {
                                Button("Revoke", role: .destructive) {
                                    Task { await model.revoke(alias: alias.address) }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Aliases")
        }
    }
}

struct MailView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            List {
                if model.mail.isEmpty {
                    Text("No mail waiting.").foregroundColor(.secondary)
                }
                ForEach(Array(model.mail.enumerated()), id: \.offset) { _, mail in
                    NavigationLink {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(mail.subject).font(.title3.bold())
                                Text("From \(mail.from)").font(.caption)
                                Text("To \(mail.alias)").font(.caption)
                                Text("Held sealed by the relay: \(mail.sealedSize) bytes")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                                Divider()
                                Text(mail.body)
                            }
                            .padding()
                        }
                    } label: {
                        VStack(alignment: .leading) {
                            Text(mail.subject).font(.headline)
                            Text(mail.from).font(.caption).foregroundColor(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Mail")
        }
    }
}
