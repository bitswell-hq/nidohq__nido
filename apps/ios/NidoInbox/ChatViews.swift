// Chats: the contact list, a contact card to show or share, adding someone
// from their card, and one conversation.
import CoreImage.CIFilterBuiltins
import SwiftUI

struct ChatsView: View {
    @EnvironmentObject var model: AppModel
    @State private var showingCard = false
    @State private var adding = false

    var body: some View {
        NavigationStack {
            List {
                if model.contacts.isEmpty {
                    Text("No contacts yet. Show your card, or add someone's.")
                        .foregroundColor(.secondary)
                }
                ForEach(model.contacts, id: \.name) { contact in
                    NavigationLink(value: contact.name) {
                        VStack(alignment: .leading) {
                            Text(contact.name).font(.headline)
                            Text(contact.cutOff ? "removed you" : contact.fingerprint)
                                .font(.caption.monospaced())
                                .foregroundColor(contact.cutOff ? .red : .secondary)
                        }
                    }
                    .swipeActions {
                        Button("Remove", role: .destructive) {
                            Task { await model.remove(contact: contact.name) }
                        }
                    }
                }
            }
            .navigationTitle("Chats")
            .navigationDestination(for: String.self) { ChatView(contact: $0) }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("My card") {
                        Task {
                            await model.newCard()
                            showingCard = true
                        }
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { adding = true } label: { Image(systemName: "person.badge.plus") }
                }
            }
            .sheet(isPresented: $showingCard) { CardView(card: model.myCard ?? "") }
            .sheet(isPresented: $adding) { AddContactView() }
        }
    }
}

struct CardView: View {
    @EnvironmentObject var model: AppModel
    let card: String

    var body: some View {
        VStack(spacing: 16) {
            Text("Your card").font(.title2.bold())
            Text("Single use: show it to one person.").foregroundColor(.secondary)
            if let image = qrImage(card) {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 280)
            }
            ShareLink(item: card) { Label("Share as text", systemImage: "square.and.arrow.up") }
            Text(model.fingerprint).font(.caption.monospaced()).foregroundColor(.secondary)
        }
        .padding()
    }

    private func qrImage(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

struct AddContactView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var card = ""
    @State private var name = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Their card") {
                    TextEditor(text: $card)
                        .font(.caption.monospaced())
                        .frame(minHeight: 120)
                        .accessibilityIdentifier("card-field")
                    if !card.isEmpty && !isContactCard(text: card) {
                        Text("That is not a Nido card.").foregroundColor(.red)
                    }
                }
                Section("Call them") {
                    TextField("Name", text: $name).accessibilityIdentifier("name-field")
                }
            }
            .navigationTitle("Add contact")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        Task {
                            if await model.addContact(card: card, name: name) { dismiss() }
                        }
                    }
                    .disabled(name.isEmpty || !isContactCard(text: card))
                }
            }
        }
    }
}

struct ChatView: View {
    @EnvironmentObject var model: AppModel
    let contact: String
    @State private var draft = ""

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(model.conversation(with: contact).enumerated()), id: \.offset) { _, m in
                        HStack {
                            if m.outgoing { Spacer() }
                            Text(m.text)
                                .padding(10)
                                .background(m.outgoing ? Color.blue : Color(white: 0.9))
                                .foregroundColor(m.outgoing ? .white : .primary)
                                .clipShape(RoundedRectangle(cornerRadius: 14))
                                .opacity(m.delivered ? 1 : 0.5)
                            if !m.outgoing { Spacer() }
                        }
                    }
                }
                .padding()
            }
            HStack {
                TextField("Message", text: $draft)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityIdentifier("composer")
                Button("Send") {
                    let text = draft
                    draft = ""
                    Task { await model.send(text, to: contact) }
                }
                .disabled(draft.isEmpty)
            }
            .padding()
        }
        .navigationTitle(contact)
    }
}
