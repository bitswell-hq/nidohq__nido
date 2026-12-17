// Two messengers through the generated Swift bindings and a live relay:
// card, hello, three messages to an offline peer, a reply, a cut-off.
//
//   smoke <relay url> <scratch dir>
import Foundation

func check(_ ok: Bool, _ what: String) {
    if !ok {
        print("FAIL: \(what)")
        exit(1)
    }
    print("ok: \(what)")
}

let args = CommandLine.arguments
guard args.count == 3 else {
    print("usage: smoke <relay url> <scratch dir>")
    exit(2)
}
let relay = args[1]
let dir = args[2]

do {
    let alice = try Messenger.open(dataDir: dir + "/alice", relayUrl: relay)
    try alice.setName(name: "Alice")
    let card: String
    do {
        let bob = try Messenger.open(dataDir: dir + "/bob", relayUrl: relay)
        card = try bob.newCard()
    }
    check(isContactCard(text: card), "Bob's card parses")
    check(!isContactCard(text: "hello"), "junk is not a card")

    try alice.addContact(card: card, name: "bob")
    for text in ["one", "two", "three"] {
        _ = try alice.send(contact: "bob", text: text)
    }

    // Bob was closed the whole time; open him again from disk.
    let bob = try Messenger.open(dataDir: dir + "/bob", relayUrl: relay)
    let inbox = try bob.poll()
    check(inbox.newContacts == ["Alice"], "Bob sees Alice's hello")
    check(inbox.messages.map { $0.text } == ["one", "two", "three"], "three messages, in order")

    _ = try bob.send(contact: "Alice", text: "hi from swift")
    check(try alice.poll().messages.map { $0.text } == ["hi from swift"], "the reply arrives")
    check(alice.contacts().map { $0.name } == ["bob"], "Alice's contact list")
    check(bob.history(contact: "Alice").count == 4, "Bob's history")

    // Rich messages: a reply, a reaction, a read receipt, an edit.
    let lunch = try alice.sendMessage(contact: "bob", text: "lunch?", replyTo: nil)
    _ = try bob.poll()
    _ = try bob.sendMessage(contact: "Alice", text: "yes", replyTo: String(lunch.prefix(8)))
    try bob.react(contact: "Alice", message: lunch, emoji: "👍")
    check(try bob.markRead(contact: "Alice") == 4, "Bob reads the four unread")
    let rich = try alice.poll()
    check(rich.messages.first?.replyTo == lunch, "the reply names lunch?")
    check(rich.updates.contains { $0.kind == "reaction" && $0.detail == "👍" }, "Alice sees the reaction")
    let mine = alice.history(contact: "bob").first { $0.id == lunch }
    check(mine?.receipt == .read, "lunch? shows read")
    try alice.edit(contact: "bob", message: lunch, text: "lunch at 1?")
    _ = try bob.poll()
    let edited = bob.history(contact: "Alice").first { $0.id == lunch }
    check(edited?.text == "lunch at 1?" && edited?.edited == true, "Bob sees the edit")

    // A file: sealed on the relay, the key in the message.
    let photo = Data((0..<300_000).map { UInt8($0 % 251) })
    let fileId = try alice.sendFile(contact: "bob", text: "a photo", fileName: "photo.bin",
                                    mime: "application/octet-stream", bytes: photo, replyTo: nil)
    let withFile = try bob.poll().messages.first { $0.id == fileId }
    check(withFile?.attachments.first?.size == UInt64(photo.count), "Bob sees the file's size")
    check(try bob.attachmentBytes(contact: "Alice", message: fileId, index: 0) == photo, "Bob opens the file")

    try bob.removeContact(contact: "Alice")
    do {
        _ = try alice.send(contact: "bob", text: "are you there?")
        check(false, "a send to a removed contact is refused")
    } catch MessengerError.CutOff(let message) {
        check(true, "a send to a removed contact is refused: \(message)")
    }
    print("swift smoke: PASS")
} catch {
    print("FAIL: \(error)")
    exit(1)
}
