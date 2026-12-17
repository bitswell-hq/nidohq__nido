# Nido Inbox apps

Thin SwiftUI and Compose shells over the Rust core. Every key, session and
network call lives in Rust (`crates/nido-inbox/ffi`, exported with UniFFI);
the shells draw three tabs:

| Tab | Rust object | What it shows |
|---|---|---|
| Chats | `Messenger` | contacts with key fingerprints, your single-use card (QR on iOS, text on both), adding a contact from a card, a conversation, removing a contact |
| Aliases | `AliasInbox` | aliases with their status, create, revoke |
| Mail | `AliasInbox` | mail waiting on the relay, opened on the device |

Both apps poll every 3 seconds while open. Aliases unlock with the labelled
test key in these builds (they carry the `test-stand-ins` feature, and show a
red TEST KEY banner); passkey unlock goes through `AliasInbox.create/unlock`
with a PRF secret once the passkey work lands.

## Build

### iOS (simulator)

Needs Xcode with the iOS SDK and `rustup target add aarch64-apple-ios-sim`.
No Xcode project: the script links the SwiftUI sources, the generated
bindings and the Rust static library straight into `NidoInbox.app`.

```sh
scripts/build-ios.sh                    # -> crates/nido-inbox/target/ios/NidoInbox.app
```

To run it, install an iOS simulator runtime (Xcode > Settings > Components),
create an iPhone simulator if none exists, then:

```sh
scripts/build-ios.sh --run -- -relay http://127.0.0.1:8790 -printCard 1
```

`--run` boots the first available iPhone simulator, installs and launches
the app with the launch arguments after `--`, and saves the console log and a
screenshot under `crates/nido-inbox/target/ios/artifacts/` (or
`$NIDO_ARTIFACTS`).

### Android (emulator)

Needs the Android SDK (platform 35) with an NDK, a JDK 17+, Gradle 8.9+,
`cargo install cargo-ndk`, and
`rustup target add aarch64-linux-android x86_64-linux-android`. The script
lists whatever is missing.

```sh
export ANDROID_HOME=~/Library/Android/sdk
(cd apps/android && gradle wrapper)     # once, to pin Gradle for the project
scripts/build-android.sh                # -> apps/android/app/build/outputs/apk/debug/app-debug.apk
```

Start an emulator (`$ANDROID_HOME/emulator/emulator -avd <name> -no-window &`),
then:

```sh
scripts/build-android.sh --run -- --es relay http://10.0.2.2:8790 --ez printCard true
```

The emulator reaches the Mac at `10.0.2.2`.

## Debug launch arguments

Both apps take the same settings: as launch arguments on iOS (`-key value`)
and as intent extras on Android (`--es key value`, `--ez printCard true`).
This avoids UI scripting.

| Key | Meaning |
|---|---|
| `relay` | relay URL (iOS default `http://127.0.0.1:8790`, Android `http://10.0.2.2:8790`) |
| `gateway`, `mailDomain`, `adminToken` | alias gateway (defaults: the relay, `mail.nido.fyi`); without `adminToken` the alias tabs explain why they are empty |
| `name` | the name your hello carries |
| `printCard` | make a card on launch and log it as `[nido] card: nido-card1:...` |
| `importCard`, `contactName` | import this card on launch under this name |
| `send`, `sendTo` | send these messages (separated by `\|`) to `sendTo` (default `contactName`) |

The log lines (`new contact: ...`, `received [name] text`, `sent to ...`)
are what a script checks.

## Done-means C on devices: iOS ↔ Android with the receiver offline

Run a relay the emulator and the simulator both reach:

```sh
(cd crates/nido-inbox && cargo build -p nido-inbox-relay)
crates/nido-inbox/target/debug/nido-inbox-relay --listen 127.0.0.1:8790 --state-file /tmp/relay.json &
```

1. Android makes a card:
   `scripts/build-android.sh --run -- --es name Android --ez printCard true`;
   `CARD=$(sed -n 's/.*card: //p' crates/nido-inbox/target/android/artifacts/android-*.log | tail -1)`
2. Android goes offline: `adb emu kill`.
3. iOS imports the card and sends three:
   `scripts/build-ios.sh --run -- -name iPhone -importCard "$CARD" -contactName android -send "one|two|three"`
4. Android comes back (boot the emulator again), then
   `scripts/build-android.sh --run`. Its log shows `new contact: iPhone`
   and `received [iPhone] one`, `two`, `three`, in that order.
5. The reverse: `xcrun simctl shutdown all`;
   `scripts/build-android.sh --run -- --es sendTo iPhone --es send "four|five|six"`;
   then `scripts/build-ios.sh --run`. Its log shows the three, in order.

Mixed: a CLI peer with either app. The CLI makes the card
(`nido-inbox msg card --out card.txt`), the app imports it
(`-importCard "$(cat card.txt)" -contactName cli -send hi`), and the CLI
reads it (`nido-inbox msg read`). The CLI-only version of the offline
scenario is `scripts/e2e-messaging.sh`.
