# iPhone app

An app for iPhone that pairs with the broker like the desktop app. It shows open requests, approves them after Face ID or the passcode of the phone, denies them, and unlocks and locks the vault. It uses the same connection code as the desktop app (`crates/client`) and the same pairing ticket.

Each request also comes as a push notification and as a Live Activity on the lock screen and in the Dynamic Island, through the push relay ([relay/README.md](../relay/README.md)). The broker encrypts each request for the phone's own key, so the relay and Apple do not see it.

- Deny works from the lock screen, the notification, or the Live Activity.
- Approve always opens the app and asks for Face ID or the passcode of the phone. The sheet shows the request, its facts and the reason.
- A tap on a notification opens the request in the app. It does not approve it.
- For one second after the list of requests changes, the Approve buttons do nothing, so a card that moves under your finger does not get the tap.
- After you answer, the Live Activity shows "Sent". It shows the result when the broker sends it.
- A line in the warning color shows each fact of a request, for example `Also gives the one-time codes.`. The app never cuts a fact.
- A long site name loses its start, not its end: the end says who owns the site.

The app builds on Linux with [xtool](https://xtool.sh). It does not need a Mac.

| Part | Contents |
| --- | --- |
| `core/` | The Rust core: `crates/client` behind a C interface. Commands go in as JSON, and each new state comes out as JSON. |
| `Sources/VaultCore` | The C header for the core. |
| `Sources/AgentVault` | The SwiftUI screens, the push registration, and the notification actions. |
| `Sources/Shared` | The request, its decryption, and the Live Activity's data. In the app and in both extensions. |
| `Sources/AgentVaultWidget` | The Live Activity. |
| `Sources/AgentVaultNotifications` | The notification service extension: it decrypts each push before iOS shows it. |

## Keys

| Key | Where | Use |
| --- | --- | --- |
| Device key | The keychain, only on this phone. The phone can read it after the first unlock since it started. | Proves this phone to the broker. A program that has it can approve requests. |
| Push key (X25519) | The keychain, and a file in the App Group for the Live Activity, which has no keychain. | Decrypts each push. The app makes a new one at each pairing. A keychain or a file that refuses the new key does not stop the pairing. |
| Broker key (Ed25519) | A file in the App Group. The app removes it when the pairing ends. | Checks the signature of each push. |

No backup gets these keys. A phone that a backup restores must pair again.

The phone accepts a push only if the paired broker signed it for the kind that it arrived as (`alert`, `notice` or `liveactivity`). It refuses an open request after its expiry and a notice that is older than 24 hours or more than one hour in the future. A push that it refuses shows the text that the relay put in the push, and its buttons do nothing.

The app also changes its own Live Activities, for example to "Sent". The broker does not sign these states. The app seals them for its own push key with HKDF info `agent-vault push self`, and puts an HMAC-SHA256 in place of the signature. The HMAC key comes from the push key, so only a party that has this phone's push key can make such a state. The widget shows only a state that the broker signed or that has a valid HMAC.

The app switcher shows a lock in place of the requests, also while the Face ID or passcode sheet is shown.

## Build

You need:

- Swift 6.4 (`yay -S swift-bin`) and `usbmuxd`.
- xtool in `PATH`, with the iOS SDK from Xcode 27.1: `xtool sdk install Xcode_27.1.xip`.
- rustup with the iOS target: `rustup target add aarch64-apple-ios`.
- `clang`, `lld` and `llvm-ar`.

```sh
./build.sh          # builds xtool/AgentVault.app
xtool auth          # one time: sign in to your Apple developer account
./build.sh run      # builds, signs, and installs on the iPhone that is plugged in
```

## TestFlight

`.github/workflows/ios.yml` builds the app with Xcode on a GitHub macOS runner and uploads it to TestFlight, at each push to `ios/` on `main` or `ios`. It uses `project.yml` (XcodeGen) on the same sources. Only this build has the App Intents metadata, so only it denies from the Live Activity without opening the app.

| Part | Where |
| --- | --- |
| Bundle IDs | `dev.heditwo.agentvault`, `.widget`, `.notifications`. The xtool build has its own `XTL-…` IDs, so both can be on one phone. |
| Distribution certificate and App Store profiles | Repository secrets `IOS_DISTRIBUTION_P12`, `IOS_DISTRIBUTION_P12_PASSWORD`, `IOS_PROFILE_*`. The files are in `~/.config/agent-vault/ios-signing` on the machine that made them. |
| App Store Connect API key | Repository secret `ASC_KEY_P8`. |
| App record | "Agent Vault Approvals" in App Store Connect. The name "Agent Vault" was taken. On the phone the app is "Agent Vault". |

## Pair

1. On the vault computer, run `agent-vault device add "iPhone"`. Install `qrencode` to also see a QR code.
2. In the app, scan the QR code, choose a photo of it, or paste the ticket and press Next.
3. Compare the fingerprint that the app shows with the fingerprint that `agent-vault device add` shows. Press Pair only if they are the same. A false ticket connects the app to a different broker, which can ask for your master password.

Settings and the unlock panel show the fingerprint of the paired broker.

## Limits

- The app needs a broker and a relay that send pushes version 2 (signed, with `k` in each notification). With an older broker or relay, each notification and Live Activity shows only the text that the relay put in the push. The requests still show in the app.
- After an update from a version before the broker key, open the app once. Until then the phone has no broker key and accepts no push.
- The master password goes through a SwiftUI text field and a Swift dictionary, and Foundation's JSON encoder keeps copies that the app cannot wipe. The app wipes the JSON bytes that it gives to the core, and the core wipes its copy of the JSON text. The parser of the core keeps a copy that it does not wipe when the password has characters that JSON escapes, such as `"`, `\`, `/` or control characters.
- Deny from the lock screen must reach the broker in the seconds that iOS gives the app. On a slow network it can fail. The Live Activity then stays until the request expires.
- When the app cannot save a new push key, it still pairs, with the push key that it had. On a first pairing it has no key, and no push opens for that phone until a later start of the app can save one. The app does not make a keychain key that the file for the widget does not get.
- Each approval asks for Face ID or the passcode on the phone. The broker does not check this, so it is not a passkey approval yet.
- xtool puts a prefix on the bundle ID (`XTL-A6AFE655.`). The relay's `BUNDLE_ID` must be the same.
- The linker that xtool uses warns that it does not support iOS. The app links, and the binary has the iOS platform. It is not tested on a phone yet.
