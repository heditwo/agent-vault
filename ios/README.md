# iPhone app

An app for iPhone that pairs with the broker like the desktop app. It shows open requests, approves them after Face ID, denies them, and unlocks and locks the vault. It uses the same connection code as the desktop app (`crates/client`) and the same pairing ticket.

Each request also comes as a push notification and as a Live Activity on the lock screen and in the Dynamic Island, through the push relay ([relay/README.md](../relay/README.md)). The broker encrypts each request for the phone's own key, so the relay and Apple do not see it.

- Deny works from the lock screen, the notification, or the Live Activity.
- Approve always opens the app and asks for Face ID.

The app builds on Linux with [xtool](https://xtool.sh). It does not need a Mac.

| Part | Contents |
| --- | --- |
| `core/` | The Rust core: `crates/client` behind a C interface. Commands go in as JSON, and each new state comes out as JSON. |
| `Sources/VaultCore` | The C header for the core. |
| `Sources/AgentVault` | The SwiftUI screens, the push registration, and the notification actions. |
| `Sources/Shared` | The request, its decryption, and the Live Activity's data. In the app and in both extensions. |
| `Sources/AgentVaultWidget` | The Live Activity. |
| `Sources/AgentVaultNotifications` | The notification service extension: it decrypts each push before iOS shows it. |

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
2. In the app, scan the QR code or paste the ticket, then press Pair.

## Limits

- Deny from the lock screen must reach the broker in the seconds that iOS gives the app. On a slow network it can fail. The Live Activity then stays until the request expires.
- Each approval asks for Face ID or the passcode on the phone. The broker does not check this, so it is not a passkey approval yet.
- xtool puts a prefix on the bundle ID (`XTL-A6AFE655.`). The relay's `BUNDLE_ID` must be the same.
- The linker that xtool uses warns that it does not support iOS. The app links, and the binary has the iOS platform. It is not tested on a phone yet.
