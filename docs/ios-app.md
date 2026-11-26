# An iPhone app for approvals: the options

Today the phone approvals go through Hark. This note tells what an app of your own needs, what you can do from Linux, and what Rune gives for iOS. It does not design the app.

"Unverified" marks each statement that this note could not check.

## What an iOS app needs

- **A Mac, or a macOS runner in CI.** Xcode builds, signs and uploads an iOS app. Xcode runs only on macOS. Apple does not give Xcode or the iOS SDK for Linux.
- **The Apple Developer Program** ($99 a year). It gives the signing certificates, the provisioning profiles, the APNs keys, TestFlight and the App Store.
- **A way to install the app:**
  - TestFlight: up to 100 internal testers with no App Review, and up to 10,000 external testers after a short review. A TestFlight build expires after 90 days, so you must upload a new build at least every 90 days. (Unverified: these numbers are from Apple's documentation as this note knows it, and were not checked again.)
  - The App Store: each version goes through App Review.
  - A development build on your own registered iPhone: Xcode installs it directly. It expires when its provisioning profile expires. (Unverified: the time limit.)
- **Push notifications (APNs).** Only APNs can wake the app, and show a prompt, while the phone is locked or the app is not open. APNs needs a key from your developer account, and a server that sends the push to Apple. Without APNs, the app sees a request only while it is open on the screen. A request that comes while the phone is locked then waits until the prompt expires (180 seconds by default), and the agent gets "expired".

## What you can do from Linux

- All the Rust code: the app logic, the protocol (`crates/protocol`), and the tests that run against the real broker.
- `cargo check --target aarch64-apple-ios` can check the Rust code, after `rustup target add aarch64-apple-ios`. (Unverified: this note did not run it. A crate with a build script that calls Apple tools can fail.)
- The link step and the app bundle need the iOS SDK, which comes with Xcode. So the final build must run on macOS.
- GitHub has macOS runners that can build, sign and upload to TestFlight in CI. On a private repository, a macOS minute costs approximately 10 times a Linux minute: $0.062 against $0.006 for each minute (GitHub's Actions billing page, checked for this note). The signing certificate and an App Store Connect API key must then be secrets of the repository.

## What Rune gives for iOS

This is what the Rune checkout that `desktop/` uses (`a538f2c`) holds. Nothing here was built or run for iOS.

- **Found:** Rune builds for `aarch64-apple-ios` and `aarch64-apple-ios-sim` (its changelog, `changelog/unreleased/2026-10-30-ios-embed.md`).
- **Found:** on iOS, Rune draws into a view that another program owns: `rune::embed::LayerHost::from_core_animation_layer` takes a `CAMetalLayer` from a UIKit or SwiftUI view. `ARCHITECTURE.md` calls this "the way iOS apps host Rune". So the app needs a small Swift or Objective-C shell that makes the window and the view, and that starts the Rust code.
- **Found:** the GPU backends: wgpu by default, and Rune's own Metal backend from iOS 16. The checkout has precompiled Metal shaders for the device and for the simulator.
- **Found:** an example, `crates/rune/examples/embed_cost.rs`, hosts Rune on a `CAMetalLayer` for the simulator.
- **Not found:** an iOS app shell. `PLAN.md` lists "iOS shell, `UITextInput`, `RuneView` for embedding in SwiftUI" as a later step (M6).
- **Not found:** text input on iOS. The input code (`crates/rune/src/platform/ime/`) has macOS and Windows only. The unlock card needs a password field, so the shell would need a native text field for it.
- **Not found:** notifications on iOS. `rune-notify` supports macOS, Windows and Linux. Rune has no APNs code.

So Rune can draw the screens of an iOS app, but the window, the text input, the notifications and APNs must come from Swift, or from other Rust crates. (Unverified: which other crates work for this.)

## How the app talks to the broker

- It uses the same protocol as the desktop app: `crates/protocol`, over iroh, to the broker's public key.
- It pairs with the same ticket from `agent-vault device add` (`av1.<broker key>.<token>`). The broker does not see a difference between a desktop and a phone.
- iroh has code paths for iOS: its network monitor (the `netwatch` crate) has iOS code. (Unverified: this note did not build iroh for iOS.)
- The broker can already pair a device with a passkey, so that each approval needs a signature. On an iPhone, Face ID could make that signature. (Unverified: how the passkey ceremony works from an app that is not a browser.)

## The gap: a prompt on a locked phone

The desktop app gets new requests through a long poll on a live iroh connection. iOS suspends an app soon after it goes to the background, and then closes its connections. So the long poll does not work on a locked phone.

To show a prompt on a locked phone, the broker must send an APNs push. There are two ways:

- **A small push relay.** The broker sends the push to a server of yours, which holds the APNs key and sends the push to Apple. The broker runs on your machine and can also send to APNs directly, but then the APNs key is on that machine. A push wakes the app, the app connects over iroh, and it gets the request. (Unverified: how long iOS lets the app run after a push.)
- **Keep Hark as the notifier.** Hark already sends the prompts to the phone. The new app would then only replace the answer step, or it is not necessary.

Without APNs, an app of your own works only while it is open on the screen. Hark works on a locked phone today.
