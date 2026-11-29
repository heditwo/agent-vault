// swift-tools-version: 6.0

import Foundation
import PackageDescription

// `build.sh` builds the Rust core into this folder before SwiftPM links the app.
let coreDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("core/target/aarch64-apple-ios/release").path

let package = Package(
    name: "AgentVault",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "AgentVault", targets: ["AgentVault"]),
        .library(name: "AgentVaultWidget", targets: ["AgentVaultWidget"]),
        .library(name: "AgentVaultNotifications", targets: ["AgentVaultNotifications"]),
    ],
    targets: [
        .target(
            name: "VaultCore",
            linkerSettings: [
                .unsafeFlags(["-L\(coreDir)", "-lvaultcore"]),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreFoundation"),
                .linkedLibrary("resolv"),
            ]
        ),
        // The request, its encryption and the Live Activity: in the app and in both extensions.
        // lld leaves little room in the binary's header, and the signature needs some.
        .target(name: "Shared", linkerSettings: [.unsafeFlags(["-Xlinker", "-headerpad", "-Xlinker", "0x4000"])]),
        .target(name: "AgentVault", dependencies: ["VaultCore", "Shared"]),
        // iOS finds an extension's code by name at run time, so the linker must keep all of it.
        .target(name: "AgentVaultWidget", dependencies: ["Shared"], linkerSettings: [.unsafeFlags(["-Xlinker", "-all_load"])]),
        .target(name: "AgentVaultNotifications", dependencies: ["Shared"], linkerSettings: [.unsafeFlags(["-Xlinker", "-all_load"])]),
    ],
    // The callbacks from the core and AVFoundation cross threads in ways that Swift 6's strict
    // checks cannot see. Each one hops to the main actor itself.
    swiftLanguageModes: [.v5]
)
