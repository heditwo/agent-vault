import Foundation
import VaultCore

/// The state that the Rust core publishes. Field names follow `ios/core/src/lib.rs`.
struct Snapshot: Decodable, Equatable {
    var link: String
    var offlineReason: String?
    var vault: String
    var items: [Item]
    var busy: Busy?
    var notice: Notice?
    var history: [HistoryEntry]?
    var unlockError: String?
    var pairError: String?
    /// The paired broker's key, 64 hexadecimal characters.
    var broker: String?

    static let initial = Snapshot(link: "connecting", vault: "unknown", items: [])
}

struct Parts: Decodable, Equatable {
    var kind: String
    var caller: String
    var host: String
    var item: String
    var reason: String
    var facts: [String]?
}

struct Item: Decodable, Equatable, Identifiable {
    var id: String
    var title: String
    var prompt: String
    var expiresIn: UInt64
    var parts: Parts?
}

struct HistoryEntry: Decodable, Equatable, Identifiable {
    var time: UInt64
    var title: String
    var prompt: String
    var status: String
    var by: String
    var parts: Parts?

    var id: String { "\(time)-\(prompt)" }
}

struct Busy: Decodable, Equatable {
    var kind: String
    var id: String?
}

struct Notice: Decodable, Equatable {
    var text: String
    var error: Bool
}

/// Owns the Rust core. There is one for the life of the app.
final class Core {
    private let handle: OpaquePointer

    /// `publish` runs on a background thread. `deviceKey` is the 32 bytes from the keychain.
    init?(directory: URL, deviceName: String, deviceKey: Data, publish: @escaping (Snapshot) -> Void) {
        let box = Unmanaged.passRetained(PublishBox(publish)).toOpaque()
        let callback: vc_publish_fn = { json, context in
            guard let json, let context else { return }
            let box = Unmanaged<PublishBox>.fromOpaque(context).takeUnretainedValue()
            let data = Data(bytes: json, count: strlen(json))
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            if let snapshot = try? decoder.decode(Snapshot.self, from: data) {
                box.publish(snapshot)
            }
        }
        guard deviceKey.count == 32,
              let handle = deviceKey.withUnsafeBytes({ vc_start(directory.path, deviceName, $0.bindMemory(to: UInt8.self).baseAddress, callback, box) })
        else { return nil }
        self.handle = handle
    }

    @discardableResult
    func send(_ command: [String: String]) -> Bool {
        sendJSON(command)
    }

    @discardableResult
    func sendJSON(_ command: [String: Any]) -> Bool {
        guard var data = try? JSONSerialization.data(withJSONObject: command) else { return false }
        // The unlock command holds the master password: the app writes zeros over the bytes
        // that it gives to the core. The JSON encoder and Swift keep copies that the app cannot wipe.
        data.append(0)
        defer { data.resetBytes(in: 0 ..< data.count) }
        return data.withUnsafeBytes { vc_send(handle, $0.bindMemory(to: CChar.self).baseAddress) }
    }
}

private final class PublishBox {
    let publish: (Snapshot) -> Void
    init(_ publish: @escaping (Snapshot) -> Void) { self.publish = publish }
}
