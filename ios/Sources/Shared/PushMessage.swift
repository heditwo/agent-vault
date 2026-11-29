import CryptoKit
import Foundation
import OSLog
import Security

let log = Logger(subsystem: "dev.heditwo.agentvault", category: "push")

/// A request as the broker sends it to the phone through the relay (`src/push.rs`).
public struct PushMessage: Codable, Hashable, Sendable {
    public struct Parts: Codable, Hashable, Sendable {
        public var kind: String
        public var caller: String
        public var host: String
        public var item: String
        public var reason: String
    }

    public var id: String
    public var title: String
    public var parts: Parts
    public var opened: TimeInterval
    public var expires: TimeInterval
    /// `open`, or the answer: `approved`, `denied`, `expired`.
    public var status: String
    public var by: String

    public var openedDate: Date { Date(timeIntervalSince1970: opened) }
    public var expiresDate: Date { Date(timeIntervalSince1970: expires) }
    public var words: Words {
        Words(title: title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason)
    }
}

/// The app and its extensions share one App Group. xtool's API-key login does not rename
/// groups, so the ID is the one in the entitlements and in the developer account.
public enum SharedGroup {
    public static let id = "group.dev.heditwo.agentvault"
}

/// The phone's push key. The broker encrypts each request for it, so the relay and Apple see
/// only a blob. The key is in the keychain, and also in a file in the App Group: the process
/// that draws a Live Activity has no keychain (`errSecNotAvailable`). Only apps of this team
/// with the group can read the file, and iOS encrypts it until the first unlock.
public enum PushKey {
    private static let account = "push-key"

    private static var file: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: SharedGroup.id)?
            .appendingPathComponent("push-key", isDirectory: false)
    }

    /// The key, as the extensions read it. Only the app makes a key.
    public static func privateKey() -> Curve25519.KeyAgreement.PrivateKey? {
        guard let data = read() ?? readShared() else {
            log.error("no push key in \(Bundle.main.bundleIdentifier ?? "", privacy: .public)")
            return nil
        }
        return try? .init(rawRepresentation: data)
    }

    private static let defaultsKey = "push-key"

    private static func readShared() -> Data? {
        if let file {
            do {
                return try Data(contentsOf: file)
            } catch {
                log.error("push key file not read: \(String(describing: error), privacy: .public)")
            }
        } else {
            log.error("no App Group container for \(SharedGroup.id, privacy: .public)")
        }
        guard let defaults = UserDefaults(suiteName: SharedGroup.id) else {
            log.error("no App Group defaults for \(SharedGroup.id, privacy: .public)")
            return nil
        }
        guard let data = defaults.data(forKey: defaultsKey) else {
            log.error("no push key in the App Group defaults")
            return nil
        }
        return data
    }

    /// The key's public half for the broker. Makes the key the first time, and writes the file
    /// for the Live Activity.
    public static var publicKeyBase64: String? {
        let key: Curve25519.KeyAgreement.PrivateKey
        if let saved = read().flatMap({ try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: $0) }) {
            key = saved
        } else {
            key = Curve25519.KeyAgreement.PrivateKey()
            guard save(key.rawRepresentation) else { return nil }
        }
        writeFile(key.rawRepresentation)
        return key.publicKey.rawRepresentation.base64EncodedString()
    }

    private static func writeFile(_ data: Data) {
        UserDefaults(suiteName: SharedGroup.id)?.set(data, forKey: defaultsKey)
        guard let file else {
            log.error("no App Group container for \(SharedGroup.id, privacy: .public)")
            return
        }
        if (try? Data(contentsOf: file)) == data { return }
        do {
            try data.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            log.notice("push key file written for the Live Activity")
        } catch {
            log.error("push key file not written: \(String(describing: error), privacy: .public)")
        }
    }

    private static func query() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "agent-vault",
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: SharedGroup.id,
        ]
    }

    private static func read() -> Data? {
        var query = query()
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            log.error("push key read failed: \(status, privacy: .public) group \(SharedGroup.id, privacy: .public) in \(Bundle.main.bundleIdentifier ?? "", privacy: .public)")
            return nil
        }
        return item as? Data
    }

    private static func save(_ data: Data) -> Bool {
        var query = query()
        query[kSecValueData as String] = data
        // A push can arrive while the phone is locked, after the first unlock since it started.
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        if status != errSecSuccess { log.error("push key save failed: \(status, privacy: .public)") }
        return status == errSecSuccess
    }
}

/// X25519, HKDF-SHA256 and AES-256-GCM, as `src/push.rs` seals a message.
public enum PushCrypto {
    private static let info = Data("agent-vault push v1".utf8)

    public static func open(_ base64: String) -> PushMessage? {
        guard let plain = openData(base64) else { return nil }
        do {
            return try JSONDecoder().decode(PushMessage.self, from: plain)
        } catch {
            log.error("push message does not decode: \(String(describing: error), privacy: .public)")
            return nil
        }
    }

    /// A message from the broker to the person: `{"notice": text}`.
    public static func openNotice(_ base64: String) -> String? {
        struct Notice: Decodable { var notice: String }
        return openData(base64).flatMap { try? JSONDecoder().decode(Notice.self, from: $0).notice }
    }

    private static func openData(_ base64: String) -> Data? {
        guard let key = PushKey.privateKey() else { return nil }
        guard let bytes = Data(base64Encoded: base64), bytes.count > 32 + 12 + 16,
              let ephemeral = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes.prefix(32)),
              let shared = try? key.sharedSecretFromKeyAgreement(with: ephemeral)
        else {
            log.error("push message is not valid: \(base64.count, privacy: .public) characters")
            return nil
        }
        let salt = bytes.prefix(32) + key.publicKey.rawRepresentation
        let symmetric = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        guard let box = try? AES.GCM.SealedBox(combined: bytes.dropFirst(32)),
              let plain = try? AES.GCM.open(box, using: symmetric)
        else {
            log.error("push message does not open with this key")
            return nil
        }
        return plain
    }

    /// Seals for this phone's own key, for a Live Activity that the app changes itself.
    public static func sealForSelf(_ message: PushMessage) -> String? {
        guard let recipient = PushKey.privateKey()?.publicKey,
              let plain = try? JSONEncoder().encode(message)
        else { return nil }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        guard let shared = try? ephemeral.sharedSecretFromKeyAgreement(with: recipient) else { return nil }
        let salt = ephemeral.publicKey.rawRepresentation + recipient.rawRepresentation
        let symmetric = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        guard let combined = try? AES.GCM.seal(plain, using: symmetric).combined else { return nil }
        return (ephemeral.publicKey.rawRepresentation + combined).base64EncodedString()
    }
}
