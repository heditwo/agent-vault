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
        /// A broker older than the facts does not send them.
        public var facts: [String]?
    }

    public var id: String
    public var title: String
    public var parts: Parts
    public var opened: TimeInterval
    public var expires: TimeInterval
    /// `open`, or the answer: `approved`, `denied`, `expired`. `sent` is this phone's own state
    /// after an answer, until the broker shows the result.
    public var status: String
    public var by: String

    public var openedDate: Date { Date(timeIntervalSince1970: opened) }
    public var expiresDate: Date { Date(timeIntervalSince1970: expires) }
    /// An open request that did not expire. Only such a request has buttons.
    public var isOpen: Bool { status == "open" && Date().timeIntervalSince1970 <= expires }
    public var words: Words {
        Words(title: title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason, facts: parts.facts ?? [])
    }
}

/// The app and its extensions share one App Group. xtool's API-key login does not rename
/// groups, so the ID is the one in the entitlements and in the developer account.
public enum SharedGroup {
    public static let id = "group.dev.heditwo.agentvault"

    static func file(_ name: String) -> URL? {
        guard let folder = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            log.error("no App Group container for \(id, privacy: .public)")
            return nil
        }
        return folder.appendingPathComponent(name, isDirectory: false)
    }

    /// Writes a file for the extensions. Backups do not get it: a phone that a backup restores
    /// must pair again.
    static func write(_ data: Data, to name: String) {
        guard var file = file(name) else { return }
        do {
            try data.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try file.setResourceValues(values)
        } catch {
            log.error("\(name, privacy: .public) not written: \(String(describing: error), privacy: .public)")
        }
    }

    static func read(_ name: String) -> Data? {
        guard let file = file(name) else { return nil }
        return try? Data(contentsOf: file)
    }

    static func remove(_ name: String) {
        guard let file = file(name), FileManager.default.fileExists(atPath: file.path) else { return }
        try? FileManager.default.removeItem(at: file)
    }
}

/// The phone's push key. The broker encrypts each request for it, so the relay and Apple see
/// only a blob. The key is in the keychain, and also in a file in the App Group: the process
/// that draws a Live Activity has no keychain (`errSecNotAvailable`). Only apps of this team
/// with the group can read the file, iOS encrypts it until the first unlock, and backups do not
/// get it.
public enum PushKey {
    private static let account = "push-key"
    private static let fileName = "push-key"
    /// Versions before this one also kept the key in the App Group defaults, which backups copy.
    private static let oldDefaultsKey = "push-key"

    /// The key, as the extensions read it. Only the app makes a key.
    public static func privateKey() -> Curve25519.KeyAgreement.PrivateKey? {
        guard let data = read() ?? SharedGroup.read(fileName) else {
            log.error("no push key in \(Bundle.main.bundleIdentifier ?? "", privacy: .public)")
            return nil
        }
        return try? .init(rawRepresentation: data)
    }

    /// The key's public half for the broker. Makes the key the first time, and writes the file
    /// for the Live Activity.
    public static var publicKeyBase64: String? {
        UserDefaults(suiteName: SharedGroup.id)?.removeObject(forKey: oldDefaultsKey)
        let key: Curve25519.KeyAgreement.PrivateKey
        let made: Bool
        if let saved = read().flatMap({ try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: $0) }) {
            key = saved
            made = false
        } else {
            key = Curve25519.KeyAgreement.PrivateKey()
            guard save(key.rawRepresentation) else { return nil }
            made = true
        }
        if !writeFile(key.rawRepresentation), made {
            // A new key in the keychain that the file does not have would let the app check a
            // card that the widget cannot, so the app would end a real card.
            SecItemDelete(query() as CFDictionary)
            return nil
        }
        return key.publicKey.rawRepresentation.base64EncodedString()
    }

    /// Replaces the key with a new one. The app does this at each pairing, so a message for the
    /// key of an earlier pairing does not open.
    @discardableResult
    public static func renew() -> Bool {
        let key = Curve25519.KeyAgreement.PrivateKey()
        SecItemDelete(query() as CFDictionary)
        guard save(key.rawRepresentation) else { return false }
        guard writeFile(key.rawRepresentation) else {
            // A key in the keychain that the file does not have would let the app check a card
            // that the widget cannot, so the app would end a real card.
            SecItemDelete(query() as CFDictionary)
            return false
        }
        return true
    }

    /// Writes the key for the Live Activity. False when the file does not have the key after the
    /// write.
    @discardableResult
    private static func writeFile(_ data: Data) -> Bool {
        if SharedGroup.read(fileName) == data { return true }
        SharedGroup.write(data, to: fileName)
        guard SharedGroup.read(fileName) == data else { return false }
        log.notice("push key file written for the Live Activity")
        return true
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

/// The public key of the paired broker, which signs each push. It is in a file in the App
/// Group, because the process that draws a Live Activity has no keychain. Without it, the
/// phone accepts no push.
public enum BrokerKey {
    private static let fileName = "broker-key"

    /// `hex` is the broker key as the ticket has it: 64 hexadecimal characters.
    public static func save(hex: String) {
        guard let data = bytes(hex), data.count == 32 else { return }
        if SharedGroup.read(fileName) == data { return }
        SharedGroup.write(data, to: fileName)
    }

    public static func remove() {
        SharedGroup.remove(fileName)
    }

    static func publicKey() -> Curve25519.Signing.PublicKey? {
        guard let data = SharedGroup.read(fileName) else {
            log.error("no broker key: the phone is not paired")
            return nil
        }
        return try? .init(rawRepresentation: data)
    }

    private static func bytes(_ hex: String) -> Data? {
        let digits = Array(hex.utf8)
        guard digits.count % 2 == 0 else { return nil }
        var data = Data(capacity: digits.count / 2)
        for i in stride(from: 0, to: digits.count, by: 2) {
            guard let byte = UInt8(String(decoding: digits[i ..< i + 2], as: UTF8.self), radix: 16) else { return nil }
            data.append(byte)
        }
        return data
    }
}

/// Opens a push as `src/push.rs` seals it (version 2): X25519, HKDF-SHA256 and AES-256-GCM
/// around `signature || body`, with an Ed25519 signature of the paired broker over
/// `"agent-vault push v2" || 0 || kind || 0 || body`.
public enum PushCrypto {
    /// What the message arrived as: the relay's `type`.
    public enum Kind: String { case alert, notice, liveactivity }

    private static let info = Data("agent-vault push v2".utf8)
    private static let signedPrefix = Data("agent-vault push v2".utf8)
    /// For a Live Activity state that the app makes itself. The broker never signs it, so a key
    /// that only this phone has authenticates it.
    private static let selfInfo = Data("agent-vault push self".utf8)

    /// A request that the paired broker signed, or that this app made. An open request after its
    /// expiry is refused.
    public static func open(_ base64: String, kind: Kind) -> PushMessage? {
        guard let message = authentic(base64, kind: kind) else { return nil }
        if message.status == "open" && !message.isOpen {
            log.error("push message refused: the request expired")
            return nil
        }
        return message
    }

    /// A request that the paired broker signed, or that this app made, also after it expired:
    /// for the app to end its Live Activity, and for the widget to show it as not answered.
    public static func authentic(_ base64: String, kind: Kind) -> PushMessage? {
        guard let body = body(base64, kind: kind) else { return nil }
        do {
            return try JSONDecoder().decode(PushMessage.self, from: body)
        } catch {
            log.error("push message does not decode: \(String(describing: error), privacy: .public)")
            return nil
        }
    }

    /// A message from the broker to the person: `{"notice": text, "sent": unix seconds}`. A
    /// notice older than 24 hours, or more than one hour ahead, is refused.
    public static func openNotice(_ base64: String) -> String? {
        struct Notice: Decodable {
            var notice: String
            var sent: TimeInterval
        }
        guard let body = body(base64, kind: .notice),
              let notice = try? JSONDecoder().decode(Notice.self, from: body)
        else { return nil }
        let now = Date().timeIntervalSince1970
        guard now - notice.sent <= 86400, notice.sent - now <= 3600 else {
            log.error("notice refused: its time is not in the accepted range")
            return nil
        }
        return notice.notice
    }

    /// Seals for this phone's own key, for a Live Activity that the app changes itself. An HMAC
    /// with a key from the push key takes the place of the broker's signature.
    public static func sealForSelf(_ message: PushMessage) -> String? {
        guard let key = PushKey.privateKey(), let body = try? JSONEncoder().encode(message) else { return nil }
        let tag = Data(HMAC<SHA256>.authenticationCode(for: signed(selfInfo, .liveactivity, body), using: selfKey(key)))
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        guard let shared = try? ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey) else { return nil }
        let salt = ephemeral.publicKey.rawRepresentation + key.publicKey.rawRepresentation
        guard let combined = try? AES.GCM.seal(tag + body, using: symmetric(shared, salt: salt, info: selfInfo)).combined else { return nil }
        return (ephemeral.publicKey.rawRepresentation + combined).base64EncodedString()
    }

    private static func signed(_ prefix: Data, _ kind: Kind, _ body: Data) -> Data {
        prefix + [0] + Data(kind.rawValue.utf8) + [0] + body
    }

    private static func symmetric(_ shared: SharedSecret, salt: Data, info: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
    }

    private static func selfKey(_ key: Curve25519.KeyAgreement.PrivateKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key.rawRepresentation), info: selfInfo, outputByteCount: 32)
    }

    /// The body of a message that passed the checks.
    private static func body(_ base64: String, kind: Kind) -> Data? {
        guard let key = PushKey.privateKey() else { return nil }
        guard let bytes = Data(base64Encoded: base64), bytes.count > 32 + 12 + 16,
              let ephemeral = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes.prefix(32)),
              let shared = try? key.sharedSecretFromKeyAgreement(with: ephemeral),
              let box = try? AES.GCM.SealedBox(combined: bytes.dropFirst(32))
        else {
            log.error("push message is not valid: \(base64.count, privacy: .public) characters")
            return nil
        }
        guard !shared.withUnsafeBytes({ $0.allSatisfy { $0 == 0 } }) else {
            log.error("push message refused: the shared secret is all zero")
            return nil
        }
        let salt = Data(bytes.prefix(32)) + key.publicKey.rawRepresentation
        if let plain = try? AES.GCM.open(box, using: symmetric(shared, salt: salt, info: info)) {
            guard let broker = BrokerKey.publicKey(), plain.count > 64 else { return nil }
            let body = Data(plain.dropFirst(64))
            guard broker.isValidSignature(Data(plain.prefix(64)), for: signed(signedPrefix, kind, body)) else {
                log.error("push message refused: not signed by the paired broker as \(kind.rawValue, privacy: .public)")
                return nil
            }
            return body
        }
        if kind == .liveactivity, let plain = try? AES.GCM.open(box, using: symmetric(shared, salt: salt, info: selfInfo)) {
            guard plain.count > 32 else { return nil }
            let body = Data(plain.dropFirst(32))
            guard HMAC<SHA256>.isValidAuthenticationCode(Data(plain.prefix(32)), authenticating: signed(selfInfo, kind, body), using: selfKey(key)) else {
                log.error("Live Activity state refused: its code is not valid")
                return nil
            }
            return body
        }
        log.error("push message does not open with this key")
        return nil
    }
}
