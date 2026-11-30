import Foundation
import OSLog
import Security

private let log = Logger(subsystem: "dev.heditwo.agentvault", category: "device")

/// The key that proves this iPhone to the broker. A program that has it can approve requests.
/// It is in the keychain, only on this phone, so no backup gets it. The phone can read it after
/// the first unlock since it started, so Deny works from the lock screen.
enum DeviceKey {
    private static let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "agent-vault",
        kSecAttrAccount as String: "device-key",
    ]

    /// The key. Versions before this one kept it in `device.key` in `dir`: the key moves to the
    /// keychain and the file goes, so the pairing stays. Nil when the keychain or the file
    /// cannot be read now, for example before the first unlock: a new key would end the pairing.
    static func load(movingFrom dir: URL) -> Data? {
        let file = dir.appendingPathComponent("device.key", isDirectory: false)
        var search = query
        search[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &item)
        if status == errSecSuccess, let key = item as? Data, key.count == 32 {
            try? FileManager.default.removeItem(at: file)
            return key
        }
        guard status == errSecItemNotFound else {
            log.error("device key read failed: \(status, privacy: .public)")
            return nil
        }
        let key: Data
        if FileManager.default.fileExists(atPath: file.path) {
            guard let old = try? Data(contentsOf: file), old.count == 32 else {
                log.error("device key file not read")
                return nil
            }
            key = old
        } else {
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
            key = Data(bytes)
            bytes.withUnsafeMutableBytes { _ = $0.initializeMemory(as: UInt8.self, repeating: 0) }
        }
        var add = query
        add[kSecValueData as String] = key
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let saved = SecItemAdd(add as CFDictionary, nil)
        guard saved == errSecSuccess else {
            log.error("device key save failed: \(saved, privacy: .public)")
            return nil
        }
        try? FileManager.default.removeItem(at: file)
        return key
    }
}
