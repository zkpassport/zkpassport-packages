import CryptoKit
import Foundation
import Security

/// AES-256-GCM at-rest storage for the scanned passport (key in Keychain,
/// ciphertext in the App Group) so a returning user re-proves without re-scanning.
enum SecureStore {

    struct StoredPassport: Codable {
        var payload: HandoffPayload
        var sod: Data
        var dg1: Data
        var faceImage: Data?
    }

    private static let keyTag = "app.zkpassport.zkpassport.storekey"
    private static let filename = "passport.sealed"

    // The host app's own folder: a client's app has no access to our App Group
    private static var fileURL: URL? {
        try? FileManager.default
            .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent(filename)
    }

    // MARK: Keychain-held symmetric key

    private static func loadOrCreateKey() -> SymmetricKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keyTag,
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let data = item as? Data {
            return SymmetricKey(data: data)
        }
        let key = SymmetricKey(size: .bits256)
        let keyData = key.withUnsafeBytes { Data($0) }
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keyTag,
            kSecValueData as String: keyData,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess ? key : nil
    }

    private static func seal(_ plaintext: Data, to url: URL?) {
        guard let url, let key = loadOrCreateKey(),
              let sealed = try? AES.GCM.seal(plaintext, using: key).combined
        else { return }
        try? sealed.write(to: url, options: .completeFileProtection)
    }

    private static func open(_ url: URL?) -> Data? {
        guard let url, let key = loadOrCreateKey(),
              let sealed = try? Data(contentsOf: url),
              let box = try? AES.GCM.SealedBox(combined: sealed)
        else { return nil }
        return try? AES.GCM.open(box, using: key)
    }

    // MARK: API

    static func save(_ passport: StoredPassport) {
        guard let plaintext = try? JSONEncoder().encode(passport) else { return }
        seal(plaintext, to: fileURL)
    }

    static func load() -> StoredPassport? {
        guard let plaintext = open(fileURL) else { return nil }
        return try? JSONDecoder().decode(StoredPassport.self, from: plaintext)
    }

    static func clear() {
        if let url = fileURL { try? FileManager.default.removeItem(at: url) }
    }
}
