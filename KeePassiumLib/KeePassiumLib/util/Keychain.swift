//  KeePassium Password Manager
//  Copyright © 2018-2025 KeePassium Labs <info@keepassium.com>
// 
//  This program is free software: you can redistribute it and/or modify it
//  under the terms of the GNU General Public License version 3 as published
//  by the Free Software Foundation: https://www.gnu.org/licenses/).
//  For commercial licensing, please contact the author.

import CryptoKit
import LocalAuthentication
import OSLog

public enum KeychainError: LocalizedError {
    case generic(code: Int)
    case keychainLocked
    case unexpectedFormat
    case serializationError

    init(status: OSStatus) {
        if status == errSecInteractionNotAllowed {
            Diag.warning("Keychain is not accessible [code: \(Int(status))]")
            self = .keychainLocked
            return
        }
        Diag.error("Keychain error [code: \(Int(status))]")
        self = .generic(code: Int(status))
    }

    public var errorDescription: String? {
        switch self {
        case .generic(let code):
            return String.localizedStringWithFormat(
                NSLocalizedString(
                    "[KeychainError/generic] Keychain error (code %d) ",
                    bundle: Bundle.framework,
                    value: "Keychain error (code %d) ",
                    comment: "Generic error message about system keychain. [errorCode: Int]"),
                code)
        case .keychainLocked:
            return KeychainError.generic(code: Int(errSecInteractionNotAllowed)).errorDescription
        case .unexpectedFormat:
            return NSLocalizedString(
                "[KeychainError/unexpectedFormat] Keychain error: unexpected data format",
                bundle: Bundle.framework,
                value: "Keychain error: unexpected data format",
                comment: "Error message about system keychain.")
        case .serializationError:
            return "Data serialization error"
        }
    }
}

public class Keychain {
    let log = Logger(subsystem: "com.keepassium", category: "Keychain")
    public static let shared = Keychain()

    private static let accessGroup: String? = nil

    /// Ad-hoc signed builds have no `keychain-access-groups` entitlement (a restricted entitlement),
    /// so the system keychain always fails with `errSecMissingEntitlement`. In that case we fall back
    /// to a private, user-only readable storage inside the app's own sandbox container.
    private static let usesFileFallback: Bool = {
        let probeService = "KeePassium.entitlementProbe"
        let probeAccount = "probe"
        var addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: probeService,
            kSecAttrAccount as String: probeAccount,
            kSecValueData as String: Data([1]),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = errSecSuccess
        }
        if status == errSecSuccess {
            let deleteQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: probeService,
                kSecAttrAccount as String: probeAccount,
            ]
            SecItemDelete(deleteQuery as CFDictionary)
            return false
        }
        Diag.warning("System keychain is unavailable [status: \(status)], using local file storage instead")
        return true
    }()

    private enum Service: String, CaseIterable {
        case general = "KeePassium"
        case databaseSettings = "KeePassium.dbSettings"
        case pendingDatabaseTransactions = "KeePassium.pendingDBTransactions"
        case premium = "KeePassium.premium"
        case fileReferences = "KeePassium.fileRefs"
        case networkCredentials = "KeePassium.networkCredentials"
        case timestamps = "KeePassium.timestamps"
        case recentAutoFillEntry = "KeePassium.recentAutoFillEntry"
    }
    private let keychainFormatVersion = "formatVersion"
    private let appPasscodeAccount = "appPasscode"
    private let biometricControlAccount = "biometricControlItem"
    private let premiumPurchaseHistory = "premiumPurchaseHistory"
    private let deviceBootTimestamp = "deviceBootTimestamp"
    private let userActivityTimestamp = "userActivityTimestamp"
    private let dataLockedFlag = "dataLockedFlag"

    private let premiumExpiryDateAccount = "premiumExpiryDate"
    private let premiumProductAccount = "premiumProductID"
    private let premiumFallbackDateAccount = "premiumFallbackDate"

    private let memoryProtectionKeyTagData = "SecureBytes.general".data(using: .utf8)!

    private var hasWarnedAboutMissingMemoryProtectionKey = false

    private var cachedUserActivityTimestamp: Date?
    private let userActivityTimestampLock = NSLock()
    private let timestampCacheValidityInterval = 1.0

    private init() {
        log.debug("initializing keychain")
        maybeUpgradeKeychainFormat()

        let hasMemoryProtectionKeyDisappeared =
            !Self.usesFileFallback &&
            SecureEnclave.isAvailable &&
            !Settings.current.isFirstLaunch &&
            !isMemoryProtectionKeyExist()
        if hasMemoryProtectionKeyDisappeared {
            Diag.warning("Memory protection key is gone. Device was restored from backup?")
            reset()
        }
    }

    public func reset() {
        removeAll()
        makeAndStoreMemoryProtectionKey()
        Diag.debug("Keychain data reset")
    }

    private func makeQuery(service: Service, account: String?) -> [String: AnyObject] {
        var result = [String: AnyObject]()
        result[kSecClass as String] = kSecClassGenericPassword
        result[kSecAttrService as String] = service.rawValue as AnyObject?
        if let account {
            result[kSecAttrAccount as String] = account as AnyObject?
        }
        if let accessGroup = Keychain.accessGroup {
            result[kSecAttrAccessGroup as String] = accessGroup as AnyObject?
        }
        return result
    }

    private var fallbackStorageDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("KeePassiumFallbackKeychain", isDirectory: true)
    }

    private func fallbackServiceDirectory(_ service: Service) -> URL {
        let name = service.rawValue.replacingOccurrences(of: "/", with: "_")
        return fallbackStorageDirectory.appendingPathComponent(name, isDirectory: true)
    }

    private func fallbackItemURL(service: Service, account: String) -> URL {
        let digest = SHA256.hash(data: Data(account.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        return fallbackServiceDirectory(service).appendingPathComponent(digest + ".plist")
    }

    private func fallbackReadItem(at url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any]
        else {
            return nil
        }
        return dict
    }

    private func fallbackWriteItem(_ dict: [String: Any], to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .binary, options: 0)
        try data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func get(service: Service, account: String) throws -> Data? {
        if Self.usesFileFallback {
            let url = fallbackItemURL(service: service, account: account)
            guard let dict = fallbackReadItem(at: url),
                  let storedAccount = dict["account"] as? String,
                  storedAccount == account
            else {
                return nil
            }
            return dict["data"] as? Data
        }

        var query = makeQuery(service: service, account: account)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnAttributes as String] = kCFBooleanTrue
        query[kSecReturnData as String] = kCFBooleanTrue

        var queryResult: AnyObject?
        let status = withUnsafeMutablePointer(to: &queryResult) { ptr in
            return SecItemCopyMatching(query as CFDictionary, ptr)
        }
        if status == errSecItemNotFound {
            return nil
        }
        guard status == noErr else {
            throw KeychainError(status: status)
        }

        guard let item = queryResult as? [String: AnyObject],
              let data = item[kSecValueData as String] as? Data
        else {
            Diag.error("Keychain error: unexpected format")
            throw KeychainError.unexpectedFormat
        }
        return data
    }

    private func getAccounts(service: Service) throws -> [String] {
        if Self.usesFileFallback {
            let dir = fallbackServiceDirectory(service)
            guard let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
                return []
            }
            return files.compactMap { url in
                guard url.pathExtension == "plist",
                      let dict = fallbackReadItem(at: url),
                      let account = dict["account"] as? String
                else {
                    return nil
                }
                return account
            }
        }

        var query = makeQuery(service: service, account: nil)
        query[kSecReturnAttributes as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitAll

        var queryResult: AnyObject?
        let status = withUnsafeMutablePointer(to: &queryResult) { ptr in
            SecItemCopyMatching(query as CFDictionary, ptr)
        }
        if status == errSecItemNotFound {
            return []
        }
        guard status == noErr else {
            throw KeychainError(status: status)
        }
        if let items = queryResult as? [[String: AnyObject]] {
            let result = items.compactMap { $0[kSecAttrAccount as String] as? String }
            return result
        } else {
            return []
        }
    }

    private func set(service: Service, account: String, data: Data) throws {
        if Self.usesFileFallback {
            let url = fallbackItemURL(service: service, account: account)
            try fallbackWriteItem(["account": account, "data": data], to: url)
            return
        }

        if let _ = try get(service: service, account: account) {
            let query = makeQuery(service: service, account: account)
            let attrsToUpdate: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAttrIsInvisible as String: kCFBooleanTrue as Any,
            ]

            let status = SecItemUpdate(query as CFDictionary, attrsToUpdate as CFDictionary)
            if status != noErr {
                throw KeychainError(status: status)
            }
        } else {
            var newItem = makeQuery(service: service, account: account)
            newItem[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            newItem[kSecAttrIsInvisible as String] = kCFBooleanTrue
            newItem[kSecValueData as String] = data as AnyObject?
            let status = SecItemAdd(newItem as CFDictionary, nil)
            if status != noErr {
                throw KeychainError(status: status)
            }
        }
    }

    private func remove(service: Service, account: String?) throws {
        if Self.usesFileFallback {
            if let account {
                let url = fallbackItemURL(service: service, account: account)
                try? FileManager.default.removeItem(at: url)
            } else {
                let dir = fallbackServiceDirectory(service)
                try? FileManager.default.removeItem(at: dir)
            }
            return
        }

        let query = makeQuery(service: service, account: account)
        let status = SecItemDelete(query as CFDictionary)
        if status != noErr && status != errSecItemNotFound {
            throw KeychainError(status: status)
        }
    }

    @discardableResult
    private func removeAll() -> Bool {
        if Self.usesFileFallback {
            try? FileManager.default.removeItem(at: fallbackStorageDirectory)
            return true
        }

        let secItemClasses = [
            kSecClassGenericPassword,
            kSecClassInternetPassword,
            kSecClassCertificate,
            kSecClassKey,
            kSecClassIdentity
        ]
        var success = true
        secItemClasses.forEach {
            let query: NSDictionary = [kSecClass as String: $0]
            let status = SecItemDelete(query)
            if status != noErr && status != errSecItemNotFound {
                Diag.warning("Could not delete \($0) items [code: \(Int(status))]")
                success = false
            }
        }
        return success
    }
}

extension Keychain {
    public func setAppPasscode(_ passcode: String) throws {
        let dataHash = ByteArray(utf8String: passcode).sha256.asData
        try set(service: .general, account: appPasscodeAccount, data: dataHash)
        Settings.current.notifyAppLockEnabledChanged()
    }

    public func isAppPasscodeSet() throws -> Bool {
        let storedHash = try get(service: .general, account: appPasscodeAccount)
        return storedHash != nil
    }

    public func isAppPasscodeMatch(_ passcode: String) throws -> Bool {
        guard let storedHash =
            try get(service: .general, account: appPasscodeAccount) else
        {
            return false
        }
        let passcodeHash = ByteArray(utf8String: passcode).sha256.asData
        return passcodeHash == storedHash
    }

    public func removeAppPasscode() throws {
        try remove(service: .general, account: appPasscodeAccount)
        Settings.current.notifyAppLockEnabledChanged()
    }
}

extension Keychain {
    internal func getDatabaseSettings(
        for descriptor: URLReference.Descriptor
    ) throws -> DatabaseSettings? {
        if let data = try get(service: .databaseSettings, account: descriptor) {
            return DatabaseSettings.deserialize(from: data)
        }
        return nil
    }

    internal func setDatabaseSettings(
        _ dbSettings: DatabaseSettings,
        for descriptor: URLReference.Descriptor
    ) throws {
        let data = dbSettings.serialize()
        try set(service: .databaseSettings, account: descriptor, data: data)
    }

    internal func removeDatabaseSettings(for descriptor: URLReference.Descriptor) throws {
        try remove(service: .databaseSettings, account: descriptor)
    }

    internal func updateAllDatabaseSettings(updater: (DatabaseSettings) -> Void) throws {
        let descriptors = try getAccounts(service: .databaseSettings)
        try descriptors.forEach { descriptor in
            guard let dbSettings = try getDatabaseSettings(for: descriptor) else {
                try? removeDatabaseSettings(for: descriptor)
                return
            }
            updater(dbSettings)
            try setDatabaseSettings(dbSettings, for: descriptor)
        }
    }
}

extension Keychain {
    func hasPendingTransaction(for descriptor: URLReference.Descriptor) throws -> Bool {
        let descriptors = try getAccounts(service: .pendingDatabaseTransactions)
        return descriptors.contains(descriptor)
    }

    func getPendingTransaction(for descriptor: URLReference.Descriptor) throws -> PendingDatabaseTransaction? {
        guard let jsonData = try get(service: .pendingDatabaseTransactions, account: descriptor) else {
            return nil
        }
        let decoder = JSONDecoder()
        let transaction = try decoder.decode(PendingDatabaseTransaction.self, from: jsonData)
        return transaction
    }

    func storePendingTransaction(
        _ transaction: PendingDatabaseTransaction,
        for descriptor: URLReference.Descriptor
    ) throws {
        let encoder = JSONEncoder()
        let jsonData = try encoder.encode(transaction)
        try set(service: .pendingDatabaseTransactions, account: descriptor, data: jsonData)
    }

    func erasePendingTransaction(for descriptor: URLReference.Descriptor) throws {
        try remove(service: .pendingDatabaseTransactions, account: descriptor)
    }
}

extension Keychain {
    private func isMemoryProtectionKeyExist() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: memoryProtectionKeyTagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeEC,
            kSecReturnRef as String: false
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            return true
        case errSecItemNotFound:
            return false
        default:
            Diag.warning("Failed to retrieve memory protection key [status: \(status)]")
            return false
        }
    }

    internal func getMemoryProtectionKey() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: memoryProtectionKeyTagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeEC,
            kSecReturnRef as String: true
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            return (item as! SecKey)
        default:
            if !hasWarnedAboutMissingMemoryProtectionKey {
                Diag.warning("Showing once: Failed to retrieve memory protection key, continuing without [status: \(status)]")
                hasWarnedAboutMissingMemoryProtectionKey = true
            }
            return nil
        }
    }

    @discardableResult
    private func makeAndStoreMemoryProtectionKey() -> SecKey? {
        Diag.debug("Creating the memory protection key.")
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            &error
        ) else {
            let err = error!.takeRetainedValue() as Error
            Diag.error("Failed to create access control object [message: \(err.localizedDescription)]")
            return nil
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeEC,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: memoryProtectionKeyTagData,
                kSecAttrAccessControl as String: accessControl
            ]
        ]

        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let err = error!.takeRetainedValue() as Error
            Diag.error("Failed to create the memory protection key [message: \(err.localizedDescription)]")
            return nil
        }
        return privateKey
    }
}

extension Keychain {
    public func setPurchaseHistory(_ purchaseHistory: PurchaseHistory) throws {
        let encodedHistoryData: Data
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encodedHistoryData = try encoder.encode(purchaseHistory)
        } catch {
            Diag.error("Failed to encode, aborting [message: \(error.localizedDescription)]")
            throw KeychainError.unexpectedFormat
        }
        try set(service: .premium, account: premiumPurchaseHistory, data: encodedHistoryData)
    }

    public func getPurchaseHistory() throws -> PurchaseHistory? {
        guard let data = try get(service: .premium, account: premiumPurchaseHistory) else {
            let purchaseHistory = try convertLegacyHistory()
            return purchaseHistory
        }

        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let purchaseHistory = try decoder.decode(PurchaseHistory.self, from: data)
            return purchaseHistory
        } catch {
            Diag.error("Failed to decode, aborting [message: \(error.localizedDescription)]")
            return nil
        }
    }

    private func convertLegacyHistory() throws -> PurchaseHistory? {
        var purchaseHistory = PurchaseHistory.empty
        var foundLegacyData = false
        if let productIDData = try get(service: .premium, account: premiumProductAccount),
           let productIDString = String(data: productIDData, encoding: .utf8),
           let product = InAppProduct(rawValue: productIDString)
        {
            foundLegacyData = true
            purchaseHistory.latestPremiumProduct = product
        }

        if let expiryDateData = try get(service: .premium, account: premiumExpiryDateAccount),
           let expiryDateTimestamp = UInt64(data: ByteArray(data: expiryDateData))
        {
            foundLegacyData = true
            purchaseHistory.latestPremiumExpiryDate = Date(
                timeIntervalSinceReferenceDate: Double(expiryDateTimestamp)
            )
        }

        if let fallbackDateData = try get(service: .premium, account: premiumFallbackDateAccount),
           let fallbackDateTimestamp = UInt64(data: ByteArray(data: fallbackDateData))
        {
            foundLegacyData = true
            purchaseHistory.premiumFallbackDate = Date(
                timeIntervalSinceReferenceDate: Double(fallbackDateTimestamp)
            )
        }

        guard foundLegacyData else {
            return nil
        }
        Diag.debug("Found purchase history in old format, upgrading")
        try setPurchaseHistory(purchaseHistory)
        try remove(service: .premium, account: premiumProductAccount)
        try remove(service: .premium, account: premiumExpiryDateAccount)
        try remove(service: .premium, account: premiumFallbackDateAccount)
        Diag.info("Purchase history upgraded")

        return purchaseHistory
    }
}

extension Keychain {
    func getFileReferences(of category: URLReference.Category) throws -> [URLReference] {
        guard let data = try get(service: .fileReferences, account: category.rawValue) else {
            return []
        }
        do {
            let decoder = JSONDecoder()
            let array = try decoder.decode([URLReference].self, from: data)
            return array
        } catch {
            let nsError = error as NSError
            Diag.error("Failed to decode [category: \(category), message: \(nsError.debugDescription)]")
            throw KeychainError.serializationError
        }
    }

    func setFileReferences(_ refs: [URLReference], for category: URLReference.Category) throws {
        let data: Data
        do {
            let encoder = JSONEncoder()
            data = try encoder.encode(refs)
        } catch {
            let nsError = error as NSError
            Diag.error("Failed to encode [category: \(category), message: \(nsError.debugDescription)]")
            throw KeychainError.serializationError
        }
        try set(service: .fileReferences, account: category.rawValue, data: data)
    }

    func getFileReference(of category: URLReference.Category) throws -> URLReference? {
        let refs = try getFileReferences(of: category)
        assert(refs.count <= 1)
        return refs.first
    }

    func setFileReference(_ fileRef: URLReference?, for category: URLReference.Category) throws {
        if let fileRef {
            try setFileReferences([fileRef], for: category)
        } else {
            try setFileReferences([], for: category)
        }
    }
}

internal extension Keychain {

    func getNetworkCredential(for url: URL) throws -> NetworkCredential? {
        guard let data = try get(
            service: .networkCredentials,
            account: url.absoluteString)
        else {
            return nil
        }
        return NetworkCredential.deserialize(from: data)
    }

    func store(networkCredential: NetworkCredential, for url: URL) throws {
        let data = networkCredential.serialize()
        try set(service: .networkCredentials, account: url.absoluteString, data: data)
    }

    func removeNetworkCredential(for url: URL) throws {
        try remove(service: .networkCredentials, account: url.absoluteString)
    }

    func removeAllNetworkCredentials() throws {
        try remove(service: .networkCredentials, account: nil)
    }
}

extension Keychain {
    public func getDeviceBootTimestamp() throws -> Date? {
        return try getTimestamp(account: deviceBootTimestamp)
    }

    public func setDeviceBootTimestamp(_ timestamp: Date) throws {
        try setTimestamp(timestamp, account: deviceBootTimestamp)
    }

    internal func getUserActivityTimestamp() -> Date? {
        userActivityTimestampLock.withLock {
            if isUserActivityCacheFresh {
                return cachedUserActivityTimestamp
            }

            let storedTimestamp: Date?
            do {
                storedTimestamp = try getTimestamp(account: userActivityTimestamp)
            } catch {
                return cachedUserActivityTimestamp
            }

            guard let cachedUserActivityTimestamp,
                  cachedUserActivityTimestamp > storedTimestamp ?? Date.distantPast
            else {
                self.cachedUserActivityTimestamp = storedTimestamp
                return storedTimestamp
            }
            try? setTimestamp(cachedUserActivityTimestamp, account: userActivityTimestamp)
            return cachedUserActivityTimestamp
        }
    }

    @discardableResult
    internal func setUserActivityTimestamp(_ timestamp: Date) -> Bool {
        userActivityTimestampLock.withLock {
            if isUserActivityCacheFresh {
                return false
            }
            cachedUserActivityTimestamp = timestamp
            try? setTimestamp(timestamp, account: userActivityTimestamp)
            return true
        }
    }

    private var isUserActivityCacheFresh: Bool {
        guard let cachedUserActivityTimestamp else {
            return false
        }
        return abs(cachedUserActivityTimestamp.timeIntervalSinceNow) < timestampCacheValidityInterval
    }

    private func getTimestamp(account: String) throws -> Date? {
        guard let data = try get(service: .timestamps, account: account) else {
            return nil
        }
        guard let timeIntervalBitPattern = UInt64(data: ByteArray(data: data)) else {
            Diag.error("Stored date is misformatted")
            return nil
        }
        let timeInterval = TimeInterval(bitPattern: timeIntervalBitPattern)
        return Date(timeIntervalSinceReferenceDate: timeInterval)
    }

    private func setTimestamp(_ timestamp: Date, account: String) throws {
        let timeIntervalBitPattern = timestamp.timeIntervalSinceReferenceDate.bitPattern
        let timeIntervalData = timeIntervalBitPattern.data.asData
        try set(service: .timestamps, account: account, data: timeIntervalData)
    }
}

private extension Keychain {
    private func getFormatVersion() -> UInt8 {
        guard let formatVersionData = try? get(service: .general, account: keychainFormatVersion),
              let storedFormatVersion = formatVersionData.first
        else {
            return 0
        }
        return storedFormatVersion
    }

    private func saveFormatVersion(_ version: UInt8) {
        let data = Data([version])
        do {
            try set(service: .general, account: keychainFormatVersion, data: data)
        } catch {
            Diag.error("Failed to save format version, ignoring [message: \(error.localizedDescription)]")
            return
        }
    }

    private func maybeUpgradeKeychainFormat() {
        let formatVersion = getFormatVersion()
        if formatVersion == 0 {
            upgradeKeychainFormatToV1()
            saveFormatVersion(1)
        }
    }

    private func upgradeKeychainFormatToV1() {
        if let passcodeData = try? get(service: .general, account: appPasscodeAccount) {
            try? set(service: .general, account: appPasscodeAccount, data: passcodeData)
        }
        if let purchaseHistoryData = try? get(service: .premium, account: premiumPurchaseHistory) {
            try? set(service: .premium, account: premiumPurchaseHistory, data: purchaseHistoryData)
        }
        let dbAccounts = try? getAccounts(service: .databaseSettings)
        dbAccounts?.forEach { dbAccount in
            if let dbSettingsData = try? get(service: .databaseSettings, account: dbAccount) {
                try? set(service: .databaseSettings, account: dbAccount, data: dbSettingsData)
            }
        }
    }
}

public extension Keychain {
    func performBiometricAuth(_ callback: @escaping (Bool) -> Void) {
        assert(isBiometricAuthPrepared())

        let callbackQueue = DispatchQueue.main
        DispatchQueue.global(qos: .default).async { [self] in
            var query = makeQuery(service: .general, account: biometricControlAccount)
            let context = LAContext()
            context.localizedCancelTitle = LString.Biometrics.actionUsePasscode
            context.localizedReason = LString.Biometrics.titleBiometricPrompt
            query[kSecUseAuthenticationContext as String] = context
            query[kSecReturnData as String] = kCFBooleanTrue

            var resultData: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &resultData)
            guard status == noErr else {
                Diag.error("Keychain error [code: \(Int(status))]")
                callbackQueue.async {
                    callback(false)
                }
                return
            }
            callbackQueue.async {
                callback(true)
            }
        }
    }

    func isBiometricAuthPrepared() -> Bool {
        var query = makeQuery(service: .general, account: biometricControlAccount)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context

        var resultItem: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &resultItem)
        let itemPresent = (status == errSecSuccess) || (status == errSecInteractionNotAllowed)
        return itemPresent
    }

    @discardableResult
    func prepareBiometricAuth(_ enable: Bool) -> Bool {
        if enable {
            return addBiometricAuthItem()
        } else {
            return removeBiometricAuthItem()
        }
    }

    private func removeBiometricAuthItem() -> Bool {
        do {
            try remove(service: .general, account: biometricControlAccount)
            return true
        } catch {
            return false
        }
    }

    private func addBiometricAuthItem() -> Bool {
        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &cfError
        ) else {
            let error = cfError!.takeRetainedValue() as Error
            Diag.error("Failed to create access control object [message: \(error.localizedDescription)]")
            return false
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: biometricControlAccount as AnyObject,
            kSecAttrService as String: Service.general.rawValue as AnyObject,
            kSecAttrAccessControl as String: accessControl as AnyObject,
            kSecValueData as String: Data(repeating: 1, count: 1) as NSData
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status != noErr && status != errSecDuplicateItem {
            Diag.error("Failed to add biometric control item [code: \(Int(status))]")
            return false
        }
        Diag.debug("Biometric auth is ready")
        return true
    }
}

public extension Keychain {
    private static let recentAutoFillEntryAccount = "lastUsedEntry"

    func setRecentAutoFillEntry(_ data: Data) throws {
        try set(service: .recentAutoFillEntry, account: Self.recentAutoFillEntryAccount, data: data)
    }

    func getRecentAutoFillEntry() throws -> Data? {
        return try get(service: .recentAutoFillEntry, account: Self.recentAutoFillEntryAccount)
    }

    func removeRecentAutoFillEntry() throws {
        try remove(service: .recentAutoFillEntry, account: Self.recentAutoFillEntryAccount)
    }
}

extension Keychain {
    public func isDataAvailable() -> Bool {
        if Self.usesFileFallback {
            return true
        }
        var query = makeQuery(service: .general, account: dataLockedFlag)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let code = SecItemCopyMatching(query as CFDictionary, nil)
        return code != errSecInteractionNotAllowed
    }
}

public extension LString {
    // swiftlint:disable line_length
    enum Biometrics {
        public static let titleBiometricPrompt = NSLocalizedString(
            "[AppLock/Biometric/Hint] Unlock KeePassium",
            bundle: Bundle.framework,
            value: "Unlock KeePassium",
            comment: "Hint/Description why the user is asked to provide their fingerprint. Shown in the standard Touch ID prompt.")
        public static let actionUsePasscode = NSLocalizedString(
            "[AppLock/cancelBiometricAuth] Use Passcode",
            bundle: Bundle.framework,
            value: "Use Passcode",
            comment: "Action/button to switch from TouchID/FaceID prompt to manual input of the AppLock passcode."
        )
    }
    // swiftlint:enable line_length
}
