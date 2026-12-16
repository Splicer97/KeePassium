//  KeePassium Password Manager
//  Copyright © 2018-2025 KeePassium Labs <info@keepassium.com>
// 
//  This program is free software: you can redistribute it and/or modify it
//  under the terms of the GNU General Public License version 3 as published
//  by the Free Software Foundation: https://www.gnu.org/licenses/).
//  For commercial licensing, please contact the author.

import Foundation

public class AppGroup {
    public static var id: String = {
        if BusinessModel.isIntuneEdition {
            return "group.com.keepassium.intune"
        } else {
            return "group.com.keepassium"
        }
    }()

    public static let appURLScheme: String = {
        if BusinessModel.isIntuneEdition {
            return "keepassium.org"
        }
        switch BusinessModel.type {
        case .freemium:
            return "keepassium"
        case .prepaid:
            return "keepassium.pro"
        }
    }()

    public static let launchMainAppURL = URL(string: appURLScheme + "://")!

    public static let upgradeToPremiumURL = URL(string: appURLScheme + "://upgradeToPremium")!

    public static let donateURL = URL(string: appURLScheme + "://donate")!

    /// Writable container shared between the app and its extensions.
    /// For ad-hoc signed builds the system App Group container exists but is not writable,
    /// so fall back to a directory inside the app's own sandbox container.
    public static var sharedContainerURL: URL {
        let fileManager = FileManager.default
        if let groupURL = fileManager.containerURL(forSecurityApplicationGroupIdentifier: id) {
            let probeURL = groupURL.appendingPathComponent(".write-probe-\(ProcessInfo.processInfo.processIdentifier)")
            if (try? Data().write(to: probeURL, options: .atomic)) != nil {
                try? fileManager.removeItem(at: probeURL)
                return groupURL
            }
        }
        let baseURL = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let fallbackURL = baseURL.appendingPathComponent("KeePassiumShared", isDirectory: true)
        try? fileManager.createDirectory(at: fallbackURL, withIntermediateDirectories: true, attributes: nil)
        return fallbackURL
    }

    public static var isMainApp: Bool {
        return applicationShared != nil
    }

    public static var isAppExtension: Bool {
        return !isMainApp
    }

    public static weak var applicationShared: UIApplication?
}
