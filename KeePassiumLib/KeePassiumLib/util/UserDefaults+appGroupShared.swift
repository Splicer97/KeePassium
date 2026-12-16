//  KeePassium Password Manager
//  Copyright © 2018-2025 KeePassium Labs <info@keepassium.com>
// 
//  This program is free software: you can redistribute it and/or modify it
//  under the terms of the GNU General Public License version 3 as published
//  by the Free Software Foundation: https://www.gnu.org/licenses/).
//  For commercial licensing, please contact the author.

import Foundation

public extension UserDefaults {
    static var appGroupShared: UserDefaults {
        // Ad-hoc signed builds run in a sandbox but cannot actually write into the App Group
        // container (the group is not provisioned for them). `UserDefaults(suiteName:)` then
        // silently fails to persist anything, making the app treat every launch as a first
        // launch and reset its storage. Use the app's own preferences instead; there is no
        // AutoFill extension in the local build to share settings with.
        .standard
    }

    static func eraseAppGroupShared() {
        if let bundleID = Bundle.main.bundleIdentifier {
            standard.removePersistentDomain(forName: bundleID)
        }
    }
}
