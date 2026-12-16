# Local ad-hoc build (personal use)

Personal build of the **KeePassium Pro** target for macOS (Mac Catalyst), signed
ad-hoc — no Apple Developer account or certificate required.

KeePassium is GPLv3. The author explicitly allows building a personal premium
version for free; forks must not be submitted to the App Store.

## Build

Requirements: Xcode, Xcode command line tools.

```sh
./scripts/local-adhoc/build.sh
open "$HOME/Applications/KeePassium Pro.app"
```

The script builds the `KeePassium Pro` target, embeds `KeePassiumLib.framework`,
signs nested code and the app ad-hoc with `entitlements.plist`, and installs the
result to `~/Applications/KeePassium Pro.app`.

## What is changed compared to upstream (branch `personal-adhoc`)

1. **Unused Swift packages removed** — `ms-intune-app-sdk-ios` (~2.7 GB) and
   `microsoft-authentication-library-for-objc` are only used by the
   `KeePassium Org` (Intune) target. Removing them makes package resolution
   and builds fast; the Pro target is unaffected.
2. **Multiple databases / premium features** — no code patch is needed: the
   `KeePassium Pro` target is compiled with `PREPAID_VERSION`, which makes
   `BusinessModel.type == .prepaid` and unlocks all premium features
   (including multiple databases).
3. **Keychain fallback for ad-hoc builds** — `Keychain.swift` probes the system
   keychain and, if it fails with a missing-entitlement error (ad-hoc builds
   cannot use the restricted `keychain-access-groups` entitlement), stores
   items in the app's sandbox container instead:
   `~/Library/Containers/com.keepassium.ios.pro/Data/Library/Application Support/KeePassiumFallbackKeychain/`
   (directories `0700`, files `0600`). On properly signed builds the system
   Keychain is still used and nothing changes.
4. **Persistent settings for ad-hoc builds** — an ad-hoc sandboxed app cannot
   write into the App Group container/preferences (the group is not provisioned
   for it). Without a fix, settings did not persist, every launch looked like a
   first launch and `SettingsMigrator` wiped the keychain storage. Now
   `UserDefaults.appGroupShared` uses the app's own `UserDefaults.standard`,
   and `AppGroup.sharedContainerURL` probes the group container for writability
   and falls back to `Library/Application Support/KeePassiumShared` inside the
   app container (used for database backups and custom wordlists).

## Limitations of the ad-hoc build

- Runs only on this Mac (ad-hoc signature is not trusted on other machines).
- Remembered master keys / settings / OAuth tokens are stored in files inside
  the app sandbox container instead of the system Keychain (protected by
  sandbox permissions and FileVault, but not by Keychain access control).
- Touch ID / biometric app lock (`SecureEnclave`-backed keychain items) does
  not work; app passcode lock still works.
- The App Store KeePassium (`com.keepassium.ios`) can stay installed alongside
  this build (`com.keepassium.ios.pro`). It has its own data; databases are not
  shared automatically.
- To update: `git pull` (or merge upstream `master`), then re-run
  `./scripts/local-adhoc/build.sh`.
