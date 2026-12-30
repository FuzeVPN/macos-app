# Distribution

FuzeVPN for macOS is distributed as one universal DMG per version on the
[GitHub releases page](https://github.com/FuzeVPN/macos-app/releases); no
version has been published there yet. There is no portable copy and no in-app
updater in this release line.

## Release contents

| Asset | Contents |
| --- | --- |
| `FuzeVPN-<version>-macos-universal.dmg` | `FuzeVPN.app` (arm64 and x86_64, macOS 13.0 or later), a link to `/Applications` and a `Licenses` folder |
| `SHA256SUMS` | SHA-256 of the DMG, in the `shasum -a 256` format |

The application and its embedded network extension are signed with a
Developer ID Application certificate, with the hardened runtime and a secure
timestamp, and each carries its Developer ID provisioning profile. The
application and then the DMG are notarized by Apple, and both notarization
tickets are stapled, so Gatekeeper accepts them offline. The DMG itself is
signed with the same identity.

The `Licenses` folder holds `LICENSE-MPL-2.0.txt`, [LICENSING.md](../LICENSING.md),
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md), the Flutter template
licence, the GNU GPL version 3 text (`GPL-3.0.txt`), the Archivo font licence,
the flag notice, the tray_manager licence and patch list, the Go engine module
notices (`fuzeengine/`, with its own copy of `GPL-3.0.txt`, which the LGPL of
`github.com/juju/ratelimit` supplements), the OpenVPN 3 Core licence and macOS
version record (`OpenVPN3-version.txt`), the OpenSSL, Asio, LZ4, fmt and xxHash
licences, and `OpenVPN3-corresponding-source.zip`, the exact Core source used
for the build. Flutter's own notices (`NOTICES.Z`) are inside the application,
in `Contents/Frameworks/App.framework/Resources/flutter_assets/`. A signed
build fails to package if a third-party notice is missing.

Unsigned DMGs produced by CI or by `tools/build-macos.sh --unsigned` are named
`…-unsigned.dmg`. They are test artifacts: macOS refuses to activate their
network extension, and they must not be distributed.

## Verify a download

```sh
shasum -a 256 -c SHA256SUMS
spctl --assess --type open --context context:primary-signature -vv FuzeVPN-<version>-macos-universal.dmg
xcrun stapler validate FuzeVPN-<version>-macos-universal.dmg
```

`spctl` must report `source=Notarized Developer ID`. After copying the
application:

```sh
spctl --assess --type execute -vv /Applications/FuzeVPN.app
codesign --verify --deep --strict -vv /Applications/FuzeVPN.app
```

## Installation and first connection

1. Open the DMG and drag FuzeVPN into Applications. The network extension can
   only be activated when the application runs from `/Applications`. If
   FuzeVPN was opened from the DMG or another folder, it says so at launch
   (`application_location_required`): quit it, copy it to Applications, then
   open that copy. Quit first: while the other copy runs, opening the new one
   only brings the old one back.
2. At every launch, the application submits the activation of its network
   extension, except after its removal in the settings, until the next
   **Connect**. The first time, macOS asks for approval: allow FuzeVPN in
   **System Settings → General → Login Items & Extensions → Network
   Extensions** (macOS 13 and 14: **System Settings → Privacy & Security**).
   Until then connections fail with `extension_approval_required`. If macOS
   can only finish the installation at the next restart, they fail with
   `extension_restart_required` until then. On a managed Mac whose policy
   forbids the extension, they fail with `extension_blocked_by_policy`: only
   the administrator of the Mac can allow it.
3. On the first connection, macOS asks to add the FuzeVPN VPN configuration.
   Refusing it gives `vpn_permission_denied`.

The extension runs as root in its own sandbox and stays active when the
application quits: a connection, and the kill switch, outlive the interface.
**Quit** (Cmd+Q) goes through the same close flow as the Windows window, and
FuzeVPN reminds you that the VPN can stay active through the network
extension; use **Disconnect** to stop it.

The application can open at login (**Settings**, launch at login through
`SMAppService`), in the menu bar only, or with its window when the menu bar
icon is hidden. That icon can be hidden in the **macOS** section of the
settings.

## Updates

There is no in-app updater yet: the update panel is hidden, no update request
is made, and the application points to the releases page and says to disconnect
and quit first. To update:

1. Disconnect. Otherwise the extension is replaced under a running session.
   Until the new one runs, with the kill switch on, traffic uses the normal
   network with split tunnelling, and is expected to stay blocked without it
   (not measured yet, see the
   [port status](porting-status.md#interval-without-an-extension)).
2. Quit FuzeVPN, then replace `/Applications/FuzeVPN.app` with the new
   version from the verified DMG.
3. Open FuzeVPN. It activates the new extension, which replaces the previous
   one; macOS may ask for approval again.

Settings, accounts and identities are kept: they live in the application's
container and in the Keychain, not in the bundle. FuzeVPN replaces the active
extension whenever the bundled one has another version or build number, so
installing an older version the same way also installs its extension.

A signed in-app updater (Sparkle) is a planned follow-up. It will need its own
update feed for macOS; the Windows update API (`/v1/updates/windows/latest`)
is never used by the macOS client.

## Removal

See [removing FuzeVPN](network-protection.md#removing-fuzevpn): disconnect,
use **Uninstall network extension** in the **macOS** section of the settings
(or in the sign-in window), choose **Sign out and forget this device**, quit
and move the application to the Trash. Keychain items and the container of the
application (`~/Library/Containers/com.fuzevpn.app`) stay after it:
**Sign out of account** only deletes the session, and keeps the WireGuard,
AmneziaWG and OpenVPN keys. **Sign out and forget this device** erases those of
the account signed in: repeat it for each account used on this Mac.

## Version numbers

`pubspec.yaml` holds the version (`1.4.7+1`): the part before `+` is
`CFBundleShortVersionString`, the build number is `CFBundleVersion`. The
network extension carries the same values. Every published version has an
annotated tag `v<version>` on the commit it was built from
([LICENSING.md](../LICENSING.md#source-tags-of-published-releases)).
