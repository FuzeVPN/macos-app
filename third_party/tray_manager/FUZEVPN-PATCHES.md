# Local Windows and macOS corrections

## Upstream base

This directory is tray_manager 0.5.3 by LiJianying (MIT license; the text of
`LICENSE` is identical to upstream, only the checkout line endings may
differ) with the FuzeVPN changes listed below. The FuzeVPN changes and files
in this directory, `fuzevpn-verify-upstream.ps1` included, are provided under
the same MIT license. No new package is introduced.

- Source: https://pub.dev/api/archives/tray_manager-0.5.3.tar.gz, SHA-256
  `1a659b08baa6e9b91ef8ce16eda37740de398be1c4cf322b8a1ddfef25c68c5a`
  (git tag `v0.5.3`, commit `c51797434a`, of
  https://github.com/leanflutter/tray_manager).
- 0.5.3 (June 2026) is the last upstream release that contains per-platform
  plugin code. Upstream changed nothing in the Windows plugin after `v0.5.3`:
  the next releases delete the `windows/` directory (see the review below).
- `fuzevpn-verify-upstream.ps1 -Archive <downloaded tray_manager-0.5.3.tar.gz>`
  (or `-Download`, which fetches the archive above into a new temporary
  directory) refuses an archive with another hash, then checks that this
  directory differs from upstream only as listed in "Files" (line endings
  ignored). It runs with Windows PowerShell 5.1 and with PowerShell 7 on
  Windows, macOS and Linux. In the FuzeVPN for macOS repository, the Flutter
  job of `.github/workflows/ci.yml` runs it on the archive that
  `tools/bootstrap-macos.sh` downloads and verifies
  (`.toolchain/downloads/tray_manager-0.5.3.tar.gz`). The FuzeVPN for Windows
  repository runs it in CTest (test `tray_manager_fork`). Run it after any
  change to this directory.

The root pubspec overrides this package with this directory, so clean builds do
not depend on modifications to a generated symlink or a downloaded package cache.

## Files

- Modified: `lib/src/tray_listener.dart`, `lib/src/tray_manager.dart`,
  `macos/tray_manager/Classes/TrayIcon.swift`,
  `macos/tray_manager/Classes/TrayManagerPlugin.swift`,
  `macos/tray_manager/Classes/TrayMenu.swift`,
  `windows/tray_manager_plugin.cpp`.
- Added: `FUZEVPN-PATCHES.md`, `fuzevpn-verify-upstream.ps1`,
  `windows/tray_icon_state.h`.
- Omitted (not used by the app): `example/`, `README-ZH.md`,
  `analysis_options.yaml`.
- Every other file (`CHANGELOG.md`, `LICENSE`, `README.md`, `pubspec.yaml`,
  `linux/`, `macos/tray_manager.podspec`, `macos/tray_manager/Package.swift`,
  `windows/CMakeLists.txt`, `windows/include/`) is identical to upstream
  0.5.3.

## Changes

- Initialize Windows notification structures before their first use.
- Check icon loading and Shell notification results; propagate failures.
- Restore a visible window and notify Dart when Explorer recovery fails.
- Preserve icon ownership across failed replacements and release menu resources.
- Add a pure notification-state helper, `windows/tray_icon_state.h`, tested
  with simulated Windows calls by `windows/tests/tray_icon_state_test.cpp`
  and `windows/tests/tray_icon_recovery_test.cpp` of the FuzeVPN for Windows
  repository (CTest `tray_icon` and `tray_icon_recovery`; paths from the root
  of that repository).
- Dart: listeners are notified from a copy of the listener list, so a listener
  that adds or removes listeners during a callback no longer throws a
  concurrent modification error.
- Audit 1.3.1 (icon recovery): keep an icon whose first addition failed and
  retry it with a timer (1, 2, 4, 8, 16, then every 30 seconds) and on
  TaskbarCreated or resume, instead of discarding it and never restoring it.
  A failed add is followed by a modify (an add that timed out may have
  succeeded) and the reverse. A failure while `Shell_NotifyIconGetRect`
  still finds the icon keeps it available and retries the update, so a
  transient refusal no longer declares a displayed icon unavailable and
  freezes its state. Dart hears `onTrayIconUnavailable` and
  `onTrayIconAvailable` once per change of availability. Helpers:
  `UpdateIcon`, `RetryDelayMs` (tested by
  `windows/tests/tray_icon_recovery_test.cpp` of the Windows repository).
- Audit 1.3.1 (state badge): new `setIconBadge` method (`none`, `protected`,
  `pending`, `blocked`, `alert`) drawing a coloured disc over the icon set by
  `setIcon`, kept across restorations. Helpers: `ParseBadge`, `BadgeColor`,
  `PaintBadge`. `destroy` also releases the base icon, so a badge update
  that races with the removal only records the badge and never re-adds the
  icon; only `setIcon` shows it again.
- Audit 1.3.1 (elevated UI, back-port of upstream #110): the manifest asks for
  `asInvoker`, but nothing stops a user from choosing "Run as administrator".
  User Interface Privilege Isolation then drops what Explorer, at a lower
  integrity level, sends to the UI window: the icon ignores clicks and is
  never restored after an Explorer restart (no failure is seen, so neither
  `TaskbarCreated` nor the retry timer runs). The icon callback is now a
  registered message (`FuzeVPN.TrayManager.IconCallback`; `WM_USER + 1` only
  if registration fails), and when the process token is elevated
  `ChangeWindowMessageFilterEx` allows exactly that message and
  `TaskbarCreated`, on the window that owns the icon only. The filter is per
  window and per message: menu commands (`WM_COMMAND`), the `WM_USER`/`WM_APP`
  messages that other FuzeVPN code handles on the same window, and every
  other message stay filtered. Nothing changes for a process that is not
  elevated. Helper: `AllowRegisteredMessage`, which refuses any message
  outside the `RegisterWindowMessage` range (tested by
  `windows/tests/tray_icon_recovery_test.cpp` of the Windows repository).
  Accepted residual: in an elevated session, a lower-integrity process of the
  same user can post these two messages too. The worst it can do is show the
  main window (left click), open the tray menu at the cursor (right click) or
  have the icon re-added; it cannot choose a menu item, because menu input
  and `WM_COMMAND` from a lower-integrity process remain blocked. A
  non-elevated UI, the supported case, is exposed to the same messages from
  every process of the user already. Other UIPI effects of an elevated UI
  outside this plugin (for example the single-instance activation message)
  are not handled here.

## macOS changes

- The status item's menu is attached to the item (`NSStatusItem.menu`)
  instead of a view laid over its button that forwarded mouse events to
  Dart, which then asked for the menu. AppKit opens it on a click, from the
  keyboard (menu bar navigation) and from VoiceOver, without a round trip
  through Dart. The mouse events (`onTrayIconMouseDown` and the others) are
  therefore no longer emitted on macOS; `popUpContextMenu` opens the
  attached menu (after replying, since the menu runs its own tracking loop).
- `setContextMenu` updates the existing menu in place: an open menu shows
  the new items at once, and a click always names an item of the menu Dart
  sent last (Dart item ids change with every menu).
- Every method validates its arguments and answers `invalid_argument`
  instead of crashing on a forced cast (`setIcon`, `setIconPosition`,
  `setToolTip`, `setTitle`, `setContextMenu`, `setIconBadge`). An icon that
  cannot be decoded is refused with `tray_icon_load_failed`, as on Windows.
  `getBounds` no longer unwraps `NSScreen.main`.
- `setIconBadge` (`none`, `protected`, `pending`, `blocked`, `alert`) draws
  the Windows disc (same colours, radius 28% of the icon, white ring) in
  the bottom-right corner. A template icon is then drawn in the menu bar's
  text colour (`labelColor`, redrawn at each display so it follows light
  and dark menu bars), because a coloured image is no longer tinted by the
  system. The badge is kept across `setIcon` and recorded until the next
  `setIcon` after `destroy`.
- The tooltip is also the button's accessibility label.
- `onTrayIconUnavailable` and `onTrayIconAvailable` are sent, once per
  change, when the status item's `isVisible` changes.
- `destroy` removes the status item; a later `setIcon` creates a new one,
  with the current menu and badge.

## Upstream review (audit 1.3.1, December 2026)

The newest upstream release usable with the pinned Flutter 3.47.9 / Dart
3.13.7 is 0.8.3 (November 2026; it requires Flutter 3.47 and Dart 3.13).
0.9.x requires Flutter 3.50 and Dart 3.14. The fork stays on 0.5.3 because
0.7.0 and later are a rewrite, not a continuation of the code patched here:

- Since 0.7.0 tray_manager is a Dart layer over `nativeapi` and
  `nativeapi_flutter`, backed by `cnativeapi`. There is no Windows plugin
  code left to rebase onto. The changes above would have to be implemented
  again in a fork of cnativeapi 0.5.9 (about 87,500 lines of C and C++; on
  Windows the whole core, including clipboard, keyboard monitor, secure
  storage, launch-at-login, drag and drop and dialogs, becomes one more DLL
  loaded by the UI), exposed through its C API and FFI bindings, and wired
  through tray_manager's `legacy.dart` bridge, whose 0.5.x API upstream marks
  `@Deprecated`.
- That core is compiled by a Dart build hook (`hooks`, `code_assets`,
  `native_toolchain_c`, `logging`, `ffi`): new code run at build time, outside
  the pinned CMake tree, and a new per-architecture DLL to sign, ship in the
  MSI and portable packages, cover with the PE hardening checks and list in
  the notices.
- cnativeapi 0.5.9's Windows tray icon ignores most `Shell_NotifyIcon`
  results (the restore and later update paths; only the first `NIM_ADD` and
  a `NIM_MODIFY` of the icon are checked) and does not report failures to
  Dart, silently shows the generic application icon when the icon cannot be
  loaded, has no retry, no availability events and no badge, and writes every
  click to standard output. Taking it as is would undo the audit fixes above.

Upstream changes since 0.5.3, reviewed one by one for a back-port:

- Elevated processes (0.8.1, 0.8.3, issue #110): `ChangeWindowMessageFilterEx`
  lets the icon callback and `TaskbarCreated` reach an elevated window, and
  several icons are switched with `NIS_HIDDEN`. Ported in a narrower form
  (see "Changes"): upstream opens its callback, `TaskbarCreated`,
  `WM_SETTINGCHANGE` and `WM_SYSCOLORCHANGE` on a dedicated hidden window,
  whether elevated or not. Here the icon belongs to the Flutter window, so
  only two registered messages are opened, and only when elevated. The theme
  broadcasts are not opened: FuzeVPN's icon does not follow the theme.
  FuzeVPN shows a single icon, so the `NIS_HIDDEN` switching does not apply.
- Explorer restarts (0.5.2, and the 0.7.0 watcher window): already covered.
  The plugin's top-level window receives `TaskbarCreated` (in an elevated UI
  too, since the back-port above), and this fork adds the retries above.
- Hot restart cleanup (0.8.0): development only.
- `getBounds()` in logical pixels (0.8.0): FuzeVPN does not call `getBounds`.
- PNG icons, several icons, double clicks, menu icons, radio items and
  accelerators: not used by FuzeVPN.
- Upstream's menu always calls `SetForegroundWindow` before `TrackPopupMenu`;
  0.5.3 does so only with `popUpContextMenu(bringAppToFront: true)`. This is
  the app's choice (`lib/core/tray_controller.dart`) and is unchanged here.

Rebase again when an upstream release brings a fix that FuzeVPN needs, or
when the 0.5.x line no longer builds with the pinned Flutter. Download the
new archive, check its SHA-256 against pub.dev, diff it against this
directory with `fuzevpn-verify-upstream.ps1` updated to the new hash, and
carry over each change listed above, dropping those upstream now contains.
