// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/foundation.dart';

/// The desktop systems this interface adapts to. The Windows behaviour is the
/// reference: macOS differs only where a feature below says so.
enum HostPlatform { windows, macos }

/// Differences between the Windows and macOS builds of the shared interface.
///
/// This is the only place that reads the running system for a feature
/// decision, so that the shared tests can check either behaviour on any host:
/// test/flutter_test_config.dart forces [HostPlatform.windows] before every
/// test file and the macOS-mode tests set [debugOverride] themselves.
abstract final class PlatformFeatures {
  /// Tests force a host; production reads the running system.
  @visibleForTesting
  static HostPlatform? debugOverride;

  static HostPlatform get host =>
      debugOverride ??
      (Platform.isMacOS ? HostPlatform.macos : HostPlatform.windows);

  static bool get isMacOS => host == HostPlatform.macos;
  static bool get isWindows => host == HostPlatform.windows;

  /// The name of the running system as written in the interface texts.
  static String get systemName => isMacOS ? 'macOS' : 'Windows';

  /// The native window, notification-area (menu bar) and notification
  /// channels exist. A host that is neither Windows nor macOS (a developer
  /// running the tests elsewhere) has none of them unless a test forces one.
  static bool get desktopShell =>
      debugOverride != null || Platform.isWindows || Platform.isMacOS;

  /// Signed in-app updates exist only for Windows (/v1/updates/windows/latest).
  /// macOS releases are published on the releases page; the update panel is
  /// hidden and no update request is ever made.
  static bool get inAppUpdates => isWindows;

  /// The diagnostic report API accepts Windows, Android and the browser
  /// extension only. On macOS the complete diagnostic stays local: it can be
  /// collected and exported, never uploaded, and no diagnostics session is
  /// bound to the account.
  static bool get diagnosticReports => isWindows;

  /// Portable ZIP copies, whose engine stops with the window, exist only on
  /// Windows. The macOS network extension always outlives the interface, as
  /// the installed Windows service does.
  static bool get portableDistribution => isWindows;

  /// macOS: the interface itself carries a Disconnect to its end (on-demand
  /// off, message to the network extension, session stop). Quitting in the
  /// middle would leave the tunnel or the kill switch in place, so Quit waits
  /// for a Disconnect in progress. The Windows service finishes an operation
  /// it received without the interface.
  static bool get interfaceDrivesDisconnect => isMacOS;

  /// Another account's VPN runtime released by an administrator (Windows
  /// service only). On macOS any account may disconnect the shared session
  /// ([sharedVpnConfiguration]).
  static bool get administratorRelease => isWindows;

  /// macOS: every account of the Mac sees the same VPN configuration and
  /// session. The one of another account (`ownedByAnotherUser`) is shown, may
  /// be disconnected, and is replaced only when the user asks to connect. The
  /// Windows service keeps the runtime of another user session to itself.
  static bool get sharedVpnConfiguration => isMacOS;

  /// macOS: WireGuard and OpenVPN share one session, which a Disconnect of
  /// either releases with its kill switch. A change of protocol therefore
  /// suspends the running tunnel. The Windows service holds a runtime per
  /// protocol, and hands the prepared protection from one to the other.
  static bool get protocolsShareSession => isMacOS;

  /// macOS: the Keychain keeps the VPN identity of every account that signed
  /// in on this Mac, and an account that comes back finds its device again.
  /// The Windows service replaces the identity of the previous account.
  static bool get identityPerAccount => isMacOS;

  /// WM_QUERYENDSESSION cleanup of portable copies. macOS terminates the
  /// interface at logout and leaves the tunnel to its network extension.
  static bool get sessionEndCleanup => isWindows;

  /// The VPN runs in a macOS network (system) extension that the interface
  /// can uninstall ("fuzevpn/window" uninstallNetworkExtension).
  static bool get networkExtension => isMacOS;

  /// macOS: the user allows the notifications in a system prompt and in
  /// System Settings, and a delivered one stays in Notification Center until
  /// it is replaced or removed.
  static bool get notificationCenter => isMacOS;

  /// macOS: the VPN also stops and starts outside the application (System
  /// Settings, the VPN menu, scutil) and the extension restores a
  /// kill-switch session on demand. The interface honours
  /// `stoppedOutsideApp`, marks its own automatic prepares
  /// (`automaticResume`), re-reads the native state while idle and leaves a
  /// vanished kill-switch session to on-demand for a few monitor ticks
  /// before it reconnects by itself.
  static bool get systemVpnControls => isMacOS;

  /// macOS: the extension moves its engine to the new network by itself
  /// after a change of interface or a wake, so neither is a reason to
  /// rebuild a tunnel that still runs. On Windows a resume always rebuilds
  /// it.
  static bool get tunnelFollowsNetwork => isMacOS;

  /// macOS: behind the kill switch, the extension starts the last connection
  /// again without the interface, after a restart for instance. It must then
  /// know the Stealth access that the interface renewed meanwhile. The
  /// Windows service has no such call.
  static bool get extensionKeepsConnection => isMacOS;

  /// macOS: without the kill switch, a session whose server no longer answers
  /// keeps its routes until it is connected again or disconnected. The Windows
  /// service gives normal access back within seconds.
  static bool get silentTunnelKeepsRoutes => isMacOS;

  /// macOS: after its quick attempts, the automatic reconnection goes on
  /// every few minutes until it succeeds or the user stops it. While the
  /// interface runs, the extension leaves it these long retries, and no
  /// connectivity hint reports the end of an outage beyond the router.
  static bool get endlessReconnect => isMacOS;

  /// macOS: the extension's loopback relay reaches the API while the kill
  /// switch blocks traffic, so a blocked window loads the account and can
  /// run a full connect without releasing the block.
  static bool get apiUnderKillSwitch => isMacOS;

  /// A click on the menu bar icon opens its menu (macOS convention); on
  /// Windows a click on the notification-area icon opens the window.
  static bool get trayClickOpensMenu => isMacOS;

  /// The menu bar icon can be hidden from the settings (macOS only: the
  /// notification area of Windows has its own overflow).
  static bool get trayVisibilitySetting => isMacOS;

  /// Windows shows a notification from the notification-area icon. The macOS
  /// notification center needs no icon: hiding the menu bar icon leaves the
  /// notifications to their own setting.
  static bool get notificationsNeedTrayIcon => isWindows;

  /// Windows trust-store recovery for the API certificate. dart:io evaluates
  /// server trust with the macOS Security framework, which needs no recovery.
  static bool get nativeTlsTrustRecovery => isWindows && desktopShell;

  /// API addresses come from the native, tunnel-aware resolver: the Windows
  /// service, or on macOS the network extension, which answers with its
  /// loopback relay (`127.0.0.1:<port>`) while the kill switch blocks the
  /// application's own traffic.
  static bool get nativeApiResolver => desktopShell;

  /// DNS and WebRTC protections are enforced by the system firewall only on
  /// Windows. On macOS they are route-based (includeAllNetworks, or enforced
  /// routes with split tunneling) and guaranteed only together with the kill
  /// switch.
  static bool get routeBasedLeakProtection => isMacOS;

  /// What the certificates, the key and the ciphers of an OpenVPN profile may
  /// take in the message that carries them to the network extension, which
  /// holds 64 KiB with the private key and the settings of the session. The
  /// Windows service has a limit for each field only.
  static int? get openVpnProfileMessageBytes => isMacOS ? 48 * 1024 : null;

  /// The macOS OpenVPN profile parser accepts at most sixteen cipher names.
  static int? get openVpnMaximumCiphers => isMacOS ? 16 : null;

  /// Windows historically caps a profile readiness wait at ten seconds.
  /// On macOS the server's full delay applies, even across commands.
  static int? get openVpnPendingRetryCapSeconds => isWindows ? 10 : null;

  /// The tunnel uses a network driver (OpenVPN DCO, Wintun). On macOS it uses
  /// the network interface that the system gives the network extension.
  static bool get networkDriver => isWindows;

  /// Keyboard shortcuts use Command on macOS and Control on Windows.
  static bool get commandShortcuts => isMacOS;

  /// The application has a menu bar at the top of the screen. The runner
  /// reports its Settings item ("fuzevpn/window" openSettings), and Dart gives
  /// its titles (setMenuTitles).
  static bool get applicationMenu => isMacOS;

  /// The runner reports whether the window can be seen and the display
  /// options Flutter does not read on macOS ("fuzevpn/window"
  /// windowPresentation).
  static bool get windowPresentation => isMacOS;

  /// The method channel of a native area ("wireguard", "openvpn",
  /// "secure_store", "diagnostics", "tls_trust"). Windows keeps its historical
  /// names; macOS drops the "windows_" prefix. "fuzevpn/window",
  /// "fuzevpn/update" and "fuzevpn/diagnostics_store" are the same on both.
  static String nativeChannel(String area) =>
      isMacOS ? 'com.fuzevpn/$area' : 'com.fuzevpn/windows_$area';

  /// Render-time wording of a translated catalogue text.
  ///
  /// On macOS, the system name replaces "Windows", which every catalogue
  /// keeps verbatim (test/catalog_integrity_test.dart), with the case ending
  /// that Estonian and Finnish attach to it. When the French
  /// [source] key speaks of "ce PC", the computer is a Mac: the "PC" that most
  /// catalogues keep, in the letters of their language, becomes "Mac"
  /// (inflections such as the German "PCs" included), and catalogues that
  /// translated it as "computer" stay true as they are.
  static String adaptWording(String text, {String? source}) {
    if (!isMacOS) return text;
    var adapted = text.replaceAllMapped(
      _windows,
      (match) => switch (match[1]) {
        null => systemName,
        // Finnish: "Windowsin" without its linking vowel.
        'in' => '$systemName:n',
        final ending => '$systemName-$ending',
      },
    );
    if (source != null && source.contains('ce PC')) {
      adapted = adapted
          .replaceAllMapped(
            _personalComputer,
            // Danish: "pc's" is a possessive, which "Mac" writes "Macs".
            (match) => match[1] == null ? 'Mac' : 'Macs',
          )
          // Thai separates a Latin word with spaces, not its own words.
          .replaceAll(_thaiPersonalComputer, ' Mac ');
    }
    return adapted;
  }

  static final _windows = RegExp('Windows([a-z]+)?');

  /// "PC" of most catalogues, "pc" in Danish and Dutch, "ПК" in Russian and
  /// Ukrainian.
  static final _personalComputer = RegExp(
    r"(?<![A-Za-z])(?:PC|pc)('s)?(?=s?(?![A-Za-z]))|(?<!\p{L})ПК(?!\p{L})",
    unicode: true,
  );
  static final _thaiPersonalComputer = RegExp(' ?พีซี ?');
}
