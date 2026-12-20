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

  /// Another account's VPN runtime released by an administrator (Windows
  /// service only). macOS never reports another owner.
  static bool get administratorRelease => isWindows;

  /// WM_QUERYENDSESSION cleanup of portable copies. macOS terminates the
  /// interface at logout and leaves the tunnel to its network extension.
  static bool get sessionEndCleanup => isWindows;

  /// The VPN runs in a macOS network (system) extension that the interface
  /// can uninstall ("fuzevpn/window" uninstallNetworkExtension).
  static bool get networkExtension => isMacOS;

  /// macOS: the VPN also stops and starts outside the application (System
  /// Settings, the VPN menu, scutil) and the extension restores a
  /// kill-switch session on demand. The interface honours
  /// `stoppedOutsideApp`, marks its own automatic prepares
  /// (`automaticResume`), re-reads the native state while idle and leaves a
  /// vanished kill-switch session to on-demand for a few monitor ticks
  /// before it reconnects by itself.
  static bool get systemVpnControls => isMacOS;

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

  /// Keyboard shortcuts use Command on macOS and Control on Windows.
  static bool get commandShortcuts => isMacOS;

  /// The method channel of a native area ("wireguard", "openvpn",
  /// "secure_store", "diagnostics", "tls_trust"). Windows keeps its historical
  /// names; macOS drops the "windows_" prefix. "fuzevpn/window",
  /// "fuzevpn/update" and "fuzevpn/diagnostics_store" are the same on both.
  static String nativeChannel(String area) =>
      isMacOS ? 'com.fuzevpn/$area' : 'com.fuzevpn/windows_$area';

  /// Render-time wording of a translated catalogue text.
  ///
  /// On macOS, the system name replaces "Windows", which every catalogue
  /// keeps verbatim (test/catalog_integrity_test.dart). When the French
  /// [source] key speaks of "ce PC", the computer is a Mac: the Latin "PC"
  /// that most catalogues keep becomes "Mac" (inflections such as the German
  /// "PCs" included), and catalogues that translated it as "computer" stay
  /// true as they are.
  static String adaptWording(String text, {String? source}) {
    if (!isMacOS) return text;
    var adapted = text.replaceAll('Windows', systemName);
    if (source != null && source.contains('ce PC')) {
      adapted = adapted.replaceAll(_personalComputer, 'Mac');
    }
    return adapted;
  }

  static final _personalComputer = RegExp(r'(?<![A-Za-z])PC(?=s?(?![A-Za-z]))');
}
