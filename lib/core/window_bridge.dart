// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'platform_features.dart';

enum WindowsConnectivityEvent { networkAvailable, systemResumed }

/// Outcome of [RuntimeReleaseBridge.releaseRuntimeAsAdministrator].
enum RuntimeReleaseStatus {
  /// The service disconnected both protocols and released the other
  /// account's runtime and persistent kill switch.
  released,

  /// The administrator prompt (UAC) was declined.
  cancelled,

  /// The credentials given are not those of an elevated administrator.
  refused,

  /// Not available here (portable copy, or macOS, which never reports
  /// another account's runtime).
  unsupported,

  /// The service is unreachable or untrusted, or another release runs.
  failed,
}

/// Lets an administrator release a VPN runtime (and its persistent kill
/// switch) that another Windows account left engaged on this PC. The
/// service shows a UAC prompt parented to the FuzeVPN window and relaunches
/// the signed interface elevated; only this explicit action releases
/// another account's runtime.
class RuntimeReleaseBridge {
  const RuntimeReleaseBridge();

  // The window channel owns the UAC prompt's parent window; the WireGuard
  // channel is the service contract's other route, used by an interface
  // whose window channel does not route the call.
  static const _windowChannel = MethodChannel('fuzevpn/window');
  static MethodChannel get _wireGuardChannel =>
      MethodChannel(PlatformFeatures.nativeChannel('wireguard'));

  Future<({RuntimeReleaseStatus status, int? windowsError})>
  releaseRuntimeAsAdministrator() async {
    if (!PlatformFeatures.administratorRelease ||
        !PlatformFeatures.desktopShell) {
      return (status: RuntimeReleaseStatus.unsupported, windowsError: null);
    }
    try {
      Object? result;
      try {
        result = await _windowChannel.invokeMethod<Object?>(
          'releaseRuntimeAsAdministrator',
        );
      } on MissingPluginException {
        // Never answered by the window channel: nothing was started there.
        result = await _wireGuardChannel.invokeMethod<Object?>(
          'releaseRuntimeAsAdministrator',
        );
      }
      final map = result is Map ? result : const {};
      final error = map['win32_error'];
      final status = switch (map['status']) {
        'released' => RuntimeReleaseStatus.released,
        'cancelled' => RuntimeReleaseStatus.cancelled,
        'refused' => RuntimeReleaseStatus.refused,
        'unsupported' => RuntimeReleaseStatus.unsupported,
        _ => RuntimeReleaseStatus.failed,
      };
      return (status: status, windowsError: error is int ? error : null);
    } on MissingPluginException {
      // An interface without the native route: nothing was released.
      return (status: RuntimeReleaseStatus.unsupported, windowsError: null);
    } on PlatformException catch (error) {
      final details = error.details;
      final code = details is Map ? details['win32_error'] : null;
      return (
        status: RuntimeReleaseStatus.failed,
        windowsError: code is int ? code : null,
      );
    }
  }
}

/// Outcome of [WindowBridge.uninstallNetworkExtension] (macOS only).
enum NetworkExtensionUninstallStatus {
  /// The VPN configuration and the system extension are gone.
  uninstalled,

  /// The same, but macOS finishes the removal of the extension when the Mac
  /// restarts.
  uninstalledAfterRestart,

  /// Not available on this system (Windows, or no native support).
  unsupported,

  /// The VPN configuration is gone, but macOS kept the extension (the user
  /// may have refused the administrator's authorization).
  extensionKept,

  /// The VPN configuration could not be removed, or not for certain.
  failed,
}

/// The user's answer to macOS about the notifications of FuzeVPN.
enum NotificationPermission { granted, denied, notDetermined }

/// What the macOS runner says of the window and of the display options that
/// Flutter does not read there. Anywhere else, and until the runner answers,
/// the window counts as visible and no option is on.
@immutable
class WindowPresentation {
  const WindowPresentation({
    this.visible = true,
    this.increaseContrast = false,
    this.reduceMotion = false,
  });

  factory WindowPresentation._fromChannel(Object? value) {
    final map = value is Map ? value : const {};
    return WindowPresentation(
      visible: map['visible'] != false,
      increaseContrast: map['increaseContrast'] == true,
      reduceMotion: map['reduceMotion'] == true,
    );
  }

  /// False while nobody can see the window: hidden in the menu bar,
  /// minimized or covered.
  final bool visible;

  /// "Increase contrast" and "Reduce motion" of the accessibility settings.
  final bool increaseContrast;
  final bool reduceMotion;

  @override
  bool operator ==(Object other) =>
      other is WindowPresentation &&
      other.visible == visible &&
      other.increaseContrast == increaseContrast &&
      other.reduceMotion == reduceMotion;

  @override
  int get hashCode => Object.hash(visible, increaseContrast, reduceMotion);
}

class WindowBridge {
  const WindowBridge();

  static const _channel = MethodChannel('fuzevpn/window');

  /// The name a device enrolls under when the native label is unavailable.
  /// A missing native version must not label a new device as an old release;
  /// like the native label, it names the system, never the computer.
  static String get fallbackDeviceName =>
      'FuzeVPN -- ${PlatformFeatures.systemName}';

  static bool get _supported => PlatformFeatures.desktopShell;

  /// Opaque identifier of the physical route, independent of the VPN adapter.
  /// Missing or ambiguous network identity always restarts automatic selection.
  Future<String?> physicalNetworkId() async {
    if (!_supported) return null;
    try {
      return await _channel
          .invokeMethod<String>('physicalNetworkId')
          .timeout(const Duration(seconds: 1));
    } catch (_) {
      return null;
    }
  }

  Future<String> deviceName() async {
    if (!_supported) return fallbackDeviceName;
    try {
      final value = await _channel.invokeMethod<String>('getDeviceName');
      final name = value?.trim();
      return name == null || name.isEmpty ? fallbackDeviceName : name;
    } catch (_) {
      return fallbackDeviceName;
    }
  }

  Future<void> show() async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('show');
    } on PlatformException {
      // The tray remains usable even if the system cannot restore the window.
    } on MissingPluginException {
      // A runner without the window channel shows its window by itself.
    }
  }

  /// Exits after the caller confirms the runtime-specific consequence: an
  /// installed service retains its lifetime, tunnel and kill switch; the
  /// portable engine stops with this window and keeps a kill switch that no
  /// explicit stop released beforehand.
  Future<void> quit() async {
    if (!_supported) return;
    await _channel.invokeMethod<void>('quit');
  }

  /// macOS: hides the window at once and keeps the process until [quit], so
  /// that it finishes the Disconnect in progress; the native side quits by
  /// itself after a minute.
  Future<void> quitAfterDisconnect() async {
    if (!_supported || !PlatformFeatures.interfaceDrivesDisconnect) return;
    await _channel.invokeMethod<void>('quit', {'finishingDisconnect': true});
  }

  Future<bool> isLaunchAtStartupEnabled() async {
    if (!_supported) return false;
    return await _channel.invokeMethod<bool>('isLaunchAtStartupEnabled') ??
        false;
  }

  Future<void> setTrayAvailable(bool available) async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('setTrayAvailable', {
        'available': available,
      });
    } catch (_) {
      if (!available) await show();
    }
  }

  Future<void> setLaunchAtStartup(bool enabled) async {
    if (!_supported) return;
    await _channel.invokeMethod<void>('setLaunchAtStartup', {
      'enabled': enabled,
    });
  }

  Future<void> showNotification({
    required String title,
    required String message,
  }) async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('showNotification', {
        'title': title,
        'message': message,
      });
    } on PlatformException {
      // Notifications are informative and must never affect the VPN state.
    } on MissingPluginException {
      // Same: no native notification support means no notification.
    }
  }

  /// macOS: removes the last notification from Notification Center, once the
  /// state it told is over.
  Future<void> clearNotification() async {
    if (!_supported || !PlatformFeatures.notificationCenter) return;
    try {
      await _channel.invokeMethod<void>('clearNotification');
    } on PlatformException {
      // Notifications are informative, as above.
    } on MissingPluginException {
      // Same.
    }
  }

  /// macOS: whether the user allows notifications, without asking. Null when
  /// it is not known, and on Windows, which has no such permission.
  Future<NotificationPermission?> notificationPermission() async {
    if (!_supported || !PlatformFeatures.notificationCenter) return null;
    try {
      return _notificationPermission(
        await _channel.invokeMethod<String>('notificationAuthorization'),
      );
    } catch (_) {
      return null;
    }
  }

  /// macOS: asks the user to allow notifications, and answers what was
  /// decided. macOS asks once: after a refusal the runner opens the pane of
  /// System Settings that can allow them.
  Future<NotificationPermission?> requestNotificationPermission() async {
    if (!_supported || !PlatformFeatures.notificationCenter) return null;
    try {
      return _notificationPermission(
        await _channel.invokeMethod<String>('requestNotificationAuthorization'),
      );
    } catch (_) {
      return null;
    }
  }

  static NotificationPermission? _notificationPermission(String? value) =>
      switch (value) {
        'granted' => NotificationPermission.granted,
        'denied' => NotificationPermission.denied,
        'not_determined' => NotificationPermission.notDetermined,
        _ => null,
      };

  // The channel has a single native-to-Dart handler: all subscriptions
  // share it, and it is removed once none is registered.
  static Future<void> Function(WindowsConnectivityEvent event)?
  _connectivityHandler;
  static Future<void> Function()? _closeRequestHandler;
  static Future<void> Function()? _sessionEndingHandler;
  static void Function()? _openSettingsHandler;
  static bool _followsPresentation = false;
  static final _presentation = ValueNotifier(const WindowPresentation());

  static void _syncNativeEventHandler() {
    _channel.setMethodCallHandler(
      _connectivityHandler == null &&
              _closeRequestHandler == null &&
              _sessionEndingHandler == null &&
              _openSettingsHandler == null &&
              !_followsPresentation
          ? null
          : _handleNativeEvent,
    );
  }

  static Future<void> _handleNativeEvent(MethodCall call) async {
    switch (call.method) {
      case 'networkAvailable':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.networkAvailable,
        );
      case 'systemResumed':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.systemResumed,
        );
      case 'closeRequested':
        final handler = _closeRequestHandler;
        if (handler == null) return;
        // The confirmation may stay open for a long time: the native call
        // never waits for it, and a failure there never reaches Windows.
        unawaited(Future<void>.sync(handler).catchError((Object _) {}));
      case 'sessionEnding':
        // Answered once the handler has decided: it calls
        // [beginSessionEndCleanup] first when a cleanup must run, and
        // Windows then waits for [endSessionEndCleanup] within a deadline.
        final handler = _sessionEndingHandler;
        if (handler == null) return;
        try {
          await handler();
        } catch (_) {
          // The session ends anyway; the answer only ends the native wait.
        }
      case 'openSettings':
        _openSettingsHandler?.call();
      case 'windowPresentation':
        _present(call.arguments);
    }
  }

  /// Registers what runs when Windows ends the session (sign-out, restart,
  /// shutdown). [handler] must return quickly: it starts its cleanup and
  /// announces it with [beginSessionEndCleanup] before returning.
  void setSessionEndingHandler(Future<void> Function()? handler) {
    // macOS terminates the interface at logout without asking it and leaves
    // the tunnel to the network extension: no cleanup is ever registered.
    if (!_supported || !PlatformFeatures.sessionEndCleanup) return;
    _sessionEndingHandler = handler;
    _syncNativeEventHandler();
  }

  /// Windows keeps the session open, showing [reason], until
  /// [endSessionEndCleanup] or a native deadline.
  Future<void> beginSessionEndCleanup(String reason) async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('beginSessionEndCleanup', {
        'reason': reason,
      });
    } on PlatformException {
      // Without a block reason the cleanup still runs, best effort.
    }
  }

  Future<void> endSessionEndCleanup() async {
    if (!_supported) return;
    try {
      await _channel.invokeMethod<void>('endSessionEndCleanup');
    } on PlatformException {
      // The native deadline ends the wait.
    }
  }

  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {
    if (!_supported) return;
    _connectivityHandler = handler;
    _syncNativeEventHandler();
  }

  void stopConnectivityListener() {
    if (!_supported) return;
    _connectivityHandler = null;
    _syncNativeEventHandler();
  }

  /// Registers what answers a request to close the window that Windows could
  /// not turn into "hide to the notification area" because no icon exists
  /// there. The window then stays open and is the only place left to quit
  /// from: [handler] opens the Quit confirmation. The request itself changes
  /// nothing in the VPN. Passing null removes the registration.
  void setCloseRequestHandler(Future<void> Function()? handler) {
    if (!_supported) return;
    _closeRequestHandler = handler;
    _syncNativeEventHandler();
  }

  /// macOS: the error code of the network extension activation submitted at
  /// launch, once macOS has answered it, or null. Asks for nothing itself.
  Future<String?> networkExtensionError() async {
    if (!_supported || !PlatformFeatures.networkExtension) return null;
    try {
      return await _channel.invokeMethod<String>('networkExtensionError');
    } catch (_) {
      return null;
    }
  }

  /// macOS: registers what the Settings item of the application menu opens.
  /// The runner shows the window itself. Passing null removes the
  /// registration.
  void setOpenSettingsHandler(void Function()? handler) {
    if (!_supported) return;
    _openSettingsHandler = handler;
    _syncNativeEventHandler();
  }

  /// macOS: names the items of the menu bar of the application. The keys of
  /// [titles] are those of the runner (AppLifecycle.swift, MenuTitles).
  Future<void> setMenuTitles(Map<String, String> titles) async {
    if (!_supported || !PlatformFeatures.applicationMenu) return;
    try {
      await _channel.invokeMethod<void>('setMenuTitles', titles);
    } on PlatformException {
      // The menus keep their English titles.
    } on MissingPluginException {
      // Same.
    }
  }

  /// How the window is presented, once [followPresentation] was called.
  static ValueListenable<WindowPresentation> get presentation => _presentation;

  static void _present(Object? value) {
    if (!_followsPresentation) return;
    _presentation.value = WindowPresentation._fromChannel(value);
  }

  /// macOS: keeps [presentation] up to date until [stopFollowingPresentation].
  /// The runner reports the changes once it was asked for the current state.
  Future<void> followPresentation() async {
    if (!_supported || !PlatformFeatures.windowPresentation) return;
    _followsPresentation = true;
    _syncNativeEventHandler();
    try {
      _present(await _channel.invokeMethod<Object?>('windowPresentation'));
    } on PlatformException {
      // The window keeps counting as visible, without any display option.
    } on MissingPluginException {
      // Same.
    }
  }

  void stopFollowingPresentation() {
    if (!_followsPresentation) return;
    _followsPresentation = false;
    _presentation.value = const WindowPresentation();
    _syncNativeEventHandler();
  }

  /// macOS: disables on-demand, removes the FuzeVPN VPN configuration and
  /// asks the system to deactivate the network extension. The caller has
  /// already stopped the VPN explicitly; the extension then never restarts
  /// by itself. Never available on Windows, where the installer owns the
  /// service.
  Future<NetworkExtensionUninstallStatus> uninstallNetworkExtension() async {
    if (!_supported || !PlatformFeatures.networkExtension) {
      return NetworkExtensionUninstallStatus.unsupported;
    }
    try {
      final outcome = await _channel.invokeMethod<String>(
        'uninstallNetworkExtension',
      );
      return outcome == 'restart_required'
          ? NetworkExtensionUninstallStatus.uninstalledAfterRestart
          : NetworkExtensionUninstallStatus.uninstalled;
    } on MissingPluginException {
      return NetworkExtensionUninstallStatus.unsupported;
    } on PlatformException catch (error) {
      return error.code == 'extension_uninstall_failed'
          ? NetworkExtensionUninstallStatus.extensionKept
          : NetworkExtensionUninstallStatus.failed;
    }
  }
}
