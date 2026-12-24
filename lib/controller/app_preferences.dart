// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../core/models.dart';
import '../core/openvpn_bridge.dart';
import '../core/platform_features.dart';
import '../core/secure_store.dart';
import '../core/split_tunnel.dart';
import '../core/window_bridge.dart';
import '../core/wireguard_bridge.dart';
import '../l10n/app_localizations.dart';
import 'controller_trace.dart';

/// The user's preferences: appearance and language, protocol, network
/// protections, split tunneling, Windows integration and the favorite and
/// recent locations. Owns their values, their startup load and their
/// serialized, durable writes; [AppController] decides when a change is
/// allowed (for example only while disconnected) and what it triggers.
class AppPreferences {
  AppPreferences({
    required this._store,
    required this._window,
    required this._notify,
    required this._isDisposed,
  });

  final SecureStore _store;
  final WindowBridge _window;
  final void Function() _notify;
  final bool Function() _isDisposed;

  ThemeMode themeMode = ThemeMode.light;
  AppLanguage language = AppLanguage.system;
  VpnProtocolPreference protocolPreference = VpnProtocolPreference.automatic;
  VpnProtocol vpnProtocol = VpnProtocol.wireGuard;
  bool killSwitchEnabled = true;
  bool dnsProtectionEnabled = true;
  bool webRtcProtectionEnabled = true;
  bool ipv4OnlyEnabled = false;
  bool automaticReconnectEnabled = true;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  bool launchWithWindows = false;
  bool autoConnectOnLaunch = false;
  bool windowsNotificationsEnabled = true;

  /// macOS: the user refused the notifications of FuzeVPN, or turned them
  /// off in System Settings. The choice above is kept, for when they are
  /// allowed again.
  bool notificationsRefused = false;

  /// macOS: whether FuzeVPN keeps its menu bar extra. Without it, closing
  /// the window asks to quit, as when the menu bar refuses the icon.
  bool menuBarIconVisible = true;
  Set<String> favoriteLocationIds = <String>{};
  List<String> recentLocationIds = <String>[];
  String? securitySettingsError;
  String? ipv4OnlySettingsError;
  String? splitTunnelSettingsError;
  String? settingsPageError;
  String? locationSettingsError;
  String? get experienceSettingsError =>
      locationSettingsError ?? settingsPageError;
  set experienceSettingsError(String? value) {
    settingsPageError = value;
    locationSettingsError = null;
  }

  /// Writes reserved and not yet durable: no connection starts meanwhile.
  int experienceWritesPending = 0;
  int securityWritesPending = 0;

  /// Each family of preferences is written strictly in order.
  Future<void> experienceWriteQueue = Future.value();
  Future<void> securityWriteQueue = Future.value();

  SecuritySettings get securitySettings => SecuritySettings(
    killSwitch: killSwitchEnabled,
    dnsProtection: dnsProtectionEnabled,
    webRtcProtection: webRtcProtectionEnabled,
    automaticReconnect: automaticReconnectEnabled,
  );

  void applySecuritySettings(SecuritySettings value) {
    killSwitchEnabled = value.killSwitch;
    dnsProtectionEnabled = value.dnsProtection;
    webRtcProtectionEnabled = value.webRtcProtection;
    automaticReconnectEnabled = value.automaticReconnect;
  }

  /// Gives both engines the protections and split tunnel of the next
  /// connection.
  void configureNative(WireGuardBridge wireguard, OpenVpnBridge openVpn) {
    wireguard.configureNetworkProtection(
      killSwitch: killSwitchEnabled,
      dnsProtection: dnsProtectionEnabled,
      webRtcProtection: webRtcProtectionEnabled,
      ipv4Only: ipv4OnlyEnabled,
    );
    openVpn.configureNetworkProtection(
      killSwitch: killSwitchEnabled,
      dnsProtection: dnsProtectionEnabled,
      webRtcProtection: webRtcProtectionEnabled,
      ipv4Only: ipv4OnlyEnabled,
    );
    wireguard.configureSplitTunnel(splitTunnel);
    openVpn.configureSplitTunnel(splitTunnel);
  }

  /// Reads every saved preference at startup. An unreadable value keeps its
  /// default; unreadable security settings keep the secure defaults and
  /// say so, and unreadable split-tunnel settings leave it off.
  Future<void> load() async {
    final savedTheme = await traceOptionalLoad(
      _store.themeMode(),
      stage: 'preferences_theme',
    );
    themeMode = switch (savedTheme) {
      'dark' => ThemeMode.dark,
      'system' => ThemeMode.system,
      _ => ThemeMode.light,
    };
    final savedProtocol = await traceOptionalLoad(
      _store.vpnProtocol(),
      stage: 'preferences_protocol',
    );
    protocolPreference = switch (savedProtocol) {
      'auto' => VpnProtocolPreference.automatic,
      'wireguard' => VpnProtocolPreference.wireGuard,
      'openvpn' => VpnProtocolPreference.openVpn,
      'amneziawg' => VpnProtocolPreference.amneziaWg,
      'stealth' => VpnProtocolPreference.stealth,
      _ => VpnProtocolPreference.automatic,
    };
    vpnProtocol = switch (protocolPreference) {
      VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
      VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
      VpnProtocolPreference.stealth => VpnProtocol.stealth,
      VpnProtocolPreference.automatic ||
      VpnProtocolPreference.wireGuard => VpnProtocol.wireGuard,
    };
    final securityClock = Stopwatch()..start();
    traceControllerPhase('startup', 'preferences_security', 'begin');
    try {
      applySecuritySettings(await _store.securitySettings());
      traceControllerPhase(
        'startup',
        'preferences_security',
        'completed',
        durationMs: securityClock.elapsedMilliseconds,
      );
    } catch (error) {
      traceControllerFailure(
        'startup',
        'preferences_security',
        error,
        durationMs: securityClock.elapsedMilliseconds,
      );
      applySecuritySettings(SecuritySettings.secureDefaults);
      traceControllerPhase(
        'startup',
        'preferences_security',
        'fallback',
        code: 'secure_defaults',
      );
      securitySettingsError = 'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.';
    }
    try {
      ipv4OnlyEnabled = await _store.ipv4Only();
    } catch (error) {
      traceControllerFailure('startup', 'preferences_ipv4_only', error);
      if (error is FormatException ||
          error is PlatformException && error.code.startsWith('storage_')) {
        ipv4OnlyEnabled = true;
        ipv4OnlySettingsError = 'Réglage IPv4 illisible.';
      }
    }
    // Split tunneling fails safe: any unreadable record leaves it off, so
    // every destination keeps using the VPN.
    try {
      splitTunnel = await _store.splitTunnelSettings();
    } catch (error) {
      splitTunnel = SplitTunnelSettings.disabled;
      if (error is FormatException) {
        splitTunnelSettingsError = 'Les réglages du tunnel fractionné enregistrés sont illisibles. Il reste désactivé.';
      }
    }
    launchWithWindows =
        await traceOptionalLoad<bool>(
          _window.isLaunchAtStartupEnabled(),
          stage: 'windows_startup_preference',
        ) ??
        false;
    autoConnectOnLaunch =
        await traceOptionalLoad<String?>(
          _store.autoConnectOnLaunch(),
          stage: 'preferences_auto_connect',
        ) ==
        'true';
    windowsNotificationsEnabled =
        await traceOptionalLoad<String?>(
          _store.windowsNotifications(),
          stage: 'preferences_notifications',
        ) !=
        'false';
    unawaited(refreshNotificationPermission());
    await loadMenuBarIcon();
    favoriteLocationIds = {
      ...?await traceOptionalLoad<List<String>>(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
      ),
    };
    recentLocationIds = [
      ...?await traceOptionalLoad<List<String>>(
        _store.recentLocationIds(),
        stage: 'preferences_recent_locations',
      ),
    ];
  }

  /// macOS: read once more by [load], but first before the menu bar icon is
  /// created: an icon the user hid never appears, not even for a moment. An
  /// unreadable or late answer keeps the icon, the way back to the window.
  Future<void> loadMenuBarIcon() async {
    if (!PlatformFeatures.trayVisibilitySetting) return;
    menuBarIconVisible =
        await traceOptionalLoad<String?>(
          _store.menuBarIcon().timeout(const Duration(seconds: 2)),
          stage: 'preferences_menu_bar_icon',
        ) !=
        'false';
  }

  /// The interface language, read once the connectivity listener runs.
  Future<void> loadLanguage() async {
    language = AppLanguageLocale.fromStorage(
      await traceOptionalLoad<String?>(
        _store.appLanguage(),
        stage: 'preferences_language',
      ),
    );
  }

  /// Writes one appearance or selection preference after those already
  /// queued; [commit] applies it only once it is durable.
  Future<bool> persistExperience(
    Future<void> Function() write,
    void Function() commit,
    String failureMessage, {
    bool locationPreference = false,
  }) async {
    experienceWritesPending++;
    _notify();
    var saved = false;
    final operation = experienceWriteQueue.then((_) async {
      try {
        await write();
        if (_isDisposed()) return;
        commit();
        experienceSettingsError = null;
        saved = true;
      } catch (_) {
        if (_isDisposed()) return;
        if (locationPreference) {
          locationSettingsError = failureMessage;
        } else {
          experienceSettingsError = failureMessage;
        }
      }
      _notify();
    });
    experienceWriteQueue = operation;
    try {
      await operation;
      return saved;
    } finally {
      experienceWritesPending--;
      if (!_isDisposed()) _notify();
    }
  }

  /// Saves a change of the network protections after the writes already
  /// queued. [mayStart] is checked when the write starts and [mayCommit]
  /// before and after it; [onApplied] runs once the new values are applied.
  Future<void> persistSecurity({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? ipv4Only,
    bool? automaticReconnect,
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    // Reserve before the queue's first microtask: neither a tray action nor a
    // connection button can capture preferences that are not durable yet.
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      try {
        if (!mayStart() || !mayCommit()) return;
        final current = securitySettings;
        final next = SecuritySettings(
          killSwitch: killSwitch ?? current.killSwitch,
          dnsProtection: dnsProtection ?? current.dnsProtection,
          webRtcProtection: webRtcProtection ?? current.webRtcProtection,
          automaticReconnect: automaticReconnect ?? current.automaticReconnect,
        );
        securitySettingsError = null;
        _notify();
        if (ipv4Only != null) {
          await _store.saveIpv4Only(ipv4Only);
        } else {
          await _store.saveSecuritySettings(next);
        }
        if (_isDisposed() || !mayCommit()) return;
        applySecuritySettings(next);
        if (ipv4Only != null) {
          ipv4OnlyEnabled = ipv4Only;
          ipv4OnlySettingsError = null;
        }
        onApplied();
      } catch (_) {
        if (_isDisposed()) return;
        securitySettingsError =
            'Les réglages de sécurité n’ont pas pu être enregistrés.';
      } finally {
        securityWritesPending--;
        if (!_isDisposed()) _notify();
      }
    });
    securityWriteQueue = operation;
    _notify();
    return operation;
  }

  /// Saves the split-tunnel preferences in the security queue: a connection
  /// never starts with split preferences that are not durable yet.
  Future<void> persistSplitTunnel(
    SplitTunnelSettings value, {
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      try {
        if (!mayStart() || !mayCommit()) return;
        splitTunnelSettingsError = null;
        _notify();
        await _store.saveSplitTunnelSettings(value);
        if (_isDisposed() || !mayCommit()) return;
        splitTunnel = value;
        onApplied();
      } catch (_) {
        if (_isDisposed()) return;
        splitTunnelSettingsError =
            'Le tunnel fractionné n’a pas pu être enregistré.';
      } finally {
        securityWritesPending--;
        if (!_isDisposed()) _notify();
      }
    });
    securityWriteQueue = operation;
    _notify();
    return operation;
  }

  bool isFavorite(Location location) =>
      favoriteLocationIds.contains(location.id);

  bool isRecent(Location location) => recentLocationIds.contains(location.id);

  /// Favorites first, then recent locations, then by name.
  List<Location> order(List<Location> locations) {
    final result = [...locations];
    result.sort((first, second) {
      final firstFavorite = favoriteLocationIds.contains(first.id);
      final secondFavorite = favoriteLocationIds.contains(second.id);
      if (firstFavorite != secondFavorite) return firstFavorite ? -1 : 1;
      final firstRecent = recentLocationIds.indexOf(first.id);
      final secondRecent = recentLocationIds.indexOf(second.id);
      if (firstRecent != secondRecent) {
        if (firstRecent < 0) return 1;
        if (secondRecent < 0) return -1;
        return firstRecent.compareTo(secondRecent);
      }
      return first.displayName.compareTo(second.displayName);
    });
    return result;
  }

  Future<void> toggleFavorite(Location location) async {
    // Apply each click to the last durable set. An older failed write must
    // never roll a later successful change back in the directory.
    late final Set<String> next;
    await persistExperience(
      () {
        next = {...favoriteLocationIds};
        if (!next.add(location.id)) next.remove(location.id);
        return _store.saveFavoriteLocationIds(next);
      },
      () => favoriteLocationIds = next,
      'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
      locationPreference: true,
    );
  }

  /// Keeps the five most recent locations, best effort.
  void recordRecent(String? locationId) {
    if (locationId == null || locationId.isEmpty) return;
    recentLocationIds = [
      locationId,
      ...recentLocationIds.where((item) => item != locationId),
    ].take(5).toList(growable: false);
    unawaited(_saveRecent());
  }

  Future<void> _saveRecent() async {
    try {
      await _store.saveRecentLocationIds(recentLocationIds);
    } catch (_) {
      // Recent locations are a convenience: an unsaved list stays in memory.
    }
  }

  /// macOS: the login item exists, but only the user can allow it, in the
  /// pane of System Settings that the runner has just opened.
  static const launchApprovalRequiredMessage =
      'Autorisez FuzeVPN à s’ouvrir automatiquement dans Réglages Système > Général > Ouverture et extensions.';

  int _launchWrites = 0;

  Future<void> setLaunchWithWindows(bool value) async {
    final previous = launchWithWindows;
    launchWithWindows = value;
    experienceSettingsError = null;
    _launchWrites++;
    _notify();
    try {
      await _window.setLaunchAtStartup(value);
    } catch (error) {
      launchWithWindows = previous;
      experienceSettingsError =
          error is PlatformException &&
              error.code == 'startup_approval_required'
          ? launchApprovalRequiredMessage
          : PlatformFeatures.isMacOS
          ? 'Le lancement à l’ouverture de session n’a pas pu être modifié.'
          : 'Le lancement avec Windows n’a pas pu être modifié.';
      _notify();
    } finally {
      _launchWrites--;
    }
  }

  /// Reads the login item again: the system settings can turn it on or off
  /// without FuzeVPN.
  Future<void> refreshLaunchWithWindows() async {
    if (_launchWrites > 0) return;
    final bool enabled;
    try {
      enabled = await _window.isLaunchAtStartupEnabled();
    } catch (_) {
      return;
    }
    if (_isDisposed() || _launchWrites > 0) return;
    final approved =
        enabled && experienceSettingsError == launchApprovalRequiredMessage;
    if (enabled == launchWithWindows && !approved) return;
    launchWithWindows = enabled;
    if (approved) experienceSettingsError = null;
    _notify();
  }

  /// Returns whether the new value was saved.
  Future<bool> setAutoConnectOnLaunch(bool value) async {
    final previous = autoConnectOnLaunch;
    autoConnectOnLaunch = value;
    experienceSettingsError = null;
    _notify();
    try {
      await _store.saveAutoConnectOnLaunch(value);
      return true;
    } catch (_) {
      autoConnectOnLaunch = previous;
      experienceSettingsError =
          'La connexion automatique n’a pas pu être enregistrée.';
      _notify();
      return false;
    }
  }

  Future<void> setMenuBarIconVisible(bool value) async {
    if (!PlatformFeatures.trayVisibilitySetting) return;
    menuBarIconVisible = value;
    experienceSettingsError = null;
    _notify();
    try {
      await _store.saveMenuBarIcon(value);
    } catch (_) {
      // The icon follows the switch for this session either way; only the
      // next launch may not remember it.
      experienceSettingsError = 'Ce choix n’a pas pu être enregistré. Il pourrait être perdu au redémarrage. Réessayez.';
      _notify();
    }
  }

  Future<void> setWindowsNotifications(bool value) async {
    final previous = windowsNotificationsEnabled;
    windowsNotificationsEnabled = value;
    experienceSettingsError = null;
    _notify();
    try {
      await _store.saveWindowsNotifications(value);
    } catch (_) {
      windowsNotificationsEnabled = previous;
      experienceSettingsError =
          'La préférence de notification n’a pas pu être enregistrée.';
      _notify();
      return;
    }
    if (!value || !PlatformFeatures.notificationCenter) return;
    final permission = await _window.requestNotificationPermission();
    // Turned off again while macOS was asking.
    if (_isDisposed() || !windowsNotificationsEnabled) return;
    notificationsRefused = permission == NotificationPermission.denied;
    if (notificationsRefused) {
      experienceSettingsError = notificationsRefusedMessage;
    }
    _notify();
  }

  /// macOS: only System Settings can allow the notifications again.
  static const notificationsRefusedMessage =
      'Autorisez les notifications de FuzeVPN dans Réglages Système > Notifications.';

  /// macOS: reads the permission again: System Settings can change it without
  /// FuzeVPN.
  Future<void> refreshNotificationPermission() async {
    if (!PlatformFeatures.notificationCenter) return;
    final permission = await _window.notificationPermission();
    if (_isDisposed()) return;
    final refused = permission == NotificationPermission.denied;
    if (refused == notificationsRefused) return;
    notificationsRefused = refused;
    if (!refused && experienceSettingsError == notificationsRefusedMessage) {
      experienceSettingsError = null;
    }
    _notify();
  }
}
