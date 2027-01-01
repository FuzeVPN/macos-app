// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/foundation.dart' show listEquals, setEquals;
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

enum PreferenceField {
  theme,
  language,
  protocol,
  launch,
  autoConnect,
  menuBar,
  notifications,
  location,
}

enum _PreferenceReadFailure {
  unavailable,
  corrupt;

  static _PreferenceReadFailure from(Object error) =>
      error is FormatException ||
          error is PlatformException && error.code == 'storage_corrupt'
      ? corrupt
      : unavailable;
}

/// One switch can be tapped again before the previous save completes.
/// Only a successful write advances the value to restore after a refusal.
class _OptimisticSwitch {
  _OptimisticSwitch(this._confirmed, {this.keepForSession = false});

  final bool keepForSession;
  bool _confirmed;
  bool? _requested;
  bool _updated = false;
  int revision = 0;
  Future<void> _tail = Future.value();

  bool get value => _requested ?? _confirmed;
  bool get confirmed => _confirmed;

  void load(bool? saved) {
    // A delayed startup read may supply the fallback for an outstanding
    // edit. It must not replace a more recent successful write or refresh.
    if (!_updated && saved != null) _confirmed = saved;
  }

  void confirm(bool value) {
    _confirmed = value;
    _updated = true;
  }

  Future<void> save(bool value, Future<void> Function(bool) write) {
    final request = ++revision;
    _requested = value;
    final result = _tail.then((_) async {
      try {
        await write(value);
        confirm(value);
        if (request == revision) _requested = null;
      } catch (_) {
        if (request == revision && !keepForSession) _requested = null;
        rethrow;
      }
    });
    // Continue after a refusal, while still reporting it to this caller.
    _tail = result.catchError((_) {});
    return result;
  }
}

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
  bool protocolNeedsReload = false;
  bool killSwitchEnabled = true;
  bool dnsProtectionEnabled = true;
  bool webRtcProtectionEnabled = true;
  bool ipv4OnlyEnabled = false;
  bool automaticReconnectEnabled = true;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  final _launch = _OptimisticSwitch(false);
  final _autoConnect = _OptimisticSwitch(false);
  final _notifications = _OptimisticSwitch(true);
  bool get launchWithWindows => _launch.value;
  set launchWithWindows(bool value) => _launch.confirm(value);
  bool get autoConnectOnLaunch => _autoConnect.value;
  set autoConnectOnLaunch(bool value) => _autoConnect.confirm(value);
  bool get savedAutoConnectOnLaunch => _autoConnect.confirmed;
  bool get windowsNotificationsEnabled => _notifications.value;
  set windowsNotificationsEnabled(bool value) => _notifications.confirm(value);

  /// macOS: the user refused the notifications of FuzeVPN, or turned them
  /// off in System Settings. The choice above is kept, for when they are
  /// allowed again.
  bool notificationsRefused = false;

  /// macOS: whether FuzeVPN keeps its menu bar extra. Without it, closing
  /// the window asks to quit, as when the menu bar refuses the icon.
  final _menuBar = _OptimisticSwitch(true, keepForSession: true);
  bool get menuBarIconVisible => _menuBar.value;
  Set<String> favoriteLocationIds = <String>{};
  List<String> recentLocationIds = <String>[];
  bool _favoritesNeedReload = false;
  bool _recentsNeedReload = false;
  _PreferenceReadFailure? _securityReadFailure;
  bool get securityNeedsReload => _securityReadFailure != null;
  bool get securityCanReset =>
      _securityReadFailure == _PreferenceReadFailure.corrupt;
  String? securitySettingsError;
  String? ipv4OnlySettingsError;
  String? splitTunnelSettingsError;
  _PreferenceReadFailure? _splitTunnelReadFailure;
  bool get splitTunnelNeedsReload => _splitTunnelReadFailure != null;
  bool get splitTunnelCanReset =>
      _splitTunnelReadFailure == _PreferenceReadFailure.corrupt;
  // Keep the most recent result for callers of the old single-write API.
  // Only a change to the corresponding control may replace its warning.
  String? experienceSettingsError;
  final _errors = <PreferenceField, String>{};
  String? preferenceError(PreferenceField field) => _errors[field];
  String? get settingsPageError =>
      _errors.entries
          .where(
            (entry) =>
                entry.key != PreferenceField.location &&
                entry.key != PreferenceField.language,
          )
          .lastOrNull
          ?.value ??
      languageSettingsError;
  String? get languageSettingsError => _errors[PreferenceField.language];
  int _languageRevision = 0;
  final _favoriteErrors = <String, String>{};
  List<String> get locationSettingsErrors => [
    if (_errors[PreferenceField.location] case final error?) error,
    if (_favoriteErrors.values.firstOrNull case final error?) error,
  ];

  /// A connected change persists its choice before stopping the old tunnel.
  void locationChoiceSaved() => _recordResult(PreferenceField.location, null);

  void _recordResult(
    PreferenceField field,
    String? error, {
    String? favoriteId,
  }) {
    experienceSettingsError = error;
    if (favoriteId != null) {
      // Another star can finish saving before the failed star's warning
      // has even reached the screen.
      _favoriteErrors.remove(favoriteId);
      if (error != null) _favoriteErrors[favoriteId] = error;
    } else {
      _errors.remove(field);
      if (error != null) _errors[field] = error;
    }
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

  /// A missing preference means Automatic. A failed read leaves the engine
  /// undecided until a retry or a durable choice in Settings.
  Future<void> retryProtocolRead() async {
    if (!protocolNeedsReload) return;
    final read = await traceOptionalLoad(
      _store.vpnProtocol().then((value) => (value: value)),
      stage: 'preferences_protocol',
    );
    // A settings write or a second read may already have won.
    if (_isDisposed() || !protocolNeedsReload || read == null) return;
    final preference = switch (read.value) {
      null || 'auto' || 'automatic' => VpnProtocolPreference.automatic,
      'wireguard' => VpnProtocolPreference.wireGuard,
      'openvpn' => VpnProtocolPreference.openVpn,
      'amneziawg' => VpnProtocolPreference.amneziaWg,
      'stealth' => VpnProtocolPreference.stealth,
      _ => null,
    };
    if (preference != null) applyProtocolPreference(preference);
  }

  void applyProtocolPreference(VpnProtocolPreference value) {
    protocolNeedsReload = false;
    protocolPreference = value;
    vpnProtocol = preferredProtocol;
  }

  VpnProtocol get preferredProtocol => switch (protocolPreference) {
    VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
    VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
    VpnProtocolPreference.stealth => VpnProtocol.stealth,
    VpnProtocolPreference.automatic ||
    VpnProtocolPreference.wireGuard => VpnProtocol.wireGuard,
  };

  /// Reads every saved preference at startup. Unreadable security settings
  /// keep the secure defaults and say so. Unreadable split tunneling stays off.
  Future<void> load() async {
    // The login item is read by the window channel, independently of the
    // secure store's serial queue. Keep the saved switch as a fallback only.
    final launchAtStartup = traceOptionalLoad(
      _window.isLaunchAtStartupEnabled(),
      stage: 'windows_startup_preference',
    );
    final savedTheme = await traceOptionalLoad(
      _store.themeMode(),
      stage: 'preferences_theme',
    );
    themeMode = switch (savedTheme) {
      'dark' => ThemeMode.dark,
      'system' => ThemeMode.system,
      _ => ThemeMode.light,
    };
    protocolNeedsReload = true;
    await retryProtocolRead();
    final securityClock = Stopwatch()..start();
    traceControllerPhase('startup', 'preferences_security', 'begin');
    try {
      applySecuritySettings(await _store.securitySettings());
      _securityReadFailure = null;
      securitySettingsError = null;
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
      _noteSecurityReadFailure(error);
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
    // An unreadable record disables splitting on the next connection. The
    // provider may still have an independent, already running session.
    try {
      splitTunnel = await _store.splitTunnelSettings();
      _splitTunnelReadFailure = null;
      splitTunnelSettingsError = null;
    } catch (error) {
      splitTunnel = SplitTunnelSettings.disabled;
      _noteSplitTunnelReadFailure(error);
    }
    _launch.load(await launchAtStartup);
    _autoConnect.load(
      await traceOptionalLoad(
        _store.autoConnectOnLaunch().then((value) => value == 'true'),
        stage: 'preferences_auto_connect',
      ),
    );
    _notifications.load(
      await traceOptionalLoad(
        _store.windowsNotifications().then((value) => value != 'false'),
        stage: 'preferences_notifications',
      ),
    );
    unawaited(refreshNotificationPermission());
    await loadMenuBarIcon();
    final favorites = await traceOptionalLoad(
      _store.favoriteLocationIds(),
      stage: 'preferences_favorites',
    );
    _favoritesNeedReload = favorites == null;
    favoriteLocationIds = {...?favorites};
    final recents = await traceOptionalLoad(
      _store.recentLocationIds(),
      stage: 'preferences_recent_locations',
    );
    _recentsNeedReload = recents == null;
    recentLocationIds = [...?recents];
  }

  int _menuBarRead = 0;

  /// macOS: read once more by [load], but first before the menu bar icon is
  /// created: an icon the user hid never appears, not even for a moment. An
  /// unreadable or late answer keeps the icon, the way back to the window.
  Future<void> loadMenuBarIcon() async {
    if (!PlatformFeatures.trayVisibilitySetting) return;
    final read = ++_menuBarRead;
    final saved = await traceOptionalLoad(
      _store
          .menuBarIcon()
          .timeout(const Duration(seconds: 2))
          .then((value) => value != 'false'),
      stage: 'preferences_menu_bar_icon',
    );
    if (read == _menuBarRead) _menuBar.load(saved);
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
    PreferenceField field = PreferenceField.theme,
    String? favoriteId,
  }) async {
    final languagePreference = field == PreferenceField.language;
    final revision = languagePreference ? ++_languageRevision : null;
    if (languagePreference) _errors.remove(field);
    experienceWritesPending++;
    var saved = false;
    final operation = experienceWriteQueue.then((_) async {
      try {
        await write();
        if (_isDisposed()) return;
        commit();
        _recordResult(field, null, favoriteId: favoriteId);
        saved = true;
      } catch (_) {
        if (_isDisposed()) return;
        if (!languagePreference || revision == _languageRevision) {
          _recordResult(field, failureMessage, favoriteId: favoriteId);
        }
      }
      _notify();
    });
    experienceWriteQueue = operation;
    try {
      // Listeners can save another preference synchronously. Reserve this
      // write first so the next one cannot overtake it.
      _notify();
      await operation;
      return saved;
    } finally {
      experienceWritesPending--;
      if (!_isDisposed()) _notify();
    }
  }

  /// macOS can restore a session while the keychain is writing. Its applied
  /// plan is reported independently. A successful write still determines the
  /// next connection, even if a new write would no longer be allowed.
  bool _publishNetworkWrite(bool Function() mayCommit) =>
      !_isDisposed() &&
      (PlatformFeatures.sharedVpnConfiguration || mayCommit());

  void _noteSecurityReadFailure(Object error) {
    _securityReadFailure = _PreferenceReadFailure.from(error);
    securitySettingsError = 'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.';
  }

  /// Check admission when the queued write starts. [onApplied] configures
  /// future commands only after the new preference is durable.
  Future<void> persistSecurity({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? ipv4Only,
    bool? automaticReconnect,
    bool discardCorrupt = false,
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    // Reserve before the queue's first microtask: neither a tray action nor a
    // connection button can capture preferences that are not durable yet.
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      const saveFailure =
          'Les réglages de sécurité n’ont pas pu être enregistrés.';
      try {
        if (!mayStart() || !mayCommit()) return;
        // IPv4 only has its own key. It neither repairs nor replaces the
        // four settings in the shared record.
        if (ipv4Only != null) {
          await _store.saveIpv4Only(ipv4Only);
          if (!_publishNetworkWrite(mayCommit)) return;
          ipv4OnlyEnabled = ipv4Only;
          ipv4OnlySettingsError = null;
          onApplied();
          return;
        }
        var shouldWrite =
            killSwitch != null ||
            dnsProtection != null ||
            webRtcProtection != null ||
            automaticReconnect != null;
        SecuritySettings? recovered;
        if (securityNeedsReload) {
          // Merge a partial edit with the durable choices, never with the
          // fallback. Even a confirmed reset must first retry the read.
          final reset = discardCorrupt && securityCanReset;
          try {
            recovered = await _store.securitySettings();
          } catch (error) {
            if (!mayStart() || !mayCommit()) return;
            _noteSecurityReadFailure(error);
            if (!reset || !securityCanReset) return;
            shouldWrite = true;
          }
          if (!mayStart() || !mayCommit()) return;
        } else if (!shouldWrite) {
          return;
        }
        final current = securityNeedsReload
            ? recovered ?? SecuritySettings.secureDefaults
            : securitySettings;
        var next = SecuritySettings(
          killSwitch: killSwitch ?? current.killSwitch,
          dnsProtection: dnsProtection ?? current.dnsProtection,
          webRtcProtection: webRtcProtection ?? current.webRtcProtection,
          automaticReconnect: automaticReconnect ?? current.automaticReconnect,
        );
        String? error;
        if (shouldWrite) {
          try {
            await _store.saveSecuritySettings(next);
          } catch (_) {
            // A refused edit leaves the last readable choices in effect.
            if (recovered == null) rethrow;
            next = recovered;
            error = saveFailure;
          }
        }
        if (!_publishNetworkWrite(mayCommit)) return;
        applySecuritySettings(next);
        _securityReadFailure = null;
        securitySettingsError = error;
        onApplied();
      } catch (_) {
        if (_isDisposed()) return;
        if (ipv4Only != null) {
          ipv4OnlySettingsError = saveFailure;
        } else {
          securitySettingsError = saveFailure;
        }
      } finally {
        securityWritesPending--;
        if (!_isDisposed()) _notify();
      }
    });
    securityWriteQueue = operation;
    _notify();
    return operation;
  }

  void _noteSplitTunnelReadFailure(Object error) {
    _splitTunnelReadFailure = _PreferenceReadFailure.from(error);
    splitTunnelSettingsError = PlatformFeatures.sharedVpnConfiguration
        ? 'Les réglages du tunnel fractionné enregistrés sont illisibles.'
        : 'Les réglages du tunnel fractionné enregistrés sont illisibles. Il reste désactivé.';
  }

  /// A null value retries a failed read in the same queue as writes. The
  /// disabled fallback must never be edited over a list we could not read.
  Future<void> persistSplitTunnel(
    SplitTunnelSettings? value, {
    bool discardCorrupt = false,
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    final retry = value == null;
    if (retry != splitTunnelNeedsReload) return Future<void>.value();
    final reset = discardCorrupt && splitTunnelCanReset;
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      try {
        if (!mayStart() || !mayCommit()) return;
        if (retry != splitTunnelNeedsReload) return;
        SplitTunnelSettings next;
        if (value == null) {
          // Even a confirmed reset must preserve a record that became
          // readable again, or one the keychain no longer lets us inspect.
          try {
            next = await _store.splitTunnelSettings();
          } catch (error) {
            if (_isDisposed() || !mayStart() || !mayCommit()) return;
            _noteSplitTunnelReadFailure(error);
            if (!reset || !splitTunnelCanReset) return;
            next = SplitTunnelSettings.disabled;
            await _store.saveSplitTunnelSettings(next);
          }
        } else {
          next = value;
          splitTunnelSettingsError = null;
          _notify();
          await _store.saveSplitTunnelSettings(next);
        }
        if (!_publishNetworkWrite(mayCommit)) return;
        splitTunnel = next;
        _splitTunnelReadFailure = null;
        splitTunnelSettingsError = null;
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

  ({
    List<Location> catalogue,
    Set<String> favorites,
    List<String> recents,
    List<Location> ordered,
  })?
  _lastOrder;

  /// Favorites first, then recent locations, then by name.
  List<Location> order(List<Location> locations) {
    // Keep snapshots: input collections may change in place. A caller can
    // also modify its returned list without changing the next result.
    final previous = _lastOrder;
    if (previous != null &&
        listEquals(previous.catalogue, locations) &&
        setEquals(previous.favorites, favoriteLocationIds) &&
        listEquals(previous.recents, recentLocationIds)) {
      return [...previous.ordered];
    }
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
    _lastOrder = (
      catalogue: [...locations],
      favorites: {...favoriteLocationIds},
      recents: [...recentLocationIds],
      ordered: result,
    );
    return [...result];
  }

  Future<void> toggleFavorite(Location location) async {
    // Apply each click to the last durable set. An older failed write must
    // never roll a later successful change back in the directory.
    // The fallback showed an empty star. If the read recovers an existing
    // favorite, that click still meant Add, even if another click was queued.
    final addingToUnreadList = _favoritesNeedReload;
    late final Set<String> next;
    await persistExperience(
      () async {
        if (_favoritesNeedReload) {
          final recovered = await _store.favoriteLocationIds();
          if (_isDisposed()) return;
          favoriteLocationIds = recovered.toSet();
          _favoritesNeedReload = false;
          _notify();
        }
        next = {...favoriteLocationIds};
        if (!next.add(location.id)) {
          if (addingToUnreadList) return;
          next.remove(location.id);
        }
        if (!_isDisposed()) await _store.saveFavoriteLocationIds(next);
      },
      () => favoriteLocationIds = next,
      'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
      field: PreferenceField.location,
      favoriteId: location.id,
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
      if (_recentsNeedReload) {
        final previous = await _store.recentLocationIds();
        // Another connection may already have merged the list. Use every
        // visit since startup in its current order, including concurrent ones.
        if (!_recentsNeedReload || _isDisposed()) return;
        _recentsNeedReload = false;
        recentLocationIds = {
          ...recentLocationIds,
          ...previous,
        }.take(5).toList(growable: false);
        _notify();
      }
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
  int _launchRead = 0;

  Future<bool> setLaunchWithWindows(bool value, {bool removing = false}) async {
    final write = _launch.save(value, _window.setLaunchAtStartup);
    final revision = _launch.revision;
    _recordResult(PreferenceField.launch, null);
    _launchWrites++;
    _notify();
    try {
      await write;
      return revision == _launch.revision;
    } catch (error) {
      if (_isDisposed() || revision != _launch.revision) return false;
      if (removing) {
        // The switch may already have been stale. The caller reports the
        // failure beside the removal result, also in the sign-in dialog.
        var enabled = _launch.confirmed;
        try {
          enabled = await _window.isLaunchAtStartupEnabled();
        } catch (_) {
          // Both calls failed. Keep the last known state with the warning.
        }
        if (!_isDisposed() && revision == _launch.revision) {
          launchWithWindows = enabled;
        }
        return false;
      }
      _recordResult(
        PreferenceField.launch,
        error is PlatformException && error.code == 'startup_approval_required'
            ? launchApprovalRequiredMessage
            : PlatformFeatures.isMacOS
            ? 'Le lancement à l’ouverture de session n’a pas pu être modifié.'
            : 'Le lancement avec Windows n’a pas pu être modifié.',
      );
      _notify();
      return false;
    } finally {
      _launchWrites--;
    }
  }

  /// Reads the login item again: the system settings can turn it on or off
  /// without FuzeVPN.
  Future<void> refreshLaunchWithWindows() async {
    if (_launchWrites > 0) return;
    final read = ++_launchRead;
    final revision = _launch.revision;
    final bool enabled;
    try {
      enabled = await _window.isLaunchAtStartupEnabled();
    } catch (_) {
      return;
    }
    if (_isDisposed() ||
        _launchWrites > 0 ||
        revision != _launch.revision ||
        read != _launchRead) {
      return;
    }
    final approved =
        enabled &&
        _errors[PreferenceField.launch] == launchApprovalRequiredMessage;
    final changed = enabled != launchWithWindows;
    launchWithWindows = enabled;
    if (!changed && !approved) return;
    if (approved) _recordResult(PreferenceField.launch, null);
    _notify();
  }

  /// Returns whether the new value was saved.
  Future<bool> setAutoConnectOnLaunch(bool value) async {
    final write = _autoConnect.save(value, _store.saveAutoConnectOnLaunch);
    final revision = _autoConnect.revision;
    _recordResult(PreferenceField.autoConnect, null);
    _notify();
    try {
      await write;
      return true;
    } catch (_) {
      if (_isDisposed() || revision != _autoConnect.revision) return false;
      _recordResult(
        PreferenceField.autoConnect,
        'La connexion automatique n’a pas pu être enregistrée.',
      );
      _notify();
      return false;
    }
  }

  Future<void> setMenuBarIconVisible(bool value) async {
    if (!PlatformFeatures.trayVisibilitySetting) return;
    final write = _menuBar.save(value, _store.saveMenuBarIcon);
    final revision = _menuBar.revision;
    _recordResult(PreferenceField.menuBar, null);
    _notify();
    try {
      await write;
    } catch (_) {
      if (_isDisposed() || revision != _menuBar.revision) return;
      // The icon follows the switch for this session either way; only the
      // next launch may not remember it.
      _recordResult(
        PreferenceField.menuBar,
        'Ce choix n’a pas pu être enregistré. Il pourrait être perdu au redémarrage. Réessayez.',
      );
      _notify();
    }
  }

  int _permissionRead = 0;
  Future<NotificationPermission?>? _permissionPrompt;

  Future<void> setWindowsNotifications(bool value) async {
    final write = _notifications.save(value, _store.saveWindowsNotifications);
    final choice = _notifications.revision;
    ++_permissionRead;
    // Keep an outstanding system prompt until the new choice is durable.
    // A refused disable can restore a choice that still needs its answer.
    _recordResult(PreferenceField.notifications, null);
    _notify();
    try {
      await write;
    } catch (_) {
      if (_isDisposed() || choice != _notifications.revision) return;
      _recordResult(
        PreferenceField.notifications,
        'La préférence de notification n’a pas pu être enregistrée.',
      );
      // The tap superseded any read started on resume. Check the current
      // permission again without reopening the prompt or delaying the error.
      if (windowsNotificationsEnabled) {
        unawaited(refreshNotificationPermission());
      }
      _notify();
      return;
    }
    if (_isDisposed() || choice != _notifications.revision) return;
    if (!value || !PlatformFeatures.notificationCenter) {
      _permissionPrompt = null;
      return;
    }
    // Retire even a read started during the save. An older prompt may
    // answer after the user has turned notifications off and on again.
    ++_permissionRead;
    final prompt = _permissionPrompt = _window.requestNotificationPermission();
    final permission = await prompt;
    if (identical(_permissionPrompt, prompt)) _permissionPrompt = null;
    if (_isDisposed() || choice != _notifications.revision) return;
    notificationsRefused = permission == NotificationPermission.denied;
    if (notificationsRefused) {
      _recordResult(PreferenceField.notifications, notificationsRefusedMessage);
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
    final read = ++_permissionRead;
    // Returning from the system prompt can resume the window before the
    // answer reaches Dart. Read the resulting settings after that answer.
    if (_permissionPrompt case final prompt?) {
      await prompt;
      if (_isDisposed() || read != _permissionRead) return;
    }
    final permission = await _window.notificationPermission();
    if (_isDisposed() || read != _permissionRead) return;
    final refused = permission == NotificationPermission.denied;
    if (refused == notificationsRefused) return;
    notificationsRefused = refused;
    if (!refused &&
        _errors[PreferenceField.notifications] == notificationsRefusedMessage) {
      _recordResult(PreferenceField.notifications, null);
    }
    _notify();
  }
}
