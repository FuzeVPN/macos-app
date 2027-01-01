// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'package:tray_manager/tray_manager.dart' as tray;

import '../app_controller.dart';
import '../l10n/app_localizations.dart';
import '../l10n/location_names.dart';
import 'models.dart';
import 'native_tunnel_errors.dart'
    show connectionCancelledBlockedMessage, otherAccountSessionMessage;
import 'platform_features.dart';
import 'vpn_notification_policy.dart';
import 'window_bridge.dart';

/// What the menu's connection item does, as decided when that menu was built.
enum _ConnectionItemIntent { connect, stop, retryVerification, verifyAccount }

// AppKit replaces every menu item, including one the user is pointing at.
// Compare the visible menu and its action before allocating new item IDs.
typedef _TrayMenuState = ({
  int generation,
  AppLanguage language,
  String status,
  _ConnectionItemIntent intent,
  String connectionLabel,
  bool disabled,
  bool offersForcedStop,
});

// Compare the facts in a connection notice independently of the language
// and the generation of an otherwise identical set of routes.
typedef _ConnectionNotice = ({String message, LocationName? location});

// Only notices that make a claim about a current state need to be retired
// when an observation changes it without announcing a new event.
enum _NoticeKind {
  connected,
  blocked,
  partial,
  stopFailed,
  sessionExpiry,
  other,
}

class TrayController with tray.TrayListener, WidgetsBindingObserver {
  TrayController(
    this._controller, {
    WindowBridge? window,
    this._onQuitRequested,
  }) : _window = window ?? const WindowBridge();

  final AppController _controller;
  final WindowBridge _window;
  final Future<void> Function()? _onQuitRequested;
  bool _isReady = false;
  bool _listening = false;
  int _generation = 0;
  Future<void> _menuRefreshQueue = Future<void>.value();
  VpnStatus _previousStatus = VpnStatus.disconnected;
  // A real resume began while reading the startup state. Remember it until
  // initialization finishes, even if the command has already settled.
  VpnStatus? _startupAttempt;
  // A stop on purpose was observed and the state has not settled since.
  bool _intentionalStop = false;
  // Whether the controller had an account profile at its last notification.
  bool _hadProfile = false;
  // The end of the account session under a running VPN was notified.
  bool _expiredSessionNotified = false;
  // macOS replaces even a notification awaiting permission. Keep the
  // connection facts only while that notice is the last one requested.
  ({_NoticeKind kind, _ConnectionNotice? connected})? _lastNotification;
  // The badge the plugin last accepted; null to send it again.
  TrayIconBadge? _appliedBadge;
  _TrayMenuState? _appliedMenu;
  // The intent of the connection item in the menu Windows currently holds.
  // A click acts on it, never on a toggle evaluated at click time: a menu
  // that went stale can then neither start nor stop the VPN the wrong way.
  _ConnectionItemIntent _connectionItemIntent = _ConnectionItemIntent.connect;
  // macOS: the menu bar extra the user chose to hide (or to show again) and
  // has not been applied yet.
  bool _menuBarHidden = false;
  Future<void> _menuBarVisibility = Future<void>.value();

  /// The menu bar extra's template image (macOS), an asset key: the macOS
  /// plugin reads the image from the Flutter asset bundle.
  static const macOSIconAsset =
      'assets/branding/tray/fuzevpn_tray_template.png';

  Future<void> initialize() async {
    if (!PlatformFeatures.desktopShell) return;
    dispose();
    final generation = _generation;
    _appliedBadge = null;
    _listening = true;
    WidgetsBinding.instance.addObserver(this);
    tray.trayManager.addListener(this);
    _controller.addListener(_onControllerChanged);
    _previousStatus = _controller.vpnStatus;
    _startupAttempt = null;
    _intentionalStop = false;
    _hadProfile = _controller.profile != null;
    _menuBarHidden = _menuBarIconHiddenByUser;
    if (_menuBarHidden) {
      // Closing the window then asks to quit (WindowBridge.setTrayAvailable).
      await _window.setTrayAvailable(false);
      return;
    }
    await _showIcon(generation);
  }

  bool get _menuBarIconHiddenByUser =>
      PlatformFeatures.trayVisibilitySetting && !_controller.menuBarIconVisible;

  Future<void> _showIcon(int generation) async {
    try {
      await _setIcon();
      if (generation != _generation) return;
      // On macOS the first refresh sets the full VoiceOver label directly.
      if (!PlatformFeatures.isMacOS) {
        await tray.trayManager.setToolTip('FuzeVPN');
        if (generation != _generation) return;
      }
      _isReady = true;
      await _refreshMenu();
      if (generation != _generation || !_isReady) return;
      await _window.setTrayAvailable(true);
    } catch (_) {
      // A missing notification-area icon must never prevent the VPN app from
      // starting. No account or tunnel data is logged here.
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  Future<void> _setIcon() => PlatformFeatures.isMacOS
      // A template image follows the light or dark menu bar by itself.
      ? tray.trayManager.setIcon(macOSIconAsset, isTemplate: true)
      : tray.trayManager.setIcon(_iconPath());

  /// macOS: applies the menu bar icon preference once it changes, one
  /// change at a time.
  void _syncMenuBarVisibility() {
    if (!_listening) return;
    final hidden = _menuBarIconHiddenByUser;
    if (hidden == _menuBarHidden) return;
    _menuBarHidden = hidden;
    _menuBarVisibility = _menuBarVisibility
        .then((_) => _applyMenuBarVisibility(hidden))
        .then<void>((_) {}, onError: (Object _, StackTrace _) {});
  }

  Future<void> _applyMenuBarVisibility(bool hidden) async {
    if (!_listening || _menuBarHidden != hidden) return;
    _appliedBadge = null;
    if (!hidden) {
      await _showIcon(++_generation);
      return;
    }
    _generation++;
    _isReady = false;
    try {
      await tray.trayManager.destroy();
    } catch (_) {
      // The window is made reachable below either way.
    }
    await _window.setTrayAvailable(false);
  }

  void dispose() {
    _generation++;
    _isReady = false;
    if (!_listening) return;
    _listening = false;
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onControllerChanged);
    tray.trayManager.removeListener(this);
  }

  String _iconPath() =>
      '${File(Platform.resolvedExecutable).parent.path}${Platform.pathSeparator}fuzevpn_tray.ico';

  void _onControllerChanged() {
    _syncMenuBarVisibility();
    _notifyForImportantStatusChange();
    unawaited(_refreshMenuSafely());
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) {
      unawaited(_refreshMenuSafely());
    }
  }

  Future<void> _refreshMenuSafely() async {
    final generation = _generation;
    try {
      await _refreshMenu();
    } catch (_) {
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  /// The VPN outlives the account session, and the window may be closed.
  void _notifyForExpiredSession() {
    if (_expiredSessionNotified || !_controller.accountSessionExpired) return;
    _expiredSessionNotified = true;
    if (!_controller.windowsNotificationsEnabled) return;
    _lastNotification = (kind: _NoticeKind.sessionExpiry, connected: null);
    final strings = AppStrings.forLanguage(_controller.language.resolved);
    unawaited(
      _window.showNotification(
        title: strings.text('Session expirée'),
        message: strings.text(
          'Votre session a expiré. Connectez-vous de nouveau.',
        ),
      ),
    );
  }

  _ConnectionNotice get _connectionNotice {
    if (_controller.usesAnotherAccountsVpn) {
      return (message: otherAccountSessionMessage, location: null);
    }
    if (_controller.tunnelScopeUnknown) {
      return (message: 'Portée de la protection inconnue', location: null);
    }
    if (_controller.tunnelHasExceptions) {
      return (message: _controller.partialTunnelDescription, location: null);
    }
    final location = _controller.tunnelLocationId == null
        ? null
        : _controller.tunnelLocation;
    return (
      message: location == null
          ? 'Votre connexion VPN est maintenant protégée.'
          : 'Connexion établie sur {location}.',
      location: location == null
          ? null
          : _controller.locationNames.name(location),
    );
  }

  bool _noticeIsStale(VpnStatus current) {
    final last = _lastNotification;
    if (last == null) return false;
    if (!_controller.windowsNotificationsEnabled) return true;
    if (last.kind == _NoticeKind.sessionExpiry) {
      return _controller.profile != null;
    }
    if (!PlatformFeatures.notificationCenter) return false;
    return switch (last.kind) {
      _NoticeKind.connected =>
        current == VpnStatus.connected &&
            (_controller.runtimeVerificationPending ||
                last.connected != _connectionNotice),
      // The extension can lose or change its standby routes without a
      // Disconnect. A reconnect in progress alone says nothing about them.
      _NoticeKind.blocked || _NoticeKind.partial =>
        _controller.runtimeVerificationPending ||
            switch (current) {
              VpnStatus.disconnected || VpnStatus.connected => true,
              VpnStatus.blocked => last.kind != _NoticeKind.blocked,
              VpnStatus.error =>
                last.kind != _NoticeKind.partial ||
                    !_controller.retainedProtectionIsPartial,
              _ => false,
            },
      _NoticeKind.stopFailed => current == VpnStatus.disconnected,
      _ => false,
    };
  }

  void _notifyForImportantStatusChange() {
    final previous = _previousStatus;
    final current = _controller.vpnStatus;
    _previousStatus = current;
    // A stop on purpose may change the state without any notification while
    // its flag is set (a sign-out clears its flag before its last
    // notification): it is remembered until the state settles.
    //
    // A missing profile alone is not a stop on purpose: automatic
    // reconnection deliberately runs without one while a protection is
    // retained (a saved session not verified yet), and its failures must be
    // reported. An expired session under a running tunnel also leaves the
    // VPN alone. Its next interruption must still be reported.
    final hasProfile = _controller.profile != null;
    final profileLost = _hadProfile && !hasProfile;
    _hadProfile = hasProfile;
    // So is a stop made outside the application (macOS: System Settings,
    // the VPN menu, scutil), which the controller settles as a Disconnect.
    final stoppingOnPurpose =
        _controller.isStoppingVpn ||
        _controller.isSigningOut ||
        _controller.isInstallingUpdate ||
        _controller.isRevokingCurrentDevice ||
        _controller.stoppedOutsideApp ||
        (profileLost && !_controller.accountSessionExpired);
    if (stoppingOnPurpose) _intentionalStop = true;
    final intentional = _intentionalStop;
    if (!stoppingOnPurpose && current != VpnStatus.disconnecting) {
      _intentionalStop = false;
    }
    final startupAttempt = _startupAttempt;
    final needsAttention =
        current == VpnStatus.blocked || current == VpnStatus.error;
    if (!_controller.isInitialized) {
      if (intentional ||
          !_controller.windowsNotificationsEnabled ||
          _controller.runtimeVerificationPending) {
        _startupAttempt = null;
      } else if (_controller.isConnectionCommandRunning &&
          (current == VpnStatus.preparing || current == VpnStatus.connecting)) {
        _startupAttempt = current;
      } else if (!needsAttention) {
        _startupAttempt = null;
      }
      return;
    }
    _startupAttempt = null;
    if (hasProfile) _expiredSessionNotified = false;
    // Retire outdated claims even if the status did not change.
    if (_noticeIsStale(current) ||
        vpnNotificationIsOver(
          previous: previous,
          current: current,
          intentional: intentional,
        )) {
      _lastNotification = null;
      unawaited(_window.clearNotification());
    }
    if (PlatformFeatures.notificationsNeedTrayIcon && !_isReady) return;
    if (_controller.runtimeVerificationPending) return;
    _notifyForExpiredSession();
    final event = vpnNotificationEventFor(
      previous: needsAttention && !intentional
          ? startupAttempt ?? previous
          : previous,
      current: current,
      initialized: _controller.isInitialized,
      enabled: _controller.windowsNotificationsEnabled,
      intentional: intentional,
      cancelled: _controller.connectCancelledWhileBlocked,
    );
    if (event == null) return;
    // The failure that these attempts follow was notified already.
    if (_controller.isSlowReconnectAttempt &&
        (event == VpnNotificationEvent.failedWhileBlocked ||
            event == VpnNotificationEvent.cancelledWhileBlocked ||
            event == VpnNotificationEvent.importantError)) {
      return;
    }
    final strings = AppStrings.forLanguage(_controller.language.resolved);
    if (event == VpnNotificationEvent.connected) {
      final notice = _connectionNotice;
      _lastNotification = (kind: _NoticeKind.connected, connected: notice);
      final message = strings.text(notice.message);
      final location = notice.location;
      unawaited(
        _window.showNotification(
          title: strings.text('VPN connecté'),
          message: location == null
              ? message
              : message.replaceAll('{location}', location.label(strings)),
        ),
      );
      return;
    }
    final kind = switch (event) {
      VpnNotificationEvent.failedWhileBlocked ||
      VpnNotificationEvent.cancelledWhileBlocked ||
      VpnNotificationEvent.stopFailedWhileBlocked => _NoticeKind.blocked,
      VpnNotificationEvent.importantError
          when _controller.retainedProtectionIsPartial =>
        _NoticeKind.partial,
      VpnNotificationEvent.stopFailed => _NoticeKind.stopFailed,
      _ => _NoticeKind.other,
    };
    _lastNotification = (kind: kind, connected: null);
    if (event == VpnNotificationEvent.unexpectedDisconnection) {
      unawaited(
        _window.showNotification(
          title: strings.text('VPN déconnecté'),
          message: strings.text(
            'La connexion VPN s’est interrompue de manière inattendue.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.failedWhileBlocked) {
      unawaited(
        _window.showNotification(
          title: strings.text('Connexion VPN impossible'),
          message: strings.text(
            'Internet est bloqué par les protections du VPN.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.cancelledWhileBlocked) {
      // Calm: the connect was cancelled at the user's request; only the
      // kill switch it leaves in place needs the user's attention.
      unawaited(
        _window.showNotification(
          title: strings.text('VPN : trafic bloqué'),
          message: strings.text(connectionCancelledBlockedMessage),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.stopFailed) {
      unawaited(
        _window.showNotification(
          title: 'FuzeVPN',
          message: current == VpnStatus.connected
              ? strings.text(
                  'Le tunnel VPN est toujours actif. Réessayez la déconnexion.',
                )
              : strings.text(
                  'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.',
                ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.stopFailedWhileBlocked) {
      unawaited(
        _window.showNotification(
          title: strings.text('VPN : trafic bloqué'),
          message: strings.text(
            'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.',
          ),
        ),
      );
      return;
    }
    if (event == VpnNotificationEvent.importantError) {
      unawaited(
        _window.showNotification(
          title: strings.text('Connexion VPN impossible'),
          message: kind == _NoticeKind.partial
              ? strings.text(
                  'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.',
                )
              : strings.text(
                  'FuzeVPN n’a pas pu établir ou rétablir la protection.',
                ),
        ),
      );
    }
  }

  Future<void> _refreshMenu() {
    if (!_isReady) return Future<void>.value();
    final generation = _generation;
    // A native tooltip call may finish after a newer controller notification.
    // Keep tooltip/menu pairs ordered and read the latest state at execution.
    final refresh = _menuRefreshQueue.then(
      (_) => _applyMenuRefresh(generation),
    );
    // Preserve each caller's error while allowing recovery to enqueue again.
    _menuRefreshQueue = refresh.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
    return refresh;
  }

  Future<void> _applyMenuRefresh(int generation) async {
    if (!_isReady || generation != _generation) return;
    final verificationPending = _controller.runtimeVerificationPending;
    // A running connection, reconnection or renewal can be stopped from
    // here too; any other busy cause keeps the item off.
    final canCancel = _controller.canCancelConnection;
    final stops = canCancel || _controller.requiresExplicitDisconnect;
    final intent = verificationPending
        ? _ConnectionItemIntent.retryVerification
        : stops
        ? _ConnectionItemIntent.stop
        // As in the window: nothing connects before the saved account is
        // verified, unless an activation is stored on this computer.
        : _controller.isInitialized &&
              _controller.savedSessionVerificationPending &&
              !_controller.canResumeOffline
        ? _ConnectionItemIntent.verifyAccount
        : _ConnectionItemIntent.connect;
    // The unknown state keeps its passive retry and adds the explicit stop.
    // So does a VPN that macOS or the automatic reconnection may start by
    // itself while none runs.
    final offersForcedStop =
        (verificationPending ||
            (_controller.isInitialized &&
                (_controller.restartsOnDemand ||
                    _controller.reconnectsByItself) &&
                !stops)) &&
        _controller.canDisconnectVpn;
    final isBusy = _controller.isConnectionBusy;
    final canQuickConnect =
        _controller.profile != null || _controller.canResumeOffline;
    final strings = AppStrings.forLanguage(_controller.language.resolved);
    final status = verificationPending
        ? strings.text('État VPN inconnu')
        : !_controller.showsLiveState
        ? strings.text('VPN : vérification en cours')
        : switch (_controller.vpnStatus) {
            VpnStatus.connected when _controller.usesAnotherAccountsVpn =>
              strings.text('VPN connecté'),
            VpnStatus.connected when _controller.tunnelScopeUnknown =>
              strings.text('Portée de la protection inconnue'),
            VpnStatus.connected when _controller.tunnelHasExceptions =>
              strings.text('VPN : protection partielle'),
            VpnStatus.connected => strings.text('VPN : protégé'),
            VpnStatus.preparing => strings.text('VPN : préparation'),
            VpnStatus.connecting => strings.text('VPN : connexion en cours'),
            VpnStatus.disconnecting => strings.text(
              'VPN : déconnexion en cours',
            ),
            VpnStatus.blocked => strings.text('VPN : trafic bloqué'),
            VpnStatus.error when _controller.retainedProtectionIsPartial =>
              strings.text('VPN : protection partielle'),
            VpnStatus.error => strings.text('VPN : connexion impossible'),
            VpnStatus.disconnected => strings.text('VPN : non protégé'),
          };

    // On Windows setToolTip also probes and restores the Explorer icon.
    // A replacement icon must receive its own tooltip and menu.
    final previous = _appliedMenu;
    if (previous == null ||
        previous.generation != generation ||
        previous.language != strings.language ||
        previous.status != status) {
      await tray.trayManager.setToolTip('FuzeVPN — $status');
      if (!_isReady || generation != _generation) return;
    }

    // The icon itself shows the state, not only its tooltip.
    final badge = trayIconBadgeFor(
      status: _controller.vpnStatus,
      verificationPending: verificationPending,
      initialized: _controller.showsLiveState,
      ofAnotherAccount: _controller.usesAnotherAccountsVpn,
      limitedCoverage: PlatformFeatures.sharedVpnConfiguration &&
          (_controller.tunnelScopeUnknown || _controller.tunnelHasExceptions),
    );
    if (badge != _appliedBadge) {
      TrayIconBadge? accepted;
      try {
        await tray.trayManager.setIconBadge(badge.channelValue);
        accepted = badge;
      } catch (_) {
        // The plugin keeps and retries the icon itself; the badge is sent
        // again with the next refresh. Never a reason to drop the tray.
      }
      if (!_isReady || generation != _generation) return;
      _appliedBadge = accepted;
    }

    final connectionLabel = switch (intent) {
      _ConnectionItemIntent.retryVerification ||
      _ConnectionItemIntent.verifyAccount => strings.text('Réessayer'),
      _ConnectionItemIntent.stop => strings.text('Déconnecter'),
      _ConnectionItemIntent.connect =>
        canQuickConnect
            ? strings.text('Connexion rapide')
            : strings.text('Se connecter'),
    };
    final disabled =
        (isBusy && !canCancel) ||
        _controller.runtimeOwnedByAnotherUser ||
        // The controller ignores Connect during a sign-in. At launch it
        // still reads the account, and may connect by itself.
        (intent == _ConnectionItemIntent.connect &&
            (_controller.isSigningIn || !_controller.isInitialized)) ||
        (intent == _ConnectionItemIntent.verifyAccount &&
            _controller.isVerifyingSavedSession);
    final menu = PlatformFeatures.isMacOS
        ? (
            generation: generation,
            language: strings.language,
            status: status,
            intent: intent,
            connectionLabel: connectionLabel,
            disabled: disabled,
            offersForcedStop: offersForcedStop,
          )
        : null;
    if (menu != null && menu == previous) return;

    // Recorded in the same turn as the menu it describes replaces the
    // previous one: clicks are resolved against that menu.
    _connectionItemIntent = intent;
    await tray.trayManager.setContextMenu(
      tray.Menu(
        items: [
          tray.MenuItem(key: 'open', label: strings.text('Ouvrir FuzeVPN')),
          tray.MenuItem(label: status, disabled: true),
          tray.MenuItem.separator(),
          tray.MenuItem(
            key: 'connection',
            label: connectionLabel,
            disabled: disabled,
          ),
          if (offersForcedStop)
            tray.MenuItem(
              key: 'disconnect',
              label: strings.text('Déconnecter'),
            ),
          tray.MenuItem(
            key: 'locations',
            label: strings.text('Choisir un emplacement'),
          ),
          tray.MenuItem(key: 'settings', label: strings.text('Réglages')),
          tray.MenuItem(key: 'help', label: strings.text('Aide')),
          tray.MenuItem.separator(),
          tray.MenuItem(key: 'quit', label: strings.text('Quitter FuzeVPN')),
        ],
      ),
    );
    if (_isReady && generation == _generation) _appliedMenu = menu;
  }

  @override
  void onTrayIconUnavailable() {
    _generation++;
    _isReady = false;
    unawaited(_window.setTrayAvailable(false));
  }

  @override
  void onTrayIconAvailable() {
    if (!_listening || _menuBarHidden) return;
    unawaited(_restoreTray());
  }

  Future<void> _restoreTray() async {
    final generation = ++_generation;
    _isReady = true;
    _appliedBadge = null;
    await _refreshMenuSafely();
    if (generation == _generation && _isReady) {
      await _window.setTrayAvailable(true);
    }
  }

  @override
  void onTrayIconMouseDown() {
    // macOS convention: a click on a menu bar extra opens its menu, whose
    // first item opens the window.
    if (PlatformFeatures.trayClickOpensMenu) {
      unawaited(tray.trayManager.popUpContextMenu());
      return;
    }
    unawaited(_show(AppSection.connection));
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(tray.trayManager.popUpContextMenu());
  }

  @override
  void onTrayMenuItemClick(tray.MenuItem menuItem) {
    switch (menuItem.key) {
      case 'open':
        unawaited(_show(AppSection.connection));
        break;
      case 'connection':
        unawaited(_handleConnection(_connectionItemIntent));
        break;
      case 'disconnect':
        unawaited(_handleConnection(_ConnectionItemIntent.stop));
        break;
      case 'locations':
        unawaited(_show(AppSection.locations));
        break;
      case 'settings':
        unawaited(_show(AppSection.settings));
        break;
      case 'help':
        unawaited(_show(AppSection.help));
        break;
      case 'quit':
        unawaited(_quit());
        break;
    }
  }

  Future<void> _show(AppSection section) async {
    _controller.selectSection(section);
    await _window.show();
  }

  Future<void> _handleConnection(_ConnectionItemIntent intent) async {
    await _show(AppSection.connection);
    switch (intent) {
      case _ConnectionItemIntent.stop:
        await _controller.disconnectVpn();
      case _ConnectionItemIntent.retryVerification:
        // Passive, and a no-op once the state is known again.
        await _controller.retryRuntimeVerification();
      case _ConnectionItemIntent.verifyAccount:
        await _controller.retrySavedSessionVerification();
      case _ConnectionItemIntent.connect:
        // Meanwhile a tunnel came up or a protection was retained: an item
        // that offered to connect never disconnects. Before the end of the
        // launch, a connection would only cancel the one that follows it.
        if (_controller.requiresExplicitDisconnect ||
            !_controller.isInitialized) {
          return;
        }
        await _controller.quickConnect();
    }
  }

  Future<void> _quit() async {
    final request = _onQuitRequested;
    if (request != null) {
      await _window.show();
      await request();
      return;
    }
    try {
      await tray.trayManager.destroy();
    } finally {
      await _window.quit();
    }
  }
}
