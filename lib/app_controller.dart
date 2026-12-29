// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' show max;

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';

import 'brand_config.dart';
import 'controller/account_session.dart';
import 'controller/app_preferences.dart';
import 'controller/controller_trace.dart';
import 'controller/device_registry.dart';
import 'controller/location_migration_tracker.dart';
import 'core/amneziawg_models.dart';
import 'core/api_client.dart';
import 'core/automatic_network_memory.dart';
import 'core/browser_auth.dart';
import 'core/connection_state_machine.dart';
import 'core/diagnostic_log.dart';
import 'core/diagnostics_bridge.dart';
import 'core/diagnostics_controller.dart';
import 'core/diagnostics_models.dart';
import 'core/diagnostics_support.dart';
import 'core/dns_filter.dart';
import 'core/local_diagnostic_trace.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/native_tunnel_errors.dart';
import 'core/openvpn_bridge.dart';
import 'core/platform_features.dart';
import 'core/secure_store.dart';
import 'core/session_renewal.dart';
import 'core/split_tunnel.dart';
import 'core/stealth_cache.dart';
import 'core/stealth_models.dart';
import 'core/traffic_statistics.dart';
import 'core/window_bridge.dart';
import 'core/windows_update_bridge.dart';
import 'core/windows_update_controller.dart';
import 'core/wireguard_bridge.dart';
import 'l10n/app_localizations.dart';
import 'l10n/location_names.dart';

export 'controller/app_preferences.dart' show PreferenceField;

part 'controller/amneziawg_flow.dart';
part 'controller/automatic_flow.dart';
part 'controller/device_flow.dart';
part 'controller/location_migration_flow.dart';
part 'controller/session_flow.dart';
part 'controller/stealth_flow.dart';
part 'diagnostic_integration.dart';

const stealthUpdateRequiredMessage =
    'Mettez à jour FuzeVPN pour utiliser le mode furtif.';

enum AppSection { connection, locations, devices, settings, help }

typedef TrafficSampleKey = ({
  DateTime? startedAt,
  VpnProtocol? protocol,
  bool foreign,
  String? generation,
});

enum _SignInPrompt { account, connect }

enum _StopReason { disconnect, forget, localCleanup }

enum _StopScope { local, shared, unavailable }

typedef _DisplayedTunnel = ({
  VpnProtocol protocol,
  bool foreign,
  String generation,
});

/// One macOS release, shared by overlapping commands even after a refusal.
/// The authority is fixed before the first wait, never by the last caller.
class _SharedStop {
  _SharedStop(
    this.scope,
    _DisplayedTunnel? displayed,
    this.beforeStop, {
    _DisplayedTunnel? lastSeen,
    bool cancelling = false,
  }) : displayedTunnel = displayed ?? lastSeen,
       generation = cancelling ? null : displayed?.generation;

  final _StopScope scope;
  bool get onlyCurrentUser => scope == _StopScope.local;
  // Cancellation follows the local command even if it installs a new plan.
  // The last known identity can inform passive checks after a refused stop.
  // Only a current observation can authorize a targeted native command.
  final _DisplayedTunnel? displayedTunnel;
  final String? generation;
  // Reconciliation can run after another participant has observed new
  // routes. Keep the tunnel that the window actually identified at the click.
  final TrafficSampleKey beforeStop;
  int participants = 0;
  Future<void>? release;
}

enum DeviceRevocationResult { revoked, revokedWithLocalCleanupWarning, failed }

/// Outcome of [AppController.signOutAndForgetDevice].
enum DeviceForgetResult {
  /// The server removed this device, its local VPN identity is erased and
  /// the session is closed.
  forgotten,

  /// No server binding was known for this PC: its local VPN identity is
  /// erased and the session closed, but a device record may stay listed on
  /// the account until it is removed from another device.
  forgottenLocallyOnly,

  /// The server removed this device, but a local step (tunnel stop,
  /// identity erasure or session cleanup) could not be confirmed;
  /// [AppController.errorMessage] says which.
  forgottenWithLocalCleanupWarning,

  /// Nothing changed: the removal was refused, could not reach the server
  /// or could not start. The session stays open.
  failed,
}

enum BrowserSignInStatus {
  idle,
  openingBrowser,
  waitingForBrowser,
  completingSignIn,
}

enum LocationChangePreparation {
  selectedLocally,

  /// A stop under the dialog leaves only the choice for a future connection.
  selectedForLater,
  saveFailed,
  alreadyOnTarget,
  confirmationRequired,

  /// The tunnel is up, but its account session has ended.
  signInRequired,
  unavailable,
  migrationInProgress,
}

enum DeviceEnrollmentIssueKind {
  sessionExpired,
  subscriptionRequired,
  emailVerificationRequired,
  deviceLimit,
  deviceExists,
  deviceIdentityRevoked,
  localIdentityUnavailable,
  openVpnProfileExists,
  openVpnProfileRevoked,
  openVpnOperationPending,
  openVpnSignerUnavailable,
  nodeUnavailable,
  serverFull,
  capacityUnavailable,
  rateLimited,
  unknown,
}

class DeviceEnrollmentIssue {
  const DeviceEnrollmentIssue({
    required this.kind,
    required this.title,
    required this.message,
    this.retryAfterSeconds,
  });

  final DeviceEnrollmentIssueKind kind;
  final String title;
  final String message;
  final int? retryAfterSeconds;
}

class AppController extends ChangeNotifier {
  AppController({
    ApiClient? api,
    SecureStore? store,
    WireGuardBridge? wireguard,
    OpenVpnBridge? openVpn,
    WindowBridge? window,
    WindowsUpdateController? updates,
    DiagnosticsController? diagnostics,
    DiagnosticsBridge? diagnosticsBridge,
    BrowserAuth? browserAuth,
    Future<bool> Function(Uri)? browserLauncher,
    DateTime Function()? now,
    Duration Function()? elapsed,
  }) : _api = api ?? ApiClient(),
       _store = store ?? SecureStore(),
       _wireguard = wireguard ?? WireGuardBridge(),
       _openVpn = openVpn ?? OpenVpnBridge(),
       _window = window ?? const WindowBridge(),
       _browserAuth = browserAuth ?? BrowserAuth(),
       _browserLauncher =
           browserLauncher ??
           ((url) => launchUrl(url, mode: LaunchMode.externalApplication)),
       updates = updates ?? WindowsUpdateController(),
       _retryElapsed = elapsed ?? startRetryClock(),
       _now = now ?? DateTime.now {
    this.updates.addListener(_onUpdateChanged);
    _sessions = SessionRenewal(
      api: _api,
      store: _store,
      now: _now,
      elapsed: _retryElapsed,
    );
    _api.retryTokenAfterUnauthorized = _sessions.retryToken;
    _diagnosticsBridge = diagnosticsBridge ?? DiagnosticsBridge();
    this.diagnostics =
        diagnostics ??
        DiagnosticsController(
          api: _api,
          collectSnapshot: _collectDiagnosticSnapshot,
          now: _now,
        );
    this.diagnostics.addListener(_onDiagnosticsChanged);
    _stopDiagnosticObserver = DiagnosticLog.observe(_observeDiagnosticEvent);
  }

  final ApiClient _api;
  final SecureStore _store;
  // Converts, renews and ends the stored session; it also stores and
  // removes it, so that none of these overlap.
  late final SessionRenewal _sessions;
  final WireGuardBridge _wireguard;
  final OpenVpnBridge _openVpn;
  final WindowBridge _window;
  final BrowserAuth _browserAuth;
  final Future<bool> Function(Uri) _browserLauncher;
  BrowserAuthAttempt? _browserAuthAttempt;
  Uri? _browserAuthorizationUri;
  Completer<void>? _browserCancellation;
  String _browserAuthStage = 'browser_auth_listener';
  BrowserSignInStatus browserSignInStatus = BrowserSignInStatus.idle;
  String? browserSignInErrorMessage;
  bool get browserSignInBusy => browserSignInStatus != BrowserSignInStatus.idle;

  /// The signed-in account and its saved-session verification (see
  /// [AccountSession]).
  final AccountSession _session = AccountSession();

  /// An account sign-in runs: Connect requests are ignored meanwhile, so
  /// the interface offers none.
  bool get isSigningIn => _session.signInInProgress;
  final DateTime Function() _now;
  final WindowsUpdateController updates;
  late final DiagnosticsController diagnostics;
  late final DiagnosticsBridge _diagnosticsBridge;
  late final void Function() _stopDiagnosticObserver;
  Map<String, Object?>? diagnosticResults;
  FrozenDiagnosticReport? preparedDiagnosticReport;
  bool diagnosticRunning = false;
  bool diagnosticRepairRunning = false;
  bool diagnosticExportRunning = false;
  Map<String, Object?>? _diagnosticSupport;
  String? _diagnosticAccount;
  int _diagnosticTraceBoundary = 0;
  int _diagnosticRequestBoundary = 0;
  Future<bool>? _diagnosticNativeBoundary;
  DiagnosticTraceSession _diagnosticTraceSession = DiagnosticTraceSession();
  DateTime? _diagnosticNativeSince;
  DateTime? _diagnosticLatestTime;
  final _diagnosticClock = Stopwatch();
  DateTime? _diagnosticMeasuredAt;
  DateTime? _diagnosticApiMeasuredAt;
  bool? _diagnosticProtectionHeld;
  ({String id, String json})? _localClockDiagnostic;
  Future<String>? _diagnosticExport;
  bool _completeDiagnosticRunning = false;
  bool diagnosticSendRunning = false;
  // A complete diagnostic always waits here
  // until one explicit send action; any new run replaces or clears it.
  String? _unsentCompleteDiagnosticId;
  String? _unsentCompleteDiagnosticAccount;
  String? _pendingCompleteDiagnosticId;
  String? diagnosticMessage;
  int _diagnosticGeneration = 0;
  DiagnosticError? _diagnosticCandidate;
  String _diagnosticOperation = 'connect';
  String? _lastDiagnosticUpdateCode;

  void _notifyDiagnosticView() {
    if (!_disposed) notifyListeners();
  }

  /// [notifyListeners] for the controller's extensions (session, devices,
  /// location migration flows), which cannot call a protected member.
  void _notify() => notifyListeners();

  bool _isInstallingUpdate = false;
  bool get isInstallingUpdate => _isInstallingUpdate;
  String? updateInstallationError;

  void _onUpdateChanged() {
    final failure = updates.error;
    if (failure == null) {
      _lastDiagnosticUpdateCode = null;
    } else if (_lastDiagnosticUpdateCode != failure.code) {
      _lastDiagnosticUpdateCode = failure.code;
      unawaited(
        DiagnosticLog.record(
          area: 'update',
          event: updates.requiresManualInstallation
              ? 'manual_installation_required'
              : 'failed',
          code: failure.code,
          stage: failure.stage,
          windowsError: failure.windowsError,
          trustStatus: failure.trustStatus,
          httpStatus: failure.statusCode,
        ),
      );
      _emitDiagnosticFailure(
        _updateReportCode(failure.code),
        operation: 'update',
        stage: 'startup',
        httpStatus: failure.statusCode,
      );
    }
    if (!_disposed) notifyListeners();
  }

  bool get canInstallUpdate =>
      isInitialized &&
      !_disposed &&
      !_session.isSigningOut &&
      !isConnectionBusy &&
      !_tunnelHealthCheckInProgress &&
      !isLocationMigrationActive &&
      !runtimeOwnedByAnotherUser;

  /// The publication and signed download are checked before this callback
  /// releases the VPN. The MSI repeats its own checks for manual launches.
  Future<void> installPreparedUpdate() async {
    // macOS releases are installed from the releases page; nothing is ever
    // prepared there, so this is unreachable and stays inert.
    if (!PlatformFeatures.inAppUpdates) return;
    if (!canInstallUpdate) {
      updateInstallationError =
          'Terminez l’opération VPN en cours avant de mettre à jour.';
      if (!_disposed) notifyListeners();
      return;
    }
    _isInstallingUpdate = true;
    updateInstallationError = null;
    // Suspended, not forgotten: an abandoned update gives back what it
    // suspended, including the tunnel its own cleanup stopped.
    final suspendedReconnect = _automaticReconnectIntent;
    final suspendedMigrationReconnect = _migration.reconnectProtocol;
    final tunnelBeforeUpdate = vpnStatus == VpnStatus.connected
        ? activeProtocol
        : null;
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    notifyListeners();
    void resumeAfterFailure() {
      _isInstallingUpdate = false;
      if (_disposed) return;
      updateInstallationError = null;
      _restoreReconnectAfterAbandonedUpdate(
        intent: suspendedReconnect,
        migrationReconnect: suspendedMigrationReconnect,
        tunnelBeforeUpdate: tunnelBeforeUpdate,
      );
    }

    var launched = false;
    try {
      launched = await updates.installPreparedUpdate(
        beforeInstall: () async {
          var confirmed = false;
          await _runConnectionCommand(
            (operationId) async {
              try {
                await _disconnectActiveTunnel();
                final states = await Future.wait([
                  _safe<bool>(_wireguard.isConnected()),
                  _safe<bool>(_openVpn.isConnected()),
                  _nativeProtectionActive(VpnProtocol.wireGuard),
                  _nativeProtectionActive(VpnProtocol.openVpn),
                ]);
                if (_disposed ||
                    !states.every((value) => value == false) ||
                    !_markNativeDisconnected(operationId: operationId)) {
                  throw PlatformException(code: 'update_vpn_cleanup_failed');
                }
                confirmed = true;
              } catch (_) {
                await _restoreNetworkStateAfterFailedDisconnect(
                  activeProtocol ?? _retainedProtectionProtocol,
                  operationId: operationId,
                );
                throw PlatformException(code: 'update_vpn_cleanup_failed');
              }
            },
            initialState: VpnStatus.disconnecting,
            allowDuringUpdate: true,
            // This cleanup is itself the stop: nothing may interrupt it.
            cancellable: false,
          );
          if (!confirmed) throw PlatformException(code: 'update_busy');
        },
      );
      if (launched && !_disposed) {
        // Release the executable before either MSI or the portable helper
        // replaces it. Keep reconnect disabled while either updater is waiting.
        if (updates.isPortable) {
          var cancel = false;
          try {
            // The window channel acknowledges the queued close request
            // without waiting for process termination.
            await _window.quit().timeout(const Duration(seconds: 5));
          } catch (_) {
            cancel = true;
          }
          unawaited(
            updates.watchPortableExit(
              cancel: cancel,
              onAbandoned: resumeAfterFailure,
            ),
          );
        } else {
          try {
            await _window.quit();
          } catch (_) {
            updateInstallationError =
                'L’installateur est ouvert. Fermez FuzeVPN pour continuer.';
          }
        }
      }
    } finally {
      if (!launched) resumeAfterFailure();
      if (!_disposed) notifyListeners();
    }
  }

  void _restoreReconnectAfterAbandonedUpdate({
    required VpnProtocol? intent,
    required VpnProtocol? migrationReconnect,
    required VpnProtocol? tunnelBeforeUpdate,
  }) {
    // Nothing comes back after an explicit stop or a session change.
    if (_userStoppedVpn || _session.isSigningOut || profile == null) return;
    _migration.reconnectProtocol ??= migrationReconnect;
    final stoppedByUpdate =
        tunnelBeforeUpdate != null && vpnStatus != VpnStatus.connected
        ? tunnelBeforeUpdate
        : null;
    final restored = intent ?? stoppedByUpdate;
    if (restored == null ||
        !automaticReconnectEnabled ||
        vpnStatus == VpnStatus.connected) {
      return;
    }
    _automaticReconnectIntent = restored;
    _automaticReconnectAttempts = 0;
    _scheduleAutomaticReconnect();
  }

  AppSection section = AppSection.connection;

  /// The user's preferences and their durable writes (see [AppPreferences]).
  late final AppPreferences _preferences = AppPreferences(
    store: _store,
    window: _window,
    notify: notifyListeners,
    isDisposed: () => _disposed,
  );
  ThemeMode get themeMode => _preferences.themeMode;
  set themeMode(ThemeMode value) => _preferences.themeMode = value;
  AppLanguage get language => _preferences.language;
  set language(AppLanguage value) => _preferences.language = value;
  VpnProtocolPreference get protocolPreference =>
      _preferences.protocolPreference;
  set protocolPreference(VpnProtocolPreference value) =>
      _preferences.protocolPreference = value;
  bool get protocolPreferenceUnreadable => _preferences.protocolNeedsReload;
  String? get connectionPreferenceNotice =>
      isInitialized && _connectionChoicesPending ? _deviceStorageError : null;
  VpnProtocol get vpnProtocol => _preferences.vpnProtocol;
  set vpnProtocol(VpnProtocol value) => _preferences.vpnProtocol = value;
  bool get killSwitchEnabled => _preferences.killSwitchEnabled;
  set killSwitchEnabled(bool value) => _preferences.killSwitchEnabled = value;
  bool get dnsProtectionEnabled => _preferences.dnsProtectionEnabled;
  set dnsProtectionEnabled(bool value) =>
      _preferences.dnsProtectionEnabled = value;
  bool get webRtcProtectionEnabled => _preferences.webRtcProtectionEnabled;
  set webRtcProtectionEnabled(bool value) =>
      _preferences.webRtcProtectionEnabled = value;
  bool get ipv4OnlyEnabled => _preferences.ipv4OnlyEnabled;
  bool get _preparesConnectionNetworkProtection =>
      killSwitchEnabled || ipv4OnlyEnabled;
  bool get automaticReconnectEnabled => _preferences.automaticReconnectEnabled;
  set automaticReconnectEnabled(bool value) =>
      _preferences.automaticReconnectEnabled = value;
  SplitTunnelSettings get splitTunnel => _preferences.splitTunnel;

  /// macOS can restore a session independently of this window. Even in the
  /// same account the saved settings may be absent, unreadable or different.
  NetworkProtectionStatus? get appliedTunnel {
    final status = _nativeProtectionStates[activeProtocol?.nativeOwner];
    if (status == null || status.phase != 'tunnel' || !status.planConfirmed) {
      return null;
    }
    return status;
  }

  bool get tunnelScopeUnknown =>
      PlatformFeatures.sharedVpnConfiguration &&
      vpnStatus == VpnStatus.connected &&
      appliedTunnel == null;

  bool get tunnelCoversListOnly =>
      vpnStatus == VpnStatus.connected &&
      !usesAnotherAccountsVpn &&
      (PlatformFeatures.sharedVpnConfiguration
          ? appliedTunnel?.appliedSplitMode == 'include'
          : splitTunnel.effectiveMode == 'include');

  bool get tunnelHasExceptions =>
      tunnelCoversListOnly ||
      (PlatformFeatures.sharedVpnConfiguration &&
          vpnStatus == VpnStatus.connected &&
          appliedTunnel?.hasRouteExceptions == true);

  /// macOS reports the active mode and exceptions, not the exact list. It
  /// can restore a different policy, including LAN access without a list.
  String get partialTunnelDescription {
    if (!PlatformFeatures.sharedVpnConfiguration) {
      return 'Seules les adresses de votre liste passent par le VPN.';
    }
    return tunnelCoversListOnly
        ? 'Seules certaines destinations passent par le VPN.'
        : 'Certaines destinations passent hors du VPN.';
  }

  set splitTunnel(SplitTunnelSettings value) =>
      _preferences.splitTunnel = value;
  bool get launchWithWindows => _preferences.launchWithWindows;
  set launchWithWindows(bool value) => _preferences.launchWithWindows = value;
  bool get autoConnectOnLaunch => _preferences.autoConnectOnLaunch;
  set autoConnectOnLaunch(bool value) =>
      _preferences.autoConnectOnLaunch = value;
  bool get windowsNotificationsEnabled =>
      _preferences.windowsNotificationsEnabled;
  set windowsNotificationsEnabled(bool value) =>
      _preferences.windowsNotificationsEnabled = value;

  /// macOS: whether the menu bar extra is shown (always true on Windows).
  bool get menuBarIconVisible => _preferences.menuBarIconVisible;
  Set<String> get favoriteLocationIds => _preferences.favoriteLocationIds;
  set favoriteLocationIds(Set<String> value) =>
      _preferences.favoriteLocationIds = value;
  List<String> get recentLocationIds => _preferences.recentLocationIds;
  set recentLocationIds(List<String> value) =>
      _preferences.recentLocationIds = value;
  String? get securitySettingsError =>
      _preferences.securitySettingsError ?? _preferences.ipv4OnlySettingsError;
  String? get securityGroupError => _preferences.securitySettingsError;
  String? get ipv4OnlySettingsError => _preferences.ipv4OnlySettingsError;
  set securitySettingsError(String? value) =>
      _preferences.securitySettingsError = value;
  bool get securityNeedsReload => _preferences.securityNeedsReload;
  bool get securityCanReset => _preferences.securityCanReset;
  String? get splitTunnelSettingsError => _preferences.splitTunnelSettingsError;
  set splitTunnelSettingsError(String? value) =>
      _preferences.splitTunnelSettingsError = value;
  bool get splitTunnelNeedsReload => _preferences.splitTunnelNeedsReload;
  bool get splitTunnelCanReset => _preferences.splitTunnelCanReset;
  String? get experienceSettingsError => _preferences.experienceSettingsError;
  String? preferenceError(PreferenceField field) =>
      _preferences.preferenceError(field);
  String? get settingsPageError => _preferences.settingsPageError;
  String? get languageSettingsError => _preferences.languageSettingsError;
  List<String> get locationSettingsErrors => _preferences.locationSettingsErrors;
  String? get locationSettingsError => locationSettingsErrors.firstOrNull;
  set experienceSettingsError(String? value) =>
      _preferences.experienceSettingsError = value;
  bool isInitialized = false;
  VpnProtocol? activeProtocol;
  VpnProtocol? _retainedProtectionProtocol;
  final Map<VpnProtocol, NetworkProtectionStatus?> _nativeProtectionStates = {};
  final Map<VpnProtocol, bool?> _nativeProtectionPresence = {};
  // macOS: the protocol family whose on-demand rule may start a session,
  // while none runs (see [NetworkProtectionStatus.onDemandArmed]).
  VpnProtocol? _armedRuleOwner;
  bool _configurationRequestOpen = false;
  bool _readingConfigurationRequest = false;
  // The last protection status that answered was the interface's own reading
  // of the persisted policy: no privileged runtime process existed. A read
  // that fails afterwards proves nothing, so this holds until a runtime
  // answers or a tunnel state is confirmed.
  bool _runtimeAbsentObserved = false;
  DateTime? _connectedAt;
  final Stopwatch _connectedClock = Stopwatch();
  Duration _connectedOffset = Duration.zero;
  DateTime? get connectedAt => _connectedAt;
  set connectedAt(DateTime? value) {
    _connectedAt = value;
    _connectedClock
      ..stop()
      ..reset();
    _connectedOffset = Duration.zero;
    if (value != null) {
      final elapsed = _now().difference(value);
      _connectedOffset = Duration(
        seconds: elapsed.inSeconds.clamp(0, 365 * 24 * 60 * 60),
      );
      _connectedClock.start();
    }
  }

  Duration get connectedDuration => _connectedOffset + _connectedClock.elapsed;

  /// Two tunnels observed across a desktop switch can both lack a start
  /// time. A new route plan also warrants a fresh sample, even before its
  /// scope is confirmed. It does not reset the connection clock.
  TrafficSampleKey get trafficSampleKey => (
    startedAt: connectedAt,
    protocol: activeProtocol,
    foreign: usesAnotherAccountsVpn,
    generation: _observedPlanGeneration,
  );

  // The provider exposes a new generation before the corresponding routes
  // are acknowledged. A change already invalidates the previous observation.
  String? get _observedPlanGeneration =>
      _nativeProtectionStates[activeProtocol?.nativeOwner]?.sessionGeneration;

  /// Traffic counters of the current tunnel, read passively for display.
  /// Null whenever they cannot be read: they never affect the connection.
  Future<TrafficStatistics?> trafficStatistics() async {
    final protocol = activeProtocol;
    if (_disposed || vpnStatus != VpnStatus.connected || protocol == null) {
      return null;
    }
    try {
      return await switch (protocol) {
        VpnProtocol.wireGuard ||
        VpnProtocol.stealth ||
        VpnProtocol.amneziaWg => _wireguard.trafficStatistics(),
        VpnProtocol.openVpn => _openVpn.trafficStatistics(),
      };
    } catch (_) {
      return null;
    }
  }

  // How long a connection waits for the service to name this device's server.
  static const _deviceServerReadLimit = Duration(seconds: 5);

  // How long the service has to answer before a server change stops a tunnel.
  static const _locationChangeCheckLimit = Duration(seconds: 10);

  final VpnConnectionStateMachine _connectionStateMachine =
      VpnConnectionStateMachine();
  Future<void>? _connectionCommand;
  // Whether an explicit stop may interrupt the running command. A command
  // that only disconnects is joined instead.
  bool _connectionCommandCancellable = false;

  Future<void> get _commandInterrupted => _connectionStateMachine.operationEnded;
  // Background profile preparations can outlive a foreground command. Only
  // outstanding pauses need a wake-up when a cancellation changes their scope.
  final _pendingPauses = <void Function()>{};
  bool _connectionRequestedByUser = false;
  // The explicit stop in progress: the window, the notification-area menu
  // and the Quit dialog all share it.
  Future<void>? _stopRequest;
  _SharedStop? _sharedStop;
  bool _deviceStopPending = false;
  // The user stopped the VPN: until the user connects again, nothing in this
  // session connects or reconnects on its own.
  bool _userStoppedVpn = false;
  // A silent peer may answer again after a refused macOS Disconnect. Keep
  // the identity at the click even across standby or a missed observation.
  _DisplayedTunnel? _stoppedTunnel;
  int _userStopEpoch = 0;
  // A dialog can outlive a stop from the menu bar, including its refusal.
  ({Location target, int stop, int session, String? userId})? _locationDialog;
  // macOS stopped the session of the last stop but did not save its kill
  // switch off.
  bool _killSwitchReleaseRefused = false;
  // macOS: the last stop was made outside the application and was settled
  // as an explicit Disconnect (see [stoppedOutsideApp]).
  bool _stoppedOutsideAppSettled = false;
  // macOS: the last time the runner reported a stop made outside the
  // application.
  DateTime? _stoppedOutsideAppSeenAt;
  // macOS: the user asked to connect since that stop. The runner keeps
  // reporting it until the request reaches it; such a report is ignored
  // until the runner stops reporting it.
  bool _stoppedOutsideAppOverridden = false;
  // macOS: monitor ticks left before a kill-switch session that vanished
  // without a stop of this application is reconnected automatically. macOS
  // on-demand restores it meanwhile, or the runner reports that it was
  // turned off outside the application.
  int _onDemandGraceTicks = 0;
  static const _onDemandGrace = 3;
  // A standby the runner reports this soon after a stop made outside the
  // application is the system's refused restart of it, not a session.
  static const _stoppedOutsideAppRestarts = Duration(minutes: 1);
  // The passive runtime observation in flight, which a stop lets finish
  // before it starts its own disconnect.
  Future<void>? _runtimeVerificationRun;
  Future<DeviceRevocationResult>? _deviceRevocationCommand;
  Future<DeviceForgetResult>? _forgetDeviceCommand;

  /// Account commands must not compete with a removal. Forgetting this
  /// device can also be waiting for its first enrollment or signing out.
  bool get isRemovingDevice =>
      _forgetDeviceCommand != null || revokingDeviceId != null;

  bool _isRevokingCurrentDevice = false;
  Location? _connectionTargetLocation;
  final Map<VpnProtocol, String> _knownTunnelLocationIds = {};
  // Persist the provenance of the shared tunnel's server and start time
  // independently of the current routing snapshot, which can disappear.
  _DisplayedTunnel? _knownTunnel;
  Location? get _requestedLocation =>
      _connectionCommand != null ? _connectionTargetLocation : selectedLocation;

  VpnStatus get vpnStatus => _connectionStateMachine.state;
  set vpnStatus(VpnStatus value) => _connectionStateMachine.restore(value);
  bool get isConnectionBusy => _nativeOperationBusy || _preferenceWritesPending;

  bool get _preferenceWritesPending =>
      _preferences.experienceWritesPending > 0 ||
      _preferences.securityWritesPending > 0;

  bool get _nativeOperationBusy =>
      _isInstallingUpdate ||
      (_session.isSigningOut && vpnStatus == VpnStatus.disconnecting) ||
      _deviceRegistry.cleanup != null ||
      _uninstallingNetworkExtension ||
      _runtimeVerificationInProgress ||
      _connectionCommand != null ||
      // Between the command a stop cancelled and its own disconnect.
      _stopRequest != null ||
      _isRevokingCurrentDevice;

  /// A command runs, whatever started it: the startup resume included, which
  /// runs before [isInitialized].
  bool get isConnectionCommandRunning => _connectionCommand != null;

  /// A requested stop or the stop owed after a confirmed device removal.
  bool get isStoppingVpn => _stopRequest != null || _deviceStopPending;

  /// macOS: the running command repeats, every few minutes, an automatic
  /// reconnection whose failure the user already knows.
  bool get isSlowReconnectAttempt => _slowReconnectAttempt;

  /// The account sign-out runs: the VPN it stops is stopped on purpose.
  bool get isSigningOut => _session.isSigningOut;

  /// macOS: FuzeVPN was turned off outside the application (System
  /// Settings, the VPN menu, scutil, a removed configuration) and the window
  /// shows it disconnected, as after an explicit Disconnect: the VPN was
  /// stopped on purpose. Ends when the user connects again or a session
  /// comes up.
  bool get stoppedOutsideApp =>
      _stoppedOutsideAppSettled && vpnStatus == VpnStatus.disconnected;

  /// This device is being removed from the account: the VPN it stops is
  /// stopped on purpose.
  bool get isRevokingCurrentDevice => _isRevokingCurrentDevice;

  /// The running command connects, reconnects or renews, and
  /// [disconnectVpn] may interrupt it. Never true for a command that only
  /// disconnects, during an update installation, a sign-out or the
  /// revocation of this device, which stop the VPN themselves.
  bool get canCancelConnection =>
      !_disposed &&
      !_session.isSigningOut &&
      !_isInstallingUpdate &&
      !_isRevokingCurrentDevice &&
      !runtimeOwnedByAnotherUser &&
      _stopRequest == null &&
      _connectionCommand != null &&
      _connectionCommandCancellable;

  /// [disconnectVpn] has something to stop right now: a running command it
  /// may cancel, or, with nothing else running, a tunnel, a retained
  /// protection, a runtime whose state is unknown, a connection that follows
  /// a server change or, on macOS, a reconnection between two attempts.
  bool get canDisconnectVpn =>
      canCancelConnection ||
      (!isConnectionBusy &&
          !runtimeOwnedByAnotherUser &&
          (requiresExplicitDisconnect ||
              _runtimeVerificationPending ||
              restartsOnDemand ||
              _reconnectsEndlessly ||
              _migration.reconnectProtocol != null));

  /// The attempts of the automatic reconnection follow one another until one
  /// succeeds: between two of them, only a Disconnect keeps the VPN off. On
  /// Windows they end by themselves.
  bool get _reconnectsEndlessly =>
      PlatformFeatures.endlessReconnect && _automaticReconnectIntent != null;

  /// Nothing runs nor blocks, but the VPN connects by itself once the server
  /// change being followed ends or, on macOS, at the next automatic attempt.
  bool get reconnectsByItself =>
      (_migration.reconnectProtocol != null ||
          _reconnectsEndlessly &&
              (_automaticReconnectTimer != null || _onDemandGraceTicks > 0)) &&
      !requiresExplicitDisconnect &&
      !isConnectionBusy;

  /// The startup resume under a retained kill switch runs before the end of
  /// the initialization, and so does the loading of the account through that
  /// kill switch or beside a tunnel: Disconnect is already offered.
  bool get canStopBeforeInitialized =>
      !isInitialized && requiresExplicitDisconnect && canDisconnectVpn;

  /// Whether the window and the notification-area icon show [vpnStatus]
  /// rather than a verification in progress, which nothing could act on.
  bool get showsLiveState =>
      isInitialized ||
      isConnectionCommandRunning ||
      isStoppingVpn ||
      canStopBeforeInitialized;

  /// macOS: nothing runs, but the kill switch's rule is still on, after a
  /// restart of the Mac without network for example: macOS may start the VPN
  /// by itself, with the settings of the last connection. Only a Disconnect
  /// prevents it, and those settings are changed after it.
  bool get restartsOnDemand =>
      _armedRuleOwner != null && !requiresExplicitDisconnect;

  /// macOS: the first connection waits for the user to answer the system's
  /// request to add the VPN configuration, which another window may hide.
  /// Cancelling the connection ends only once it is answered.
  bool get vpnConfigurationRequested =>
      _configurationRequestOpen && _awaitsNativeCommand;

  bool get _awaitsNativeCommand =>
      _connectionCommand != null || _stopRequest != null;

  /// No tunnel is up while a protection of ours may still block the network.
  bool get retainsBlockingProtection =>
      vpnStatus != VpnStatus.connected &&
      (_retainedProtectionProtocol != null || vpnStatus == VpnStatus.blocked);

  /// Retaining an explicit Disconnect action does not prove a full block.
  bool get confirmedBlockingProtection =>
      vpnStatus == VpnStatus.blocked && _retainedProtectionBlocksTraffic;

  /// Standby without a kill switch may capture IPv6 alone or nothing.
  /// Only the applied plan can distinguish these cases.
  bool get retainedProtectionIsPartial {
    if (vpnStatus != VpnStatus.error ||
        _runtimeVerificationPending ||
        _retainedPlanUnknown) {
      return false;
    }
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    return status != null &&
        status.active &&
        (status.hasRouteExceptions == true ||
            (status.phase == 'prepared' &&
                !status.killSwitch &&
                status.appliedIpv4Only == true));
  }

  bool get runtimeOwnedByAnotherUser =>
      !PlatformFeatures.sharedVpnConfiguration && _nativeOwnedByAnotherUser;

  /// macOS: the session was connected from another account of this Mac, with
  /// that account's settings. The user may disconnect it here, or replace it;
  /// nothing automatic touches it (the runner refuses it as well).
  bool get usesAnotherAccountsVpn =>
      PlatformFeatures.sharedVpnConfiguration && _nativeOwnedByAnotherUser;

  /// This account's kill switch is on, that of the session is not.
  bool get anotherAccountsVpnLacksKillSwitch =>
      usesAnotherAccountsVpn &&
      killSwitchEnabled &&
      _nativeProtectionStates.values.any(
        (status) =>
            status != null && status.ownedByAnotherUser && !status.killSwitch,
      );

  bool get _nativeOwnedByAnotherUser => _nativeProtectionStates.values.any(
    (status) => status?.ownedByAnotherUser ?? false,
  );

  /// No privileged runtime process exists, and the protection one persisted
  /// before it stopped is still applied by Windows (after a reboot before
  /// the installed service has started, a portable relaunch, a stopped
  /// service). Only an explicit Disconnect starts a runtime to release it:
  /// nothing automatic may, so every automatic reconnect waits until a
  /// runtime is observed again.
  bool get _retainedProtectionRuntimeAbsent =>
      _retainedProtectionProtocol != null && _runtimeAbsentObserved;
  static const _otherSessionMessage = otherSessionMessage;
  static const _localIdentityUnavailableMessage =
      localIdentityUnavailableMessage;
  // The native store cannot read this PC's WireGuard key or account binding:
  // only a new identity, replacing this device, lets WireGuard connect again.
  static const _localIdentityUnavailableIssue = DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.localIdentityUnavailable,
    title: 'Identité VPN à renouveler',
    message: _localIdentityUnavailableMessage,
  );
  static const _connectionFailedIssue = DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.unknown,
    title: 'Connexion impossible',
    message: 'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.',
  );
  static const _deviceRemovedIssue = DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.unknown,
    title: 'Connexion impossible',
    message: 'Cet appareil a été retiré de votre compte. Relancez la connexion pour l’ajouter de nouveau.',
  );
  static const _openVpnPreparationProgressMessage =
      'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
  bool get requiresExplicitDisconnect =>
      vpnStatus == VpnStatus.connected ||
      vpnStatus == VpnStatus.blocked ||
      _retainedProtectionProtocol != null ||
      _disconnectUnconfirmed;

  /// The saved session is validated only once no protection of ours may
  /// block its requests, except on macOS under a kill switch that blocks
  /// traffic: the extension's relay carries them through it.
  bool get _savedSessionHeldByProtection =>
      requiresExplicitDisconnect &&
      vpnStatus != VpnStatus.connected &&
      !(PlatformFeatures.apiUnderKillSwitch &&
          _retainedKillSwitchVerified &&
          !_disconnectUnconfirmed);

  bool get runtimeVerificationPending => _runtimeVerificationPending;
  String? get runtimeVerificationErrorCode => _runtimeVerificationFailureCode;
  int? get runtimeVerificationWindowsError => _runtimeVerificationWindowsError;
  List<Location> locations = const [];
  // A default from discovery or a cached profile is only a suggestion.
  // An existing session discovered later can supersede it, never a choice.
  Location? _selectedLocation;
  bool _selectionSuggested = false;
  Location? get selectedLocation => _selectedLocation;
  set selectedLocation(Location? value) {
    _selectedLocation = value;
    _selectionSuggested = false;
  }

  void _suggestLocation(Location? value) {
    _selectedLocation = value;
    _selectionSuggested = true;
  }

  void _discardLocationSuggestion() {
    if (!_selectionSuggested) return;
    selectedLocation = null;
    // Discovery may have withdrawn the suggestion in the meantime.
    _locationSelectionUnavailable = false;
    _unavailableLocationId = null;
  }

  bool _locationSelectionUnavailable = false;
  String? _unavailableLocationId;
  // The server that last refused this PC because it is full. Once it leaves
  // the list, it is not selected again by itself, since every connection would
  // get the same refusal, until the user chooses a server or it connects.
  String? _fullLocationId;
  static const _locationUnavailableMessage =
      'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
  static const _locationIncompatibleMessage =
      'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';

  /// Why a connection was refused and the Locations page opened instead,
  /// until the choice made there can connect.
  String? get locationRefusal =>
      errorMessage == _locationUnavailableMessage &&
              _locationSelectionUnavailable ||
          errorMessage == _locationIncompatibleMessage &&
              selectedLocation != null &&
              preferredLocation([selectedLocation!]) == null
      ? errorMessage
      : null;
  UserProfile? get profile => _session.profile;
  set profile(UserProfile? value) {
    if (_session.profile?.userId != value?.userId) {
      _observeDiagnosticClock(_now().toUtc());
      // Discard the tail of a sign-out as soon as the profile is gone,
      // including any cleanup recorded after diagnostics were suspended.
      if (_session.profile != null ||
          (_diagnosticAccount != value?.userId &&
              (diagnosticRunning ||
                  diagnosticExportRunning ||
                  diagnosticCopyId != null))) {
        _startDiagnosticSession(value?.userId);
      }
      if (_session.profile != null ||
          (_stealth.cache != null &&
              _stealth.cache!.accountId != value?.userId)) {
        _resetStealthAccount();
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      _verificationEmailEpoch = null;
      verificationEmailNotice = null;
      verificationEmailRetryAfterSeconds = null;
      if (deviceEnrollmentIssue?.kind ==
              DeviceEnrollmentIssueKind.emailVerificationRequired ||
          deviceEnrollmentIssue?.kind ==
              DeviceEnrollmentIssueKind.subscriptionRequired) {
        deviceEnrollmentIssue = null;
      }
      if (_session.profile != null) {
        // A subsequent read failure may retain a snapshot only for its owner.
        devices = const [];
        isLoadingDevices = false;
        deviceErrorMessage = null;
      }
    }
    _session.profile = value;
    if (value != null) _session.expired = false;
  }

  /// No account is left to ask the service with: only what the runtime
  /// resumes by itself can still come back.
  bool get _accountSessionEnded => profile == null && _session.expired;

  /// The account session ended while a tunnel or a protection of this user
  /// stays in place. The sign-in window does not open by itself then.
  bool get accountSessionExpired =>
      _accountSessionEnded &&
      requiresExplicitDisconnect &&
      !usesAnotherAccountsVpn &&
      !runtimeOwnedByAnotherUser;

  bool get _canResumeAccountWithVpn =>
      PlatformFeatures.apiUnderKillSwitch &&
      accountSessionExpired &&
      !_disconnectUnconfirmed;

  /// macOS permits reauthentication over an observed tunnel or through the
  /// relay under a confirmed full block. A partial standby or unknown route
  /// scope still requires an explicit Disconnect before entering credentials.
  bool get signInKeepsVpn =>
      _canResumeAccountWithVpn &&
      ((vpnStatus == VpnStatus.connected && !tunnelScopeUnknown) ||
          confirmedBlockingProtection);

  /// Also re-evaluated in an open dialog and immediately before authentication
  /// and identity replacement. A monitor tick can change the plan in between.
  bool get signInRequiresDisconnect =>
      (requiresExplicitDisconnect || activeProtocol != null) && !signInKeepsVpn;

  bool get browserSignInBlocked =>
      signInRequiresDisconnect || confirmedBlockingProtection;

  /// Whether the runtime can bring [protocol] back without the account, from
  /// the configuration it kept. It does so under the kill switch only: with
  /// normal access restored, the sign-in window opens instead. Stealth always
  /// needs a full connection.
  bool _resumesWithoutAccount(VpnProtocol protocol) =>
      _accountSessionEnded &&
      killSwitchEnabled &&
      protocol != VpnProtocol.stealth;

  /// Whether a lost tunnel of [protocol] is reconnected: also while the saved
  /// account is still being checked, since the runtime resumes the tunnel by
  /// itself and a full connection asks for the account again.
  bool _mayReconnect(VpnProtocol protocol) =>
      profile != null ||
      savedSessionVerificationPending ||
      _resumesWithoutAccount(protocol);

  Subscription? subscription;
  bool isLoadingSubscription = false;
  String? subscriptionErrorMessage;
  Future<void>? _subscriptionRequest;
  int _subscriptionGeneration = 0;

  /// The account's ad blocker, read when its settings panel appears.
  DnsFilterSettings? dnsFilter;
  bool isLoadingDnsFilter = false;
  String? dnsFilterErrorMessage;
  bool? _requestedAdBlocking;
  Future<void>? _dnsFilterRequest;
  int _dnsFilterGeneration = 0;

  /// The switch position: the requested value while it is being saved.
  bool get adBlockingShown =>
      _requestedAdBlocking ?? dnsFilter?.adBlocking ?? false;
  bool get isSavingDnsFilter => _requestedAdBlocking != null;

  /// The account's devices and this PC's binding (see [DeviceRegistry]).
  late final DeviceRegistry _deviceRegistry = DeviceRegistry(window: _window);
  List<VpnDevice> get devices => _deviceRegistry.devices;
  set devices(List<VpnDevice> value) => _deviceRegistry.devices = value;
  int get deviceLimit => _deviceRegistry.limit;
  set deviceLimit(int value) => _deviceRegistry.limit = value;
  String? get currentDeviceId => _deviceRegistry.currentDeviceId;
  set currentDeviceId(String? value) {
    if (value != currentDeviceId && currentDeviceId != null) {
      _profiles.removedAt = null;
      _forgetStealthActivation();
    }
    // Another device can never replay this one's pending renewal.
    final requested = _openVpnRenewalRequestedDeviceId;
    if (value != null && requested != null && requested != value) {
      unawaited(_forgetOpenVpnRenewalRequest());
    }
    _deviceRegistry.bind(value);
  }

  /// Location saved as the active user choice. It only changes after ready.
  Location? realDeviceLocation;

  /// The service, or a tunnel that works, placed this PC's device there.
  void _confirmDeviceServer(Location location) {
    realDeviceLocation = location;
    _deviceRegistry.serverEvidence = DeviceServerEvidence.confirmed;
    // The catalogue can drop this node while enrollment is in flight.
    if (protocolPreference == VpnProtocolPreference.openVpn &&
        selectedLocation?.id != location.id) {
      _restoreStealthSelection();
    }
  }

  bool _devicePlacedOn(Location location) =>
      _currentStealthLocation?.id == location.id;

  /// Location used by the currently connected tunnel, if any.
  String? tunnelLocationId;
  Location? get tunnelLocation =>
      locations
          .where((location) => location.id == tunnelLocationId)
          .firstOrNull ??
      (realDeviceLocation?.id == tunnelLocationId
          ? realDeviceLocation
          : null) ??
      (_deviceRegistry.current?.location?.id == tunnelLocationId
          ? _deviceRegistry.current?.location
          : null);

  /// The location migration this device follows (see
  /// [LocationMigrationTracker]).
  late final LocationMigrationTracker _migration = LocationMigrationTracker(
    now: _now,
  );

  /// Public destination selected for the pending migration, never active early.
  Location? get pendingTargetLocation => _migration.pendingTargetLocation;
  set pendingTargetLocation(Location? value) =>
      _migration.pendingTargetLocation = value;
  LocationMigration? get locationMigration => _migration.migration;
  set locationMigration(LocationMigration? value) =>
      _migration.migration = value;
  String? get locationMigrationMessage => _migration.message;
  set locationMigrationMessage(String? value) => _migration.message = value;
  String? get locationMigrationError =>
      _migration.resumeMarkerMissing && isLocationMigrationActive
      ? 'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.'
      : _migration.error;
  set locationMigrationError(String? value) => _migration.error = value;
  bool get isPollingLocationMigration => _migration.isPolling;
  set isPollingLocationMigration(bool value) => _migration.isPolling = value;
  bool get canPollLocationMigration =>
      locationMigration != null &&
      !isPollingLocationMigration &&
      !_migration.waitingForServer;
  bool isLoadingLocations = true;
  int _locationsRefreshEpoch = 0;

  /// When the service last gave the list of locations.
  DateTime? _locationsReadAt;
  Future<void>? _locationsBackgroundRead;

  /// The window stays open, or in the menu bar, for weeks.
  static const _locationsLifetime = Duration(hours: 6);
  bool get isLoadingDevices => _deviceRegistry.isLoading;
  set isLoadingDevices(bool value) => _deviceRegistry.isLoading = value;
  bool apiReachable = true;
  bool openVpnRuntimeAvailable = false;
  final _stealth = _StealthState();
  bool get stealthAvailable => _canOfferStealth;
  bool get stealthUpdateRequired => _stealth.outdated;
  final _profiles = _PreparationState();
  late final _networkMemory = AutomaticNetworkMemory(
    window: _window,
    store: _store,
    now: _now,
  );
  bool get canResumeOffline => _offlineActivation(selectedLocation) != null;

  bool _amneziaWgRuntimeAvailable = false;
  Future<bool?>? _amneziaWgRuntimeProbe;

  bool get amneziaWgAvailable =>
      _amneziaWgRuntimeAvailable &&
      (_stealth.cache?.amneziaWg != null ||
          locations.any(
            (location) =>
                location.supportedProtocols.contains(VpnProtocol.amneziaWg),
          ));

  // An unknown profile is distinct from a confirmed absence on this device.
  ({String deviceId, bool present})? _amneziaWgProfile;
  ({String userId, Duration until})? _amneziaWgRetry;
  bool? get _currentAmneziaWgPresence {
    final known = _amneziaWgProfile;
    if (known != null && currentDeviceId == known.deviceId) {
      return known.present;
    }
    return _deviceRegistry.current?.hasAmneziaWgProfile == true ? true : null;
  }

  bool get currentDeviceHasAmneziaWgProfile =>
      _currentAmneziaWgPresence == true;

  bool locationLockedByAmneziaWg(Location target) =>
      currentDeviceHasAmneziaWgProfile &&
      (_currentStealthLocation?.id ?? tunnelLocationId) != target.id;

  static const _amneziaWgConnectionFailedMessage =
      'La connexion AmneziaWG a échoué. Vérifiez le réseau ou choisissez un autre protocole.';

  static const _amneziaWgAdapterPendingMessage =
      'Windows prépare encore le composant réseau d’AmneziaWG. Patientez quelques minutes, puis réessayez.';

  /// Codes every protocol shares name a cause outside the network. An engine
  /// still waiting for Windows to create its adapter is the first connection
  /// of a slow machine that installs the driver.
  static String _amneziaWgFailureMessage(PlatformException error) {
    final details = error.details;
    return error.code == 'tunnel_failure' &&
            details is Map &&
            details['stage'] == 'adapter_pending'
        ? _amneziaWgAdapterPendingMessage
        : sharedRuntimeErrorMessage(error.code) ??
              _amneziaWgConnectionFailedMessage;
  }

  static const _serviceUnreachableMessage =
      'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';

  /// What to tell the user when [error] is a request that never reached the
  /// service, or null. Not under the kill switch, whose own notice says why
  /// this computer has no Internet.
  String? _serviceUnreachableNotice(Object error) => killSwitchEnabled
      ? null
      : switch (error) {
          ApiException() => _localApiFailureMessage(error),
          HandshakeException() when _api.clockLooksWrong => _wrongClockMessage,
          SocketException() ||
          HandshakeException() ||
          HttpException() ||
          TimeoutException() => _serviceUnreachableMessage,
          _ => null,
        };

  static const _killSwitchReleaseRefusedMessage =
      'macOS n’a pas enregistré l’arrêt du kill switch. Si Internet reste bloqué, supprimez la configuration FuzeVPN dans Réglages Système > VPN.';

  /// macOS: how to get the network back when the last stop could not save the
  /// kill switch off, null otherwise. The sign-in window that follows a
  /// sign-out covers the Connection page.
  String? get killSwitchReleaseNotice =>
      _killSwitchReleaseRefused && vpnStatus == VpnStatus.disconnected
      ? _killSwitchReleaseRefusedMessage
      : null;

  /// The session is stopped, but macOS may keep blocking the traffic: it
  /// refused to save the configuration with its on-demand rule off.
  static bool _isKillSwitchReleaseRefusal(PlatformException error) {
    final details = error.details;
    return PlatformFeatures.systemVpnControls &&
        details is Map &&
        details['stage'] == 'on_demand_disable';
  }

  static const _amneziaWgEnrollmentRetries = 2;

  static const _nativeOwners = [VpnProtocol.wireGuard, VpnProtocol.openVpn];
  bool get devicesReachable => _deviceRegistry.reachable;
  set devicesReachable(bool value) => _deviceRegistry.reachable = value;
  String? get revokingDeviceId => _deviceRegistry.revokingDeviceId;
  set revokingDeviceId(String? value) =>
      _deviceRegistry.revokingDeviceId = value;
  String? errorMessage;

  /// What the last refused sign-in wrote in [errorMessage], and the message it
  /// replaced there.
  ({String? message, String? replaced})? _signInRefusal;

  /// The sign-in window closed without an account, beside a VPN that goes on:
  /// what its refusals said is no state of that VPN, and nothing else would
  /// remove it from the Connection page.
  void dismissSignInRefusal() {
    final refusal = _signInRefusal;
    _signInRefusal = null;
    if (_disposed ||
        refusal == null ||
        !signInKeepsVpn ||
        errorMessage != refusal.message) {
      return;
    }
    errorMessage = refusal.replaced;
    notifyListeners();
  }

  /// Included split-tunnel ranges stay blocked beside a tunnel that does not
  /// carry their address family. Kept apart from [errorMessage], which every
  /// reconnection clears while the ranges stay blocked.
  String? get splitTunnelNotice =>
      vpnStatus == VpnStatus.connected ? _splitTunnelNotice : null;
  String? _splitTunnelNotice;

  /// While the VPN is down after a failure or by the kill switch, what the
  /// clock of this computer may have to do with it. The servers refuse an
  /// OpenVPN or API certificate out of its dates, and leave without any
  /// answer a WireGuard connection dated before the last one they accepted.
  String? get clockNotice {
    if (vpnStatus == VpnStatus.connected ||
        usesAnotherAccountsVpn ||
        (errorMessage == null && !requiresExplicitDisconnect)) {
      return null;
    }
    if (clockLooksWrong) return _wrongClockMessage;
    final lastUse = _tunnelUsedAt;
    return lastUse != null &&
            lastUse.difference(_now()) > const Duration(minutes: 1)
        ? _clockWentBackMessage
        : null;
  }

  /// The service disagrees with the date of this computer.
  bool get clockLooksWrong => _api.clockLooksWrong;

  /// The latest date at which a tunnel of this window worked.
  DateTime? _tunnelUsedAt;
  static const _wrongClockMessage =
      'La date ou l’heure de ce PC semble fausse, ce qui peut empêcher la connexion. Corrigez-la dans les réglages de Windows, puis réessayez.';
  static const _clockWentBackMessage =
      'L’heure de ce PC a reculé depuis la dernière connexion : le serveur VPN peut refuser WireGuard et Stealth. Vérifiez la date et l’heure, ou choisissez un autre protocole.';
  String? get deviceErrorMessage => _deviceRegistry.errorMessage;
  set deviceErrorMessage(String? value) => _deviceRegistry.errorMessage = value;
  DeviceEnrollmentIssue? deviceEnrollmentIssue;

  /// The refusals of the account that the user settles in the browser or the
  /// mail application, which a kill switch blocks.
  static const webStepIssues = {
    DeviceEnrollmentIssueKind.emailVerificationRequired,
    DeviceEnrollmentIssueKind.subscriptionRequired,
    DeviceEnrollmentIssueKind.deviceExists,
  };
  int? _verificationEmailEpoch;
  bool get isResendingVerificationEmail =>
      _verificationEmailEpoch == _session.epoch;

  /// Source text shown on the e-mail confirmation card after a resend.
  /// [verificationEmailRetryAfterSeconds] fills its `{seconds}` placeholder.
  String? verificationEmailNotice;
  int? verificationEmailRetryAfterSeconds;

  String? get diagnosticLogPath => DiagnosticLog.filePath;
  _SignInPrompt? _pendingSignIn;
  Timer? _automaticReconnectTimer;
  int _reconnectGeneration = 0;
  bool _automaticReconnectInProgress = false;
  int _automaticReconnectAttempts = 0;
  static const _reconnectDelays = [3, 6, 12, 24, 48];

  /// macOS: the pace of the attempts that follow the quick ones, the last
  /// one of the extension's own retries. The runner keeps App Nap away for
  /// longer (ActivityHold).
  @visibleForTesting
  static const slowReconnectDelay = Duration(minutes: 5);
  // Issues that only an action of the user ends: the slow attempts, which
  // nothing else stops, do not repeat them.
  static const _reconnectNeedsUser = {
    DeviceEnrollmentIssueKind.sessionExpired,
    DeviceEnrollmentIssueKind.subscriptionRequired,
    DeviceEnrollmentIssueKind.emailVerificationRequired,
    DeviceEnrollmentIssueKind.deviceLimit,
    DeviceEnrollmentIssueKind.deviceExists,
    DeviceEnrollmentIssueKind.deviceIdentityRevoked,
    DeviceEnrollmentIssueKind.localIdentityUnavailable,
    DeviceEnrollmentIssueKind.openVpnProfileExists,
    DeviceEnrollmentIssueKind.openVpnProfileRevoked,
  };
  // The running command is one of the slow attempts.
  bool _slowReconnectAttempt = false;
  // The strongest connectivity hint received during an automatic attempt,
  // which may have started too early to benefit from it.
  WindowsConnectivityEvent? _hintDuringReconnect;
  // The times a connectivity hint restarted the attempt cycle since the
  // episode began: the adapter events of a failed attempt would otherwise
  // restart it without end. A successful connection, an explicit user
  // action, a system resume and a fresh tunnel drop each open a new episode.
  int _connectivityCycleRestarts = 0;
  static const _connectivityCycleRestartLimit = 5;
  bool get savedSessionVerificationPending => _session.verificationPending;
  bool get sessionStorageUnavailable => _session.storageUnavailable;
  bool get isVerifyingSavedSession => _session.recoveryInProgress;
  String? get savedSessionVerificationErrorMessage =>
      _session.verificationErrorMessage;
  bool _windowListenerStarted = false;
  bool _bootstrapInvalidationDeferred = false;
  VpnProtocol? _automaticReconnectIntent;

  // A refused profile stays unusable across wake-ups and new observations of
  // the retained kill switch. A user connection can request a new profile.
  String? _openVpnProfileRefusal;

  /// The destination of the failed server change that stopped the tunnel the
  /// automatic reconnection is restoring.
  Location? _failedLocationChange;

  /// The server the user chose while no tunnel is up and a connection is
  /// being restored: the attempts then go there, not back to the server of
  /// the lost tunnel.
  Location? _locationChosenWhileDown;
  // The last native resume of this reconnection found no server.
  bool _nativeResumeUnanswered = false;
  DateTime _ignoreConnectivityEventsUntil = DateTime.fromMillisecondsSinceEpoch(
    0,
  );

  bool _disposed = false;
  bool _disconnectUnconfirmed = false;
  bool _runtimeVerificationPending = false;
  bool _runtimeVerificationInProgress = false;
  bool _collectingStartupState = false;
  bool _runtimeInteractionStarted = false;
  String? _runtimeVerificationFailureCode;
  int? _runtimeVerificationWindowsError;
  Timer? _runtimeVerificationTimer;
  int _runtimeVerificationRetries = 0;
  static const _runtimeVerificationDelays = [250, 1000, 2000];
  // Windows starts the installed service with delayed auto-start. Keep passive
  // observations alive for about five minutes instead of abandoning it before
  // SCM has started the service. Other observation failures remain short-lived.
  static const _serviceStartupVerificationDelays = [
    250,
    1000,
    2000,
    5000,
    10000,
    15000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
    30000,
  ];
  // A launch request belongs to this startup. Enabling the preference while
  // offline applies to the next launch, never to an account check in flight.
  bool _startupAutoConnectRequested = false;
  bool _deferredStartupAutoConnect = false;
  // Stop during an unreadable launch preference also stops the deferred
  // first enrollment for this account, until the next Connect.
  int? _cancelledLaunchEnrollment;
  bool get _canAutoConnectOnLaunch =>
      _startupAutoConnectRequested && autoConnectOnLaunch && !_userStoppedVpn;

  void _cancelStartupAutoConnect() {
    _startupAutoConnectRequested = false;
    _deferredStartupAutoConnect = false;
  }

  static const _runtimeVerificationMessage =
      'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.';
  Timer? _tunnelHealthTimer;
  bool _tunnelHealthCheckInProgress = false;
  int _consecutiveDisconnectedChecks = 0;
  int _consecutiveHealthFailures = 0;
  bool _tunnelHealthUnconfirmed = false;
  ({int operationId, String code})? _nativeConnectionFailure;

  // Until it expires, creating the OpenVPN profile again returns the same
  // certificate, and the servers re-verify it at every TLS renegotiation, so
  // expiry also ends an established tunnel. A connection renews it first
  // when it expires within this window.
  static const _openVpnRenewalWindow = Duration(days: 14);
  // Native codes for a server that refused this device's certificate, and
  // the renewal trigger each one gives the next attempt.
  static const _openVpnCertificateRefusals = {
    'openvpn_certificate_expired': 'openvpn_certificate_expired',
    'openvpn_client_certificate_rejected': 'certificate_invalid',
  };
  // Dates only: the certificate itself never enters Dart memory beyond
  // import. Known from the last activation the control plane returned.
  ({String deviceId, DateTime notAfter})? _openVpnCertificate;
  // The server refused that certificate when a tunnel used it.
  ({String deviceId, String trigger})? _openVpnCertificateRefusal;
  // The device whose renewal was requested and whose renewed certificate has
  // not connected yet, with the SHA-256 of the pending CSR it was requested
  // for. Persisted before /renew: the server may issue the certificate (and
  // revoke the previous one) without its answer ever arriving, and replaying
  // the same pending CSR is free.
  String? _openVpnRenewalRequestedDeviceId;
  String? _openVpnRenewalCsrSha256;
  // Measure command budgets and server waits independently of UTC dates.
  final Duration Function() _retryElapsed;
  // Keep the server's deadline even if it exceeds the command budget or
  // the user interrupts the command and tries again immediately.
  final _openVpnRequestsBlocked = <String, Duration>{};
  final _openVpnPendingUntil = <String, Duration>{};

  /// [cancellable] is false for a command that only disconnects: an explicit
  /// stop joins it instead of interrupting it. It cannot be derived from
  /// [initialState], since a location change starts by disconnecting and
  /// then reconnects. [fromStop] marks the disconnect of an explicit stop,
  /// the only command that may start while that stop is in progress or while
  /// the runtime state is unknown. [userConnect] marks a connection the user
  /// asked for, which ends what an earlier explicit stop suspended.
  /// [keepsLaunchRequest] marks a command that connects nothing by itself,
  /// after which the launch connection still runs.
  Future<void> _runConnectionCommand(
    Future<void> Function(int operationId) action, {
    VpnStatus? initialState,
    bool allowDuringUpdate = false,
    bool cancellable = true,
    _StopReason stopReason = _StopReason.localCleanup,
    bool fromStop = false,
    bool userConnect = false,
    bool keepsLaunchRequest = false,
  }) {
    if (_disposed ||
        (_isInstallingUpdate && !allowDuringUpdate) ||
        _deviceRegistry.cleanup != null ||
        _uninstallingNetworkExtension ||
        _session.isSigningOut ||
        _isRevokingCurrentDevice ||
        _preferenceWritesPending) {
      return Future<void>.value();
    }
    // Nothing else may start between the command a stop cancelled and the
    // disconnect of that stop.
    final stopping = _stopRequest;
    if (stopping != null && !fromStop) return stopping;
    // An account sign-in may replace the native identity: no command may
    // enroll or connect with the previous session's token meanwhile. On
    // macOS it may run over a tunnel or a kill switch that is up: only a
    // Disconnect goes through.
    if (_session.signInInProgress && !fromStop) return Future<void>.value();
    if (runtimeOwnedByAnotherUser) {
      errorMessage = _otherSessionMessage;
      notifyListeners();
      return Future<void>.value();
    }
    if (!keepsLaunchRequest) _cancelStartupAutoConnect();
    if (_runtimeVerificationPending && !fromStop) {
      return retryRuntimeVerification();
    }
    final running = _connectionCommand;
    if (running != null) return running;

    if (userConnect) {
      _cancelledLaunchEnrollment = null;
      _cancelAutomaticReconnect();
      _openVpnProfileRefusal = null;
      _userStoppedVpn = false;
      _stoppedTunnel = null;
      if (PlatformFeatures.systemVpnControls) {
        // The user ends a stop made outside the application: until this
        // request reaches the runner, it may still report that stop.
        _stoppedOutsideAppSettled = false;
        _stoppedOutsideAppOverridden = true;
      }
      // A new attempt can fail before enrollment (e.g. incompatible
      // protocol). A previous enrollment card must not hide that reason.
      deviceEnrollmentIssue = null;
      errorMessage = null;
      _dismissEndedLocationChange();
      // It installs the extension again.
      networkExtensionMessage = null;
      networkExtensionFailed = false;
      networkExtensionLoginItemFailed = false;
    }
    if (!cancellable) _joinSharedStop(stopReason);
    final firstState =
        initialState ??
        (requiresExplicitDisconnect
            ? VpnStatus.disconnecting
            : VpnStatus.preparing);
    final operationId = _connectionStateMachine.begin(firstState);
    _runtimeInteractionStarted = true;
    _diagnosticGeneration++;
    _diagnosticCandidate = null;
    _diagnosticOperation = firstState == VpnStatus.disconnecting
        ? 'disconnect'
        : 'connect';
    _connectionTargetLocation = selectedLocation;
    _nativeConnectionFailure = null;
    final completion = Completer<void>();
    _connectionCommand = completion.future;
    _connectionCommandCancellable = cancellable;
    _connectionRequestedByUser = userConnect;
    _slowReconnectAttempt = false;
    // macOS: every prepare and connect of a command the user did not ask
    // for (automatic reconnect, launch connection, migration) is an
    // automatic resume, which never undoes a stop made outside the
    // application: the runner refuses it with connection_cancelled.
    final automaticResume = PlatformFeatures.systemVpnControls && !userConnect;
    _wireguard.automaticResume = automaticResume;
    _openVpn.automaticResume = automaticResume;
    notifyListeners();
    unawaited(
      _diagnosticTraceSession.run(
        () => _executeConnectionCommand(operationId, action, completion),
      ),
    );
    return completion.future;
  }

  Future<void> _executeConnectionCommand(
    int operationId,
    Future<void> Function(int operationId) action,
    Completer<void> completion,
  ) async {
    // A native resume or a pending migration can use a different backend
    // from the user's saved choice. Only this command needs that override.
    final chosenProtocol = vpnProtocol;
    final protocolWasUnread = _preferences.protocolNeedsReload;
    try {
      try {
        await action(operationId);
        await _settleAbandonedConnection(operationId);
      } finally {
        await _settleUnderRetainedProtection(operationId);
        await _releaseIdleIpv4OnlyProtection(operationId: operationId);
      }
      if (!completion.isCompleted) completion.complete();
    } catch (error, stackTrace) {
      if (!completion.isCompleted) completion.completeError(error, stackTrace);
    } finally {
      _finishDiagnosticOperation(operationId);
      if (_nativeConnectionFailure?.operationId == operationId) {
        _nativeConnectionFailure = null;
      }
      _connectionStateMachine.finish(operationId);
      if (identical(_connectionCommand, completion.future)) {
        _connectionCommand = null;
        if (!_connectionCommandCancellable) _leaveSharedStop();
        if (protocolPreference != VpnProtocolPreference.automatic) {
          vpnProtocol = protocolWasUnread
              ? _preferences.preferredProtocol
              : chosenProtocol;
        }
        if (!_disposed &&
            activeProtocol != null &&
            vpnStatus == VpnStatus.connected) {
          // A session came up: the runner no longer reports an earlier stop
          // made outside the application.
          _stoppedOutsideAppOverridden = false;
          _scheduleStealthRefresh();
          if (_needsProfilePreparation) {
            _scheduleProfilePreparation();
          }
          if (savedSessionVerificationPending &&
              !_automaticReconnectInProgress) {
            unawaited(
              _safe<void>(_recoverSavedSession(allowAutoConnect: false)),
            );
          }
        }
        _connectionCommandCancellable = false;
        _connectionRequestedByUser = false;
        _connectionTargetLocation = null;
        // A verification that came due during the command did not run.
        if (_verifiesSavedSessionWhileBlocked || _launchChoiceMissing) {
          _scheduleSavedSessionVerificationRetry();
        }
        _refreshMissingDeviceOnDisplay();
        if (_bootstrapInvalidationDeferred) {
          _bootstrapInvalidationDeferred = false;
          if (!_disposed) {
            _refreshApiPath();
            refreshLocationsIfStale();
          }
        }
      }
      if (!_disposed) notifyListeners();
    }
  }

  /// A connection can give up without an outcome, for example when its device
  /// left the account during the attempt. Nothing runs any more: the native
  /// state is shown, or a failure the user can act on.
  Future<void> _settleAbandonedConnection(int operationId) async {
    bool abandoned() =>
        _acceptConnectionOperation(operationId) &&
        (vpnStatus == VpnStatus.preparing || vpnStatus == VpnStatus.connecting);
    if (!abandoned() ||
        await _restoreRetainedNetworkProtection(operationId: operationId) ||
        !abandoned()) {
      return;
    }
    _transitionConnection(operationId, VpnStatus.error);
    if (errorMessage == null) deviceEnrollmentIssue ??= _connectionFailedIssue;
  }

  Future<void> _releaseIdleIpv4OnlyProtection({
    required int operationId,
  }) async {
    final owner = _retainedProtectionProtocol;
    if (owner == null ||
        !ipv4OnlyEnabled ||
        killSwitchEnabled ||
        vpnStatus == VpnStatus.connected ||
        _retainedKillSwitchRequested ||
        _retainedProtectionRuntimeAbsent ||
        _nativeOwnedByAnotherUser ||
        _disconnectUnconfirmed ||
        _sharedStop?.release != null ||
        _stopRequest != null ||
        (_automaticReconnectTimer != null && !_quickReconnectsUsed) ||
        _migration.reconnectProtocol != null ||
        !_acceptConnectionOperation(operationId)) {
      return;
    }
    // Keep the prepared filter across protocol fallback and retries. Only a
    // completed command with no pending replacement can release it here.
    final cancelled = _connectCancelled(operationId);
    final partialMessage = errorMessage == _partialProtectionMessage;
    try {
      await _disconnectActiveTunnel();
      if (!_acceptConnectionOperation(operationId)) return;
      if (cancelled) {
        _markNativeDisconnected(operationId: operationId);
      } else if (partialMessage) {
        errorMessage = 'La connexion VPN s’est interrompue.';
      }
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      _retainedProtectionProtocol = owner;
      _disconnectUnconfirmed = true;
      errorMessage = _unknownProtectionMessage;
    }
  }

  bool _acceptConnectionOperation(int? operationId) =>
      _connectionStateMachine.owns(operationId);

  bool _isCurrentConnectionGeneration(int generation) =>
      !_disposed && _connectionStateMachine.generation == generation;

  bool _transitionConnection(int? operationId, VpnStatus state) =>
      _connectionStateMachine.transition(operationId, state);

  Future<void>? _invalidateConnectionOperation({VpnStatus? state}) {
    final running = _connectionCommand;
    _nativeConnectionFailure = null;
    _connectionStateMachine.invalidate(state: state);
    for (final check in _pendingPauses) {
      check();
    }
    return running;
  }

  /// Waits for the end of the [running] command, just invalidated. The
  /// native layer is strictly first in, first out: what follows this wait
  /// runs behind a connection that completed late. The service interrupts
  /// that connection first when it can (L-Cancel).
  Future<void> _endCancelledCommand(Future<void>? running) async {
    if (running == null) return;
    if (_connectionCommandCancellable) {
      await Future.wait([
        _safe<bool>(_wireguard.cancelConnect()),
        _safe<bool>(_openVpn.cancelConnect()),
      ]);
    }
    await _safe<void>(running);
  }

  /// Waits for [duration] between two requests, or less once [current] is
  /// false because the command was cancelled.
  Future<void> _pauseWhile(bool Function() current, Duration duration) async {
    if (!current()) return;
    final elapsed = Completer<void>();
    final timer = Timer(duration, elapsed.complete);
    void check() {
      if (!elapsed.isCompleted && !current()) {
        timer.cancel();
        elapsed.complete();
      }
    }

    _pendingPauses.add(check);
    try {
      await elapsed.future;
    } finally {
      _pendingPauses.remove(check);
      timer.cancel();
    }
  }

  void _recordNativeConnectionFailure(int? operationId, String code) {
    if (operationId != null && _acceptConnectionOperation(operationId)) {
      _nativeConnectionFailure = (operationId: operationId, code: code);
      if (_isOpenVpnProfileRefusal(code)) _openVpnProfileRefusal = code;
    }
  }

  bool _isOpenVpnProfileRefusal(String code) =>
      PlatformFeatures.isMacOS &&
      (code == 'openvpn_profile_rejected' ||
          code == 'openvpn_profile_crypto_failed');

  String? get _blockedOpenVpnProfileMessage {
    final refusal = _openVpnProfileRefusal;
    return refusal != null &&
            _retainedProtectionProtocol == VpnProtocol.openVpn &&
            !_userStoppedVpn &&
            !usesAnotherAccountsVpn
        ? _openVpnPlatformErrorMessage(refusal)
        : null;
  }

  /// Whether the current command [operationId] ended in a connect already
  /// settled by [_settleCancelledConnect].
  bool _connectCancelled(int operationId) {
    final failure = _nativeConnectionFailure;
    return _acceptConnectionOperation(operationId) &&
        failure != null &&
        failure.operationId == operationId &&
        failure.code == connectionCancelledCode;
  }

  /// The notice shown is a connect cancelled while its kill switch is kept:
  /// a calm outcome, which the notification area does not report as a
  /// failed connection.
  bool get connectCancelledWhileBlocked =>
      vpnStatus == VpnStatus.blocked &&
      errorMessage == connectionCancelledBlockedMessage;

  /// A dismissed Windows elevation prompt or an interrupted native connect
  /// ends the attempt without a failure alert, fallback or automatic retry.
  /// A prepared kill switch stays until explicit Disconnect, and
  /// [_restoreRetainedNetworkProtection] confirms what the runtime kept.
  Future<void> _settleCancelledConnect(
    int? operationId, {
    required String area,
    required PlatformException error,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    _recordNativeConnectionFailure(operationId, connectionCancelledCode);
    _cancelAutomaticReconnect();
    await DiagnosticLog.recordFailure(
      area: area,
      event: 'native_connect_cancelled',
      error: error,
    );
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    if (!await _restoreRetainedNetworkProtection(operationId: operationId)) {
      _markNativeDisconnected(operationId: operationId);
    }
  }

  bool takeSignInPrompt() {
    final pending = _pendingSignIn;
    _pendingSignIn = null;
    return pending != null;
  }

  /// The user stops the VPN: nothing connects by itself afterwards. On macOS,
  /// where the account signs in under the VPN, neither does a sign-in that
  /// was to resume a connection. Windows asks for this Disconnect before the
  /// sign-in, which still resumes.
  void _noteUserStop() {
    _userStoppedVpn = true;
    _stoppedTunnel = _sharedStop?.displayedTunnel;
    _userStopEpoch++;
    if (!PlatformFeatures.apiUnderKillSwitch) return;
    if (_pendingSignIn == _SignInPrompt.connect) {
      _pendingSignIn = _SignInPrompt.account;
    }
  }

  /// Changes with every stop that a sign-in window opened before it must not
  /// undo (see [_noteUserStop]).
  int get signInResumeEpoch =>
      PlatformFeatures.apiUnderKillSwitch ? _userStopEpoch : 0;

  /// The account gate can also be opened by a passive request (billing,
  /// devices, etc.). Only a request to connect can resume a VPN command.
  bool takeResumeConnectionAfterSignIn() {
    final resume = _pendingSignIn == _SignInPrompt.connect;
    return takeSignInPrompt() && resume;
  }

  VpnDevice? get penultimateDevice => _deviceRegistry.penultimate;

  bool get isLocationMigrationActive => _migration.isActive;

  bool isFavoriteLocation(Location location) =>
      _preferences.isFavorite(location);

  bool isRecentLocation(Location location) => _preferences.isRecent(location);

  LocationNames? _locationNames;
  LocationNames get locationNames {
    // Stealth may offer an already assigned server that no longer accepts
    // new devices. Keep it alongside all public names, even before renewal.
    final held = protocolPreference == VpnProtocolPreference.stealth
        ? _unlistedStealthLocation
        : null;
    var catalogue = held == null
        ? _locationsWithActivation
        : [...locations, held];
    // Admission can end while the tunnel is still up or its server is
    // still the saved choice. Name both without offering either again.
    for (final location in [
      if (tunnelLocationId != null) ?tunnelLocation,
      ?selectedLocation,
    ]) {
      if (!catalogue.any((item) => item.id == location.id)) {
        catalogue = [...catalogue, location];
      }
    }
    final cached = _locationNames;
    if (cached != null && cached.matches(catalogue)) return cached;
    return _locationNames = LocationNames(catalogue);
  }

  List<Location> get orderedLocations => _preferences.order(
    protocolPreference == VpnProtocolPreference.stealth
        ? _stealthLocations
        : _locationsWithActivation,
  );

  Future<void> initialize() async {
    if (_diagnosticNativeSince == null) {
      _diagnosticNativeSince = _now().toUtc();
      if (PlatformFeatures.isMacOS) {
        _diagnosticNativeBoundary = _diagnosticsBridge.beginDiagnosticSession();
      }
      _diagnosticTraceBoundary = DiagnosticLog.lineCount;
      _diagnosticRequestBoundary = DiagnosticLog.requestCount;
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('startup', 'initialize', 'begin');
    // A sign-out the server never confirmed is sent again (best effort,
    // never awaited, never throws).
    unawaited(_sessions.replayRevocations());
    unawaited(_observeApplicationLocation());
    try {
      await _initialize();
      _traceControllerPhase(
        'startup',
        'initialize',
        'completed',
        code: _disposed ? 'cancelled' : 'initialized',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'startup',
        'initialize',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    }
  }

  Future<void> _initialize() async {
    await _preferences.load();
    _startupAutoConnectRequested = _preferences.savedAutoConnectOnLaunch;
    _traceControllerPhase('startup', 'native_preferences', 'begin');
    _preferences.configureNative(_wireguard, _openVpn);
    _traceControllerPhase('startup', 'native_preferences', 'completed');
    _traceControllerPhase('startup', 'connectivity_listener', 'begin');
    _window.startConnectivityListener(_handleWindowsConnectivityEvent);
    _windowListenerStarted = true;
    _traceControllerPhase('startup', 'connectivity_listener', 'completed');
    await _preferences.loadLanguage();
    final savedLocation = await _readLaunchLocation();
    if (savedLocation != null) {
      _restoreStoredChoice(savedLocation);
    }
    currentDeviceId = await _traceOptionalLoad<String?>(
      _readDeviceBinding(),
      stage: 'stored_device_binding',
    );
    await _loadDeviceRemovals();
    await _loadOpenVpnRenewalRequest();
    final startupSessionEpoch = _session.epoch;
    bool currentStartupSession() =>
        !_disposed &&
        !_session.isSigningOut &&
        startupSessionEpoch == _session.epoch;
    final token = await _readSavedSessionToken();
    if (currentStartupSession()) {
      _session.validationPending = token != null || _session.storageUnavailable;
    }
    // Resolve native protection before making GUI API requests. A retained
    // lock may outlive this window, and only the native cache can resume it.
    final runtimeClock = Stopwatch()..start();
    _traceControllerPhase('startup', 'runtime_observation', 'begin');
    await Future.wait([_loadProtocolRuntimes(), _loadTunnelState()]);
    if (currentStartupSession() && token != null) {
      await _loadStealthCache();
    }
    // Preserve only the launch request that was deferred by an unavailable
    // service. A later preference change or an explicit retry is not a request
    // to connect automatically.
    // A connectivity hint received during this startup deferred it too (see
    // [_handleWindowsConnectivityEvent]).
    if (currentStartupSession()) {
      if (token == null) _cancelStartupAutoConnect();
      _deferredStartupAutoConnect =
          _canAutoConnectOnLaunch &&
          (_deferredStartupAutoConnect ||
              (_runtimeVerificationPending &&
                  _runtimeVerificationFailureCode == 'broker_unavailable'));
    }
    _traceControllerPhase(
      'startup',
      'runtime_observation',
      'completed',
      code: _runtimeVerificationPending ? 'verification_pending' : 'observed',
      durationMs: runtimeClock.elapsedMilliseconds,
    );
    if (_disposed) return;
    final retainedProtocol = switch (_retainedProtectionProtocol) {
      VpnProtocol.wireGuard
          when protocolPreference == VpnProtocolPreference.stealth =>
        VpnProtocol.stealth,
      // macOS names the last protocol tried, Stealth after the attempts of
      // Automatic, but resumes the last connection that succeeded. WireGuard
      // is asked for: with another one, there is only nothing to resume.
      VpnProtocol.stealth
          when PlatformFeatures.extensionKeepsConnection &&
              killSwitchEnabled &&
              protocolPreference == VpnProtocolPreference.automatic =>
        VpnProtocol.wireGuard,
      final owner => owner,
    };
    if (currentStartupSession() &&
        token == null &&
        !_session.storageUnavailable &&
        requiresExplicitDisconnect) {
      // A sign-out stops the VPN: the account of this one ended without it.
      _suspendDiagnostics(purge: false);
      _session.expired = true;
    }
    final deadTunnel =
        retainedProtocol != null && await _retainsDeadTunnel(retainedProtocol);
    if (currentStartupSession() &&
        (token != null ||
            (retainedProtocol != null &&
                _resumesWithoutAccount(retainedProtocol))) &&
        automaticReconnectEnabled &&
        !usesAnotherAccountsVpn &&
        retainedProtocol != null &&
        (vpnStatus == VpnStatus.blocked || deadTunnel)) {
      _automaticReconnectIntent = retainedProtocol;
      if (_openVpnStillRetries(retainedProtocol)) {
        _scheduleAutomaticReconnect(delay: _openVpnRetryCheck);
      } else if (!_retainedProtectionRuntimeAbsent) {
        // With no runtime process, the resume would start one: the intent
        // waits for the tunnel monitor to observe a runtime instead.
        await _runConnectionCommand(
          (operationId) => _performAutomaticReconnect(
            operationId,
            protocol: retainedProtocol,
          ),
          initialState: VpnStatus.preparing,
        );
      }
    }
    // On macOS the extension's relay reaches the API through its kill
    // switch: a blocked window loads the account too, and can retry.
    if ((vpnStatus != VpnStatus.blocked ||
            PlatformFeatures.apiUnderKillSwitch) &&
        !_disconnectUnconfirmed &&
        !_runtimeVerificationPending) {
      await Future.wait([
        refreshLocations(savedLocation),
        _loadProfile(token, expectedSessionEpoch: startupSessionEpoch),
      ]);
      if (currentStartupSession() && profile != null) {
        await refreshDevices();
        await _resumeStoredLocationMigration();
      }
    } else {
      // Keep the saved token for validation after protection is restored or
      // explicitly released. Do not send requests into a known/unknown lock
      // (on Windows, where nothing relays them through the kill switch).
      isLoadingLocations = false;
      apiReachable = false;
      devicesReachable = false;
      _traceControllerPhase(
        'startup',
        'initial_remote_data',
        'deferred',
        code: _runtimeVerificationPending
            ? 'runtime_verification_pending'
            : 'retained_protection',
      );
    }
    isInitialized = true;
    // A hint received after the startup assignment above may have deferred
    // a launch connection for a session that does not exist: nothing is left
    // for a later retry to start after a manual sign-in.
    if (profile == null && !savedSessionVerificationPending) {
      _cancelStartupAutoConnect();
    } else if (_canAutoConnectOnLaunch &&
        vpnStatus == VpnStatus.disconnected &&
        (savedSessionVerificationPending ||
            !apiReachable ||
            isLocationMigrationActive ||
            _connectionChoicesPending)) {
      // The launch connection waits for the account, for the catalogue
      // before quickConnect chooses a server, or for the end of a server
      // change that an earlier run left unfinished.
      _deferredStartupAutoConnect = true;
    }
    _scheduleRuntimeVerificationRetry();
    _scheduleSavedSessionVerificationRetry();
    _startTunnelHealthMonitoring();
    notifyListeners();
    // An unavailable update endpoint never blocks account or VPN startup.
    if (PlatformFeatures.inAppUpdates) {
      unawaited(updates.checkForUpdates());
    } else {
      // No update check loads the installation mode: read it now, so that
      // the Quit dialog and the menu bar know the VPN outlives the window.
      unawaited(updates.ensureInstallationMode());
    }
    if (currentStartupSession() &&
        _canAutoConnectOnLaunch &&
        ((apiReachable && profile != null) || canResumeOffline) &&
        vpnStatus == VpnStatus.disconnected &&
        !isLocationMigrationActive &&
        !_connectionChoicesPending &&
        !isConnectionBusy) {
      await _startQuickConnect(requestedByUser: false);
    }
  }

  /// Without the kill switch, macOS keeps the session of a tunnel that no
  /// longer works, routes included, and nothing else brings it back. An
  /// extension that does not answer proves nothing.
  Future<bool> _retainsDeadTunnel(VpnProtocol protocol) async =>
      PlatformFeatures.silentTunnelKeepsRoutes &&
      vpnStatus == VpnStatus.error &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      await _safe<bool>(_isTunnelStillConnected(protocol)) == false;

  static const _openVpnRetryCheck = Duration(seconds: 5);

  /// macOS, without the kill switch: OpenVPN itself goes on retrying the
  /// server it lost, and its routes hold the traffic meanwhile. An automatic
  /// attempt would stop it first and, if it failed too, end the session and
  /// let the traffic out. The idle observer reads the tunnel that works
  /// again, or the end of the engine. Automatic still looks for a protocol
  /// that this network lets through.
  bool _openVpnStillRetries(VpnProtocol protocol) {
    if (!PlatformFeatures.silentTunnelKeepsRoutes ||
        protocol != VpnProtocol.openVpn ||
        (!_preferences.protocolNeedsReload &&
            protocolPreference != VpnProtocolPreference.openVpn) ||
        killSwitchEnabled ||
        vpnStatus != VpnStatus.error ||
        _retainedProtectionProtocol != VpnProtocol.openVpn ||
        _failedLocationChange != null) {
      return false;
    }
    final session = _nativeProtectionStates[VpnProtocol.openVpn];
    if (session == null ||
        !session.active ||
        session.killSwitch ||
        session.runtimeAbsent ||
        session.phase != 'tunnel') {
      return false;
    }
    final chosen = _locationChosenWhileDown;
    return chosen == null
        ? _openVpnCertificateUsable
        : _lostTunnelLeadsTo(chosen, VpnProtocol.openVpn);
  }

  /// Whether the engine of the [lost] tunnel, which goes on trying, can still
  /// reach [location] by itself.
  bool _lostTunnelLeadsTo(Location location, VpnProtocol lost) =>
      location.id == _knownTunnelLocationIds[lost] &&
      (lost != VpnProtocol.openVpn || _openVpnCertificateUsable);

  /// The certificate of this device neither expired nor was refused, as far
  /// as this window knows.
  bool get _openVpnCertificateUsable {
    final deviceId = currentDeviceId;
    final renewal = deviceId == null ? null : _openVpnRenewalTrigger(deviceId);
    return renewal == null || renewal == 'automatic';
  }

  /// Whether the engine of a lost tunnel, still running, prevents the
  /// connection to [_requestedLocation]. That of AmneziaWG refuses OpenVPN. On
  /// macOS its routes also hold the requests to the service, which any other
  /// connection needs without a stored activation: the relay answers only
  /// once the engine has stopped.
  bool _lostTunnelInTheWay(VpnProtocol? forcedProtocol) {
    final lost = _retainedProtectionProtocol;
    if (activeProtocol != null || lost == null) return false;
    if (lost == VpnProtocol.amneziaWg) return true;
    final location = _requestedLocation;
    final protocol = _protocolForConnection(forcedProtocol: forcedProtocol);
    return PlatformFeatures.protocolsShareSession &&
        _nativeProtectionStates[lost.nativeOwner]?.phase == 'tunnel' &&
        location != null &&
        (protocol?.nativeOwner != lost.nativeOwner ||
            !_lostTunnelLeadsTo(location, lost)) &&
        _offlineActivation(location, forced: forcedProtocol) == null;
  }

  /// Stops the engine of the lost tunnel. The kill switch keeps blocking.
  /// Without it nothing has to: the macOS session ends, as for any change of
  /// server.
  Future<void> _stopLostTunnel() {
    if (PlatformFeatures.protocolsShareSession &&
        !_preparesConnectionNetworkProtection &&
        !_retainedKillSwitchRequested) {
      return _disconnectActiveTunnel();
    }
    return _changingApiPath(
      _retainedProtectionProtocol?.nativeOwner == VpnProtocol.openVpn
          ? _openVpn.suspendForMigration()
          : _wireguard.suspendForMigration(),
    );
  }

  Future<void> _loadProtocolRuntimes() async {
    final stealthRuntime = _safe(
      _wireguard.stealthEngineVersion().timeout(const Duration(seconds: 2)),
    );
    final amneziaWgRuntime = _safe(
      _wireguard.isAmneziaWgAvailable().timeout(const Duration(seconds: 2)),
    );
    _amneziaWgRuntimeProbe = amneziaWgRuntime;
    final clock = Stopwatch()..start();
    _traceControllerPhase('runtime_state', 'openvpn_availability', 'begin');
    try {
      openVpnRuntimeAvailable = await _openVpn.isAvailable();
      _traceControllerPhase(
        'runtime_state',
        'openvpn_availability',
        'completed',
        code: openVpnRuntimeAvailable ? 'available' : 'unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'runtime_state',
        'openvpn_availability',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      openVpnRuntimeAvailable = false;
    }
    _amneziaWgRuntimeAvailable = await amneziaWgRuntime ?? false;
    _stealth.version = await stealthRuntime;
    _amneziaWgRuntimeProbe = null;
    if (!_disposed) notifyListeners();
  }

  Future<T?> _safe<T>(Future<T> action) async {
    try {
      return await action;
    } catch (_) {
      return null;
    }
  }

  // Tracing is best-effort and records fixed phase names and bounded metadata.
  // It must not change the optional-load fallback or persist returned values.
  Future<T?> _traceOptionalLoad<T>(
    Future<T> action, {
    required String stage,
    String area = 'startup',
  }) => traceOptionalLoad(action, stage: stage, area: area);

  void _traceControllerPhase(
    String area,
    String stage,
    String event, {
    String? code,
    int? durationMs,
  }) => traceControllerPhase(
    area,
    stage,
    event,
    code: code,
    durationMs: durationMs,
  );

  void _traceControllerFailure(
    String area,
    String stage,
    Object error, {
    String event = 'failed',
    int? durationMs,
  }) => traceControllerFailure(
    area,
    stage,
    error,
    event: event,
    durationMs: durationMs,
  );

  /// Requests a new confirmation e-mail from the e-mail confirmation card.
  Future<void> resendVerificationEmail() async {
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        isResendingVerificationEmail) {
      return;
    }
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    bool current() =>
        _verificationEmailEpoch == sessionEpoch &&
        _isCurrentSession(sessionEpoch, userId);
    _verificationEmailEpoch = sessionEpoch;
    verificationEmailNotice = null;
    verificationEmailRetryAfterSeconds = null;
    notifyListeners();
    const failed = 'L’e-mail n’a pas pu être envoyé. Réessayez plus tard.';
    String notice;
    int? retryAfter;
    try {
      final token = userId == null ? null : await _safe(_accessToken());
      if (!current()) return;
      if (token == null) {
        notice = 'Connectez-vous à votre compte avant de vous connecter.';
      } else {
        await _api.resendVerificationEmail(token);
        notice = 'E-mail envoyé. Ouvrez le lien qu’il contient, puis réessayez de vous connecter.';
      }
    } on ApiException catch (error) {
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        await _expireLocalSession();
        return;
      }
      retryAfter = error.errorCode == 'verification_email_cooldown'
          ? error.retryAfterSeconds
          : null;
      notice = retryAfter == null ? failed : 'Un e-mail vient d’être envoyé. Vous pourrez en demander un autre dans {seconds} s.';
    } catch (_) {
      notice = failed;
    }
    if (!current()) return;
    _verificationEmailEpoch = null;
    verificationEmailNotice = notice;
    verificationEmailRetryAfterSeconds = retryAfter;
    notifyListeners();
  }

  Future<VpnProtocol?> _networkProtectionOwner({String? tracePrefix}) async {
    final generation = _connectionStateMachine.generation;
    final unanswered = _retainedRuleUnanswered;
    final wireGuardActive = await _nativeProtectionActive(
      VpnProtocol.wireGuard,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_wireguard_protection',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    final openVpnActive = await _nativeProtectionActive(
      VpnProtocol.openVpn,
      tracePrefix: tracePrefix == null
          ? null
          : '${tracePrefix}_openvpn_protection',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    if (PlatformFeatures.protocolsShareSession && openVpnActive == true) {
      // The OpenVPN snapshot is the later one in a shared-session switch.
      return VpnProtocol.openVpn;
    }
    if (wireGuardActive == true) {
      return _observedWireGuardBackend() ?? await _wireGuardBackend();
    }
    if (openVpnActive == true) return VpnProtocol.openVpn;

    // A transient broker query must not make a known fail-closed state appear
    // unprotected. An explicit false response still clears the remembered
    // owner once the native service confirms the filters are gone.
    if (_retainedProtectionProtocol?.nativeOwner == VpnProtocol.wireGuard &&
        wireGuardActive == null) {
      return _retainedProtectionProtocol;
    }
    if (_retainedProtectionProtocol == VpnProtocol.openVpn &&
        openVpnActive == null) {
      return _retainedProtectionProtocol;
    }
    // Another account of this Mac turned the rule off: an attempt would undo it.
    if (unanswered && _armedRuleOwner == null) _cancelAutomaticReconnect();
    return null;
  }

  /// macOS reports the backend in the same snapshot as the protection.
  VpnProtocol? _observedWireGuardBackend() {
    if (!PlatformFeatures.protocolsShareSession) return null;
    final snapshot = _nativeProtectionStates[VpnProtocol.wireGuard];
    if (snapshot == null || !snapshot.active) return null;
    return switch (snapshot.sessionOwner) {
      'wireguard' => VpnProtocol.wireGuard,
      'amneziawg' => VpnProtocol.amneziaWg,
      'stealth' => VpnProtocol.stealth,
      _ => null,
    };
  }

  Future<VpnProtocol> _wireGuardBackend() async {
    final possiblyStealth =
        activeProtocol == VpnProtocol.stealth ||
        _retainedProtectionProtocol == VpnProtocol.stealth ||
        protocolPreference == VpnProtocolPreference.stealth;
    final possiblyAmneziaWg =
        activeProtocol == VpnProtocol.amneziaWg ||
        _retainedProtectionProtocol == VpnProtocol.amneziaWg ||
        // macOS names no protocol for a rule without a session.
        ((activeProtocol ?? _retainedProtectionProtocol) == null &&
            protocolPreference == VpnProtocolPreference.amneziaWg);
    if (possiblyStealth ||
        possiblyAmneziaWg ||
        _amneziaWgRuntimeAvailable ||
        (await _amneziaWgRuntimeProbe ?? false)) {
      final protocol = await _safe(
        _wireguard.activeProtocol().timeout(const Duration(seconds: 2)),
      );
      if (protocol != null) return protocol;
    }
    if (possiblyStealth) return VpnProtocol.stealth;
    return possiblyAmneziaWg ? VpnProtocol.amneziaWg : VpnProtocol.wireGuard;
  }

  /// A connect or replay can already have returned to standby by the time
  /// its reply arrives. Read the current engine and phase before publishing
  /// anything, including after recovering a lost command reply.
  Future<VpnProtocol?> _acceptNativeTunnel(
    VpnProtocol protocol,
    int? operationId, {
    bool replay = false,
    bool observedHealthy = false,
  }) async {
    final generation = _connectionStateMachine.generation;
    bool current() =>
        _isCurrentConnectionGeneration(generation) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return null;
    final fresh = !replay && !observedHealthy;
    final running = PlatformFeatures.protocolsShareSession
        ? await _confirmSharedConnection(
            protocol,
            operationId,
            current: current,
            fresh: fresh,
            observedHealthy: observedHealthy,
          )
        : protocol;
    if (!current() || running == null) return null;
    final requested = fresh && running == protocol && !usesAnotherAccountsVpn;
    if (!_markNativeConnected(
      running,
      operationId: operationId,
      cached: !requested,
      localReplay: replay && running == protocol,
    )) {
      return null;
    }
    // A native replay can still use an earlier admission. Only a fresh
    // connection to this server supersedes its refusal across restarts.
    final admitted = tunnelLocationId;
    final saved = _migration.savedChoice;
    if (requested &&
        admitted != null &&
        (admitted == _fullLocationId ||
            (saved?.id == admitted && saved?.refused == true))) {
      if (_fullLocationId == admitted) _fullLocationId = null;
      _restoreStealthSelection();
      await _saveLocationRefusal(admitted, refused: false);
      if (!current()) return null;
    }
    return running;
  }

  Future<VpnProtocol?> _confirmSharedConnection(
    VpnProtocol protocol,
    int? operationId, {
    required bool Function() current,
    required bool fresh,
    required bool observedHealthy,
  }) async {
    final family = protocol.nativeOwner;
    var healthy = observedHealthy ? true : await _readFamilyHealth(family);
    if (!current()) return null;
    if (healthy == null) {
      healthy = await _readFamilyHealth(family);
      if (!current()) return null;
    }
    var present = await _nativeProtectionActive(family);
    if (!current()) return null;
    var status = _nativeProtectionStates[family];
    if (present != false &&
        healthy == true &&
        (status == null ||
            (status.phase == 'prepared' && status.sessionOwner == null))) {
      // A missed provider reply also looks like an ownerless standby.
      present = await _nativeProtectionActive(family);
      if (!current()) return null;
      status = _nativeProtectionStates[family];
    }
    if (_stoppedOutsideAppObserved) {
      _settleStoppedOutsideApp(operationId: operationId);
      return null;
    }
    // The presence-only fallback can also disprove the earlier health read.
    if (present == false) {
      // The session may have ended or changed families while the reply
      // was in flight. Observe both before yielding to on-demand recovery.
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
      );
      if (!current()) return null;
      if (_stoppedOutsideAppObserved) {
        _settleStoppedOutsideApp(operationId: operationId);
      } else if (!retained) {
        _markNativeDisconnected(operationId: operationId);
        _noteSessionEnded(_tunnelInterruption);
        if (fresh && !_automaticReconnectInProgress) {
          _rememberTunnelLoss(protocol, foreign: false);
          _scheduleAutomaticReconnect();
        }
      } else if (vpnStatus == VpnStatus.connected || usesAnotherAccountsVpn) {
        _cancelAutomaticReconnect();
      }
      return null;
    }
    // Only a new connect has its own reply about unrouted ranges. With a
    // healthy engine and no snapshot we can show it with unknown coverage.
    if (fresh && healthy == true && status == null) return protocol;
    // OpenVPN has one engine. Older runners can identify it by channel
    // alone. An ownerless standby without an applied plan can also be a
    // missed provider reply.
    final VpnProtocol? owner;
    if (family == VpnProtocol.openVpn) {
      final legacyOwner =
          status != null &&
          status.sessionOwner == null &&
          (status.phase == 'tunnel' || status.planConfirmed);
      owner = status?.sessionOwner == 'openvpn' || legacyOwner
          ? VpnProtocol.openVpn
          : null;
    } else {
      // Older runners may omit the owner. A new command or an explicit
      // engine check identifies it. A replay may have changed backends.
      final knownBackend =
          status != null &&
          status.sessionOwner == null &&
          ((status.phase == 'prepared' && status.planConfirmed) ||
              ((fresh || observedHealthy) && status.phase == 'tunnel'));
      owner = _observedWireGuardBackend() ?? (knownBackend ? protocol : null);
    }
    if (status?.ownedByAnotherUser == true) _cancelAutomaticReconnect();
    if (status?.phase == 'tunnel' &&
        ((owner != null && owner != protocol) || status!.ownedByAnotherUser)) {
      // Even a replay can have sampled the outgoing desktop's engine.
      healthy = await _readFamilyHealth(family);
      if (!current()) return null;
    }
    final tunnel = healthy == true && status?.phase == 'tunnel';
    if (tunnel && owner != null) return owner;
    if (tunnel && family == VpnProtocol.wireGuard) {
      // Older runners report only the family in the protection snapshot.
      if (!_amneziaWgRuntimeAvailable && vpnProtocol == VpnProtocol.wireGuard) {
        return VpnProtocol.wireGuard;
      }
      final backend = await _safe(
        _wireguard.activeProtocol().timeout(const Duration(seconds: 2)),
      );
      if (!current()) return null;
      if (backend != null) return backend;
    }
    if ((healthy == true && owner == null) ||
        (healthy == null && status?.phase == 'tunnel')) {
      // The passive monitor can adopt this tunnel once both reads answer.
      // Another prepare in the meantime would stop a working tunnel.
      _cancelAutomaticReconnect();
    }
    _retainedProtectionProtocol = owner;
    _disconnectUnconfirmed = owner == null || healthy == null;
    final blocked = !_disconnectUnconfirmed && _retainedProtectionBlocksTraffic;
    _transitionConnection(
      operationId,
      blocked ? VpnStatus.blocked : VpnStatus.error,
    );
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    errorMessage = _disconnectUnconfirmed
        ? _unknownProtectionMessage
        : blocked
        ? fresh
              ? _connectionFailedBlockedMessage
              : _reconnectionFailedBlockedMessage
        : _partialProtectionMessage;
    if (fresh &&
        !_automaticReconnectInProgress &&
        !_disconnectUnconfirmed &&
        owner == protocol) {
      _rememberTunnelLoss(protocol, foreign: usesAnotherAccountsVpn);
      _scheduleAutomaticReconnect();
    }
    return null;
  }

  Future<bool?> _nativeProtectionActive(
    VpnProtocol protocol, {
    String? tracePrefix,
  }) async {
    final reading = await _readNativeProtection(
      protocol,
      tracePrefix: tracePrefix,
    );
    if (reading == null ||
        !_isCurrentConnectionGeneration(reading.generation)) {
      return null;
    }
    _publishNativeProtection(protocol, reading.status, reading.active);
    return reading.active;
  }

  Future<({int generation, NetworkProtectionStatus? status, bool? active})?>
  _readNativeProtection(VpnProtocol protocol, {String? tracePrefix}) async {
    final generation = _connectionStateMachine.generation;
    final status = await _readNativeState<NetworkProtectionStatus>(
      protocol == VpnProtocol.wireGuard
          ? _wireguard.networkProtectionStatus()
          : _openVpn.networkProtectionStatus(),
      traceStage: tracePrefix == null ? null : '${tracePrefix}_snapshot',
    );
    if (!_isCurrentConnectionGeneration(generation)) return null;
    // An older/unavailable status endpoint may still expose filter presence.
    // That bit preserves a stop action, never a claim of full protection.
    final active =
        status?.active ??
        await _readNativeState<bool>(
          protocol == VpnProtocol.wireGuard
              ? _wireguard.isNetworkProtectionActive()
              : _openVpn.isNetworkProtectionActive(),
          traceStage: tracePrefix == null ? null : '${tracePrefix}_fallback',
        );
    return (generation: generation, status: status, active: active);
  }

  void _publishNativeProtection(
    VpnProtocol protocol,
    NetworkProtectionStatus? status,
    bool? active,
  ) {
    _nativeProtectionStates[protocol] = status;
    _nativeProtectionPresence[protocol] = active;
    if (PlatformFeatures.protocolsShareSession && status?.active == true) {
      // The two channel reads can straddle a switch. Once the other family
      // has taken over, its predecessor cannot still describe the user or
      // the kill switch. A presence-only fallback cannot establish this.
      final other = protocol == VpnProtocol.openVpn
          ? VpnProtocol.wireGuard
          : VpnProtocol.openVpn;
      final previous = _nativeProtectionStates[other];
      if (previous != null && (previous.active || previous.stoppedOutsideApp)) {
        _nativeProtectionStates.remove(other);
        _nativeProtectionPresence[other] = false;
      }
    }
    if (PlatformFeatures.sharedVpnConfiguration && status != null) {
      // Check passive replacements before publishing even a healthy tunnel.
      // During a command its own result determines the server, including
      // when resuming the configuration it saved earlier.
      if (status.ownedByAnotherUser) {
        _forgetTunnelDetails();
      } else if (status.active && !_nativeOperationBusy) {
        if (_replacesKnownTunnel(status.sessionGeneration)) {
          _forgetTunnelDetails();
        }
        if (activeProtocol?.nativeOwner == protocol) {
          // Keep the new identity even when its server is unknown.
          _knownTunnel = _displayedTunnel ?? _knownTunnel;
        }
      }
    }
    if (status != null) {
      _runtimeAbsentObserved = status.runtimeAbsent;
      _noteStoppedOutsideApp(status.stoppedOutsideApp);
      _noteOnDemandRule(protocol, status);
    }
    if (active == true) _runtimeInteractionStarted = true;
  }

  // These local traces deliberately use a separate area from automatic report
  // hooks. Only fixed stages, tri-state values and platform error codes enter
  // the log; exception messages/details and native payloads never do.
  void _traceNativeState(String stage, bool? value, {int? durationMs}) {
    unawaited(
      DiagnosticLog.record(
        area: 'runtime_state',
        event: stage,
        stage: stage,
        durationMs: durationMs,
        code: value == null
            ? 'unknown'
            : value
            ? 'true'
            : 'false',
      ),
    );
  }

  void _traceNativeStateFailure(String stage, Object error, {int? durationMs}) {
    if (_collectingStartupState) {
      _runtimeVerificationFailureCode ??= switch (error) {
        PlatformException() => error.code,
        MissingPluginException() => 'missing_plugin',
        FormatException() => 'invalid_response',
        _ => 'unknown_error',
      };
      if (error is PlatformException && error.details is Map) {
        final code = (error.details as Map)['win32_error'];
        if (code is int && code >= 0 && code <= 0xffffffff) {
          _runtimeVerificationWindowsError ??= code;
        }
      }
    }
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: '${stage}_failed',
        stage: stage,
        error: error,
        durationMs: durationMs,
      ),
    );
  }

  Future<T?> _readNativeState<T>(Future<T> action, {String? traceStage}) async {
    final clock = Stopwatch()..start();
    if (traceStage != null) {
      _traceControllerPhase('runtime_state', traceStage, 'begin');
    }
    try {
      final value = await action;
      if (traceStage != null) {
        _traceNativeState(traceStage, switch (value) {
          bool() => value,
          NetworkProtectionStatus() => value.active,
          _ => null,
        }, durationMs: clock.elapsedMilliseconds);
      }
      return value;
    } catch (error) {
      if (traceStage != null) {
        _traceNativeStateFailure(
          traceStage,
          error,
          durationMs: clock.elapsedMilliseconds,
        );
        _traceNativeState(traceStage, null);
      }
      return null;
    }
  }

  bool get _retainedProtectionBlocksTraffic =>
      _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner]
          ?.blocksTraffic ??
      false;

  /// A scoped kill switch can carry a retry through the extension's relay
  /// even when the acknowledged plan deliberately leaves some routes direct.
  bool get _retainedKillSwitchVerified =>
      _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner]
          ?.confirmedKillSwitch ??
      false;

  /// macOS: no session answers the rule of this account's kill switch. An
  /// attempt interrupts no tunnel, and leaves the rule on as long as the kill
  /// switch is on here.
  bool get _retainedRuleUnanswered =>
      killSwitchEnabled &&
      !usesAnotherAccountsVpn &&
      (_nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner]
              ?.blockedWithoutSession ??
          false);

  /// Whether an attempt can start without a Disconnect.
  bool get _retainedProtectionAllowsRetry =>
      _retainedKillSwitchVerified || _retainedRuleUnanswered;

  // An unconfirmed or scoped kill switch is still a request to retain it.
  // A standby may be released as IPv4-only only after an explicit "off".
  bool get _retainedKillSwitchRequested {
    final owner = _retainedProtectionProtocol;
    if (owner == null) return false;
    final status = _nativeProtectionStates[owner.nativeOwner];
    if (!PlatformFeatures.sharedVpnConfiguration) {
      return _retainedProtectionBlocksTraffic;
    }
    return status == null || status.killSwitch;
  }

  bool get _retainedPlanUnknown {
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    return status == null ||
        (PlatformFeatures.sharedVpnConfiguration &&
            (!status.planConfirmed ||
                (status.killSwitch && !status.killSwitchVerified) ||
                (!status.killSwitch &&
                    status.phase == 'prepared' &&
                    status.appliedIpv4Only != true)));
  }

  String get _partialProtectionMessage {
    // Without the account, only the automatic attempts can try again.
    if (_retainedRuleUnanswered &&
        (profile != null || automaticReconnectEnabled)) {
      return 'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';
    }
    final status =
        _nativeProtectionStates[_retainedProtectionProtocol?.nativeOwner];
    if (status == null || _retainedPlanUnknown) {
      return 'L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
    }
    // Without the kill switch, a tunnel-phase policy left by a lost tunnel
    // still blocks everything outside it, for the few seconds the service
    // takes to release it: not a partial protection. On macOS nothing
    // releases it while the server is silent.
    if (!status.killSwitch &&
        status.phase == 'tunnel' &&
        !status.runtimeAbsent) {
      if (PlatformFeatures.silentTunnelKeepsRoutes) {
        return 'Le serveur VPN ne répond plus. Le trafic du VPN reste bloqué jusqu’à ce que le serveur réponde ou que vous vous déconnectiez.';
      }
      return 'La connexion VPN s’est interrompue. Sans kill switch, le trafic reste bloqué quelques secondes, puis passe sans protection VPN.';
    }
    return 'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
  }

  Future<bool> _restoreRetainedNetworkProtection({
    int? operationId,
    int? expectedGeneration,
    String? message,
  }) async {
    final generation = expectedGeneration ?? _connectionStateMachine.generation;
    final sessionEpoch = _session.epoch;
    final endpointResolutionFailed =
        operationId != null &&
        _nativeConnectionFailure?.operationId == operationId &&
        _nativeConnectionFailure?.code == 'endpoint_resolution_failed';
    bool superseded() =>
        !_isCurrentConnectionGeneration(generation) ||
        sessionEpoch != _session.epoch ||
        !_acceptConnectionOperation(operationId);
    if (superseded()) return false;
    // A tunnel that still runs is shown connected: a failed preparation,
    // suspension, renewal or reconnection over a working tunnel is never
    // shown as blocked or failed while traffic flows through it.
    final runningTunnel = await _runningTunnelProtocol();
    if (superseded()) return false;
    if (runningTunnel != null) {
      return _restoreRunningTunnel(runningTunnel, operationId: operationId);
    }
    final owner = await _networkProtectionOwner();
    if (superseded()) return false;
    _retainedProtectionProtocol = owner;
    if (owner == null) {
      if (!_nativeOwners.any(
        (protocol) => _nativeProtectionPresence[protocol] == null,
      )) {
        return false;
      }
      // An unknown protection is not an absent one: it may still block
      // traffic, so the state keeps its explicit Disconnect.
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      _disconnectUnconfirmed = true;
      activeProtocol = null;
      tunnelLocationId = null;
      connectedAt = null;
      errorMessage = runtimeOwnedByAnotherUser
          ? _otherSessionMessage
          : _unknownProtectionMessage;
      return true;
    }
    final fullyBlocked = _retainedProtectionBlocksTraffic;
    if (!_transitionConnection(
      operationId,
      fullyBlocked ? VpnStatus.blocked : VpnStatus.error,
    )) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    errorMessage = runtimeOwnedByAnotherUser
        ? _otherSessionMessage
        : fullyBlocked
        ? message ?? _connectionFailedBlockedMessage
        : ipv4OnlyEnabled && !killSwitchEnabled && errorMessage != null
        ? errorMessage
        : _partialProtectionMessage;
    if (endpointResolutionFailed && !runtimeOwnedByAnotherUser) {
      errorMessage = fullyBlocked
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. Le kill switch bloque toujours le trafic réseau. Réessayez lorsque le réseau est disponible.'
          : _retainedPlanUnknown
          ? 'Le nom du serveur WireGuard n’a pas pu être résolu. L’état complet de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.'
          : 'Le nom du serveur WireGuard n’a pas pu être résolu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';
    }
    final failure = _nativeConnectionFailure;
    // A connect the service cancelled is no failure: its prepared kill
    // switch stays until the explicit Disconnect, and says so calmly.
    if (!runtimeOwnedByAnotherUser &&
        fullyBlocked &&
        failure?.operationId == operationId &&
        failure?.code == connectionCancelledCode) {
      errorMessage = connectionCancelledBlockedMessage;
    }
    if (!runtimeOwnedByAnotherUser &&
        failure?.operationId == operationId &&
        failure?.code == 'wireguard_ipv4_unavailable') {
      errorMessage = _wireGuardPlatformErrorMessage(failure!.code);
    }
    if (fullyBlocked &&
        !runtimeOwnedByAnotherUser &&
        failure != null &&
        failure.operationId == operationId &&
        _isOpenVpnProfileRefusal(failure.code)) {
      errorMessage = _openVpnPlatformErrorMessage(failure.code);
    }
    if (!runtimeOwnedByAnotherUser &&
        failure?.operationId == operationId &&
        const {
          'installation_required',
          'openvpn_driver_restart_required',
          'openvpn_cleanup_failed',
          'openvpn_dns_configuration_failed',
          'openvpn_network_configuration_failed',
        }.contains(failure?.code)) {
      errorMessage = _openVpnPlatformErrorMessage(failure!.code);
    }
    // The state already says that traffic is blocked: the notice names the
    // step without which no attempt can succeed.
    if (networkExtensionNotice(failure?.code) case final step?
        when !runtimeOwnedByAnotherUser &&
            failure?.operationId == operationId) {
      errorMessage = step;
    }
    return true;
  }

  static const _tunnelStillActiveMessage =
      'Le tunnel VPN est toujours actif. Réessayez la déconnexion.';
  static const _reconnectionFailedBlockedMessage =
      'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.';
  static const _connectionFailedBlockedMessage =
      'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';
  static const _killSwitchStillBlocksMessage =
      'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.';
  static const _unknownProtectionMessage =
      'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

  /// The protocol whose tunnel the runtime reports up, read passively. An
  /// unanswered read proves nothing and counts as not running.
  Future<VpnProtocol?> _runningTunnelProtocol() async {
    final generation = _connectionStateMachine.generation;
    final states = await Future.wait([
      _readNativeState<bool>(_wireguard.isConnected()),
      _readNativeState<bool>(_openVpn.isConnected()),
    ]);
    if (!_isCurrentConnectionGeneration(generation)) return null;
    if (!states.contains(true)) return null;
    final observed = states[0] == true
        ? await _wireGuardBackend()
        : VpnProtocol.openVpn;
    if (!PlatformFeatures.protocolsShareSession) return observed;
    if (!_isCurrentConnectionGeneration(generation)) return null;
    final owner = await _networkProtectionOwner();
    if (!_isCurrentConnectionGeneration(generation)) return null;
    return _resolveSharedObservation(
      observed,
      owner,
      recheckOwner: states[0] == true && states[1] == true,
    );
  }

  Future<bool?> _readFamilyHealth(VpnProtocol protocol) =>
      _readNativeState<bool>(
        protocol.nativeOwner == VpnProtocol.openVpn
            ? _openVpn.isConnected()
            : _wireguard.isConnected(),
      );

  /// macOS can switch accounts or protocols between an engine check and
  /// the later snapshot. A tunnel phase alone does not prove a healthy peer.
  Future<VpnProtocol?> _resolveSharedObservation(
    VpnProtocol? observed,
    VpnProtocol? owner, {
    required bool recheckOwner,
  }) async {
    final family = observed?.nativeOwner;
    final snapshot = _nativeProtectionStates[family];
    if (!recheckOwner &&
        snapshot?.ownedByAnotherUser != true &&
        (owner == null || owner == observed)) {
      if (_nativeProtectionPresence[family] == false) return null;
      return snapshot == null || snapshot.phase == 'tunnel' ? observed : null;
    }
    final candidate = _sharedTunnel(owner);
    if (candidate == null) return null;
    final healthy = await _readFamilyHealth(candidate);
    return healthy == true ? candidate : null;
  }

  /// Two positive reads of one shared session straddle a protocol change.
  /// Only the current owner can still be connected. A standby does not
  /// confirm either tunnel.
  VpnProtocol? _sharedTunnel(VpnProtocol? owner) =>
      _nativeProtectionStates[owner?.nativeOwner]?.phase == 'tunnel'
      ? owner
      : null;

  /// Shows the tunnel [protocol] the runtime still reports up as connected,
  /// keeping the failure notice of the operation that could not replace it.
  bool _restoreRunningTunnel(VpnProtocol protocol, {int? operationId}) {
    final notice = errorMessage;
    final issue = deviceEnrollmentIssue;
    final splitTunnel = _splitTunnelNotice;
    final since = activeProtocol == protocol ? connectedAt : null;
    if (!_markNativeConnected(
      protocol,
      operationId: operationId,
      cached: true,
    )) {
      return false;
    }
    if (since != null && connectedAt != null) connectedAt = since;
    if (since != null && !PlatformFeatures.networkExtension) {
      _splitTunnelNotice = splitTunnel;
    }
    errorMessage = runtimeOwnedByAnotherUser ? _otherSessionMessage : notice;
    deviceEnrollmentIssue = issue;
    return true;
  }

  Future<void> refreshLocations([String? savedLocation]) =>
      _readLocations(savedLocation: savedLocation);

  /// Only a successful read can establish that there is no preference.
  /// A launch connection must wait for that answer even without a migration.
  Future<String?> _readLaunchLocation({bool Function()? stillCurrent}) async {
    final epoch = _session.epoch;
    final previous = _migration.savedChoice;
    final retry = _migration.waitingForChoice;
    final read = await _traceOptionalLoad(
      _store.selectedLocation().then((value) => (value: value)),
      stage: 'preferences_selected_location',
    );
    if (_disposed ||
        epoch != _session.epoch ||
        stillCurrent?.call() == false ||
        (retry && !_migration.waitingForChoice) ||
        !identical(previous, _migration.savedChoice)) {
      return null;
    }
    _migration.reloadChoice = read == null && previous == null;
    if (retry && read != null) {
      // The inventory may already have identified a running tunnel. Its
      // server is not a newer choice. Resolve the saved id in the existing
      // catalogue even if the next discovery request will fail.
      final value = read.value;
      if (value != null) {
        _restoreStoredChoice(value);
        final id = _migration.savedChoice!.id;
        selectedLocation = locations.where((node) => node.id == id).firstOrNull;
        _locationSelectionUnavailable = selectedLocation == null;
        if (selectedLocation != null) _unavailableLocationId = null;
      }
      _restoreStealthSelection();
    }
    return read?.value;
  }

  bool get _connectionChoicesPending =>
      _preferences.protocolNeedsReload || _migration.waitingForChoice;

  Future<void> _retryConnectionChoices() async {
    final epoch = _session.epoch;
    if (_preferences.protocolNeedsReload) {
      await _preferences.retryProtocolRead();
      if (_disposed || epoch != _session.epoch) return;
    }
    if (_migration.waitingForChoice && _migration.resumingId == null) {
      await _readLaunchLocation();
      if (_disposed || epoch != _session.epoch) return;
    }
    if (_connectionChoicesPending) return;
    _resolveLocationForProtocol();
    _notify();
  }

  /// A protocol can change after discovery and the authenticated inventory
  /// have both returned. Only a suggestion may yield to another server.
  void _resolveLocationForProtocol() {
    final suggested = selectedLocation;
    if (_selectionSuggested &&
        suggested != null &&
        preferredLocation([suggested]) == null) {
      _discardLocationSuggestion();
    }
    if (selectedLocation == null &&
        _unavailableLocationId == null &&
        !_awaitingReconnectServer) {
      _suggestLocation(preferredLocation(locations));
    }
    _restoreStealthSelection();
  }

  /// New connections need the user's choices. A native replay of the last
  /// tunnel can still run when the preference store is temporarily offline.
  Future<bool> _resolveConnectionChoices(int? operationId) async {
    final epoch = _session.epoch;
    await Future.any([_retryConnectionChoices(), _commandInterrupted]);
    if (!_acceptConnectionOperation(operationId) || epoch != _session.epoch) {
      return false;
    }
    if (_connectionChoicesPending) {
      _transitionConnection(
        operationId,
        activeProtocol == null ? VpnStatus.error : VpnStatus.connected,
      );
      errorMessage = _deviceStorageError;
      _notify();
      return false;
    }
    _connectionTargetLocation = selectedLocation;
    return true;
  }

  void _restoreStoredChoice(String value) {
    final choice = StoredLocationChoice.decode(value);
    _migration.savedChoice = choice;
    _discardLocationSuggestion();
    _unavailableLocationId = choice.id;
    if (choice.refused) _fullLocationId = choice.id;
  }

  /// Reads the list of locations again when it could not be read or is old:
  /// the window is active again, the Locations page opens, the network changed
  /// or the computer woke up.
  void refreshLocationsIfStale() {
    final readAt = _locationsReadAt;
    if (!isInitialized ||
        isLoadingLocations ||
        isConnectionBusy ||
        _session.isSigningOut ||
        _session.recoveryInProgress ||
        _runtimeVerificationPending ||
        _savedSessionHeldByProtection ||
        runtimeOwnedByAnotherUser) {
      return;
    }
    // The protected store can become readable after the launch retries
    // have run out, even while the public catalogue is still fresh.
    if (_launchChoiceMissing &&
        !_session.hasScheduledVerification &&
        _session.verificationRetries >=
            _serviceStartupVerificationDelays.length) {
      _session.verificationRetries = 0;
      _scheduleSavedSessionVerificationRetry();
    }
    if (apiReachable &&
        (readAt == null
            ? locations.isNotEmpty
            : _now().difference(readAt).abs() < _locationsLifetime)) {
      return;
    }
    _refreshLocationsInBackground(keepDeviceServer: true);
  }

  /// The list shown stays in place meanwhile, and after a failure. A full
  /// server leaves the list, not the devices already on it:
  /// [keepDeviceServer] keeps that one selected.
  void _refreshLocationsInBackground({bool keepDeviceServer = false}) {
    if (_locationsBackgroundRead != null) return;
    unawaited(
      _locationsBackgroundRead =
          _readLocations(
            background: true,
            keepDeviceServer: keepDeviceServer,
          ).whenComplete(() {
            _locationsBackgroundRead = null;
            unawaited(_resumeDeferredStartupAutoConnect());
          }),
    );
  }

  Future<void> _readLocations({
    String? savedLocation,
    bool background = false,
    bool keepDeviceServer = false,
  }) => _diagnosticTraceSession.run(
    () => _readLocationsForSession(
      savedLocation: savedLocation,
      background: background,
      keepDeviceServer: keepDeviceServer,
    ),
  );

  Future<void> _readLocationsForSession({
    required String? savedLocation,
    required bool background,
    required bool keepDeviceServer,
  }) async {
    if (_disposed) return;
    final keepShown = background && locations.isNotEmpty;
    if (profile != null) unawaited(refreshStealth());
    // Keep an unresolved preference through a failed or superseded fetch.
    // A successful explicit selection supersedes it, even during the fetch.
    if ((selectedLocation == null || _selectionSuggested) &&
        savedLocation != null) {
      _restoreStoredChoice(savedLocation);
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('locations', 'catalogue_refresh', 'begin');
    final epoch = ++_locationsRefreshEpoch;
    final sessionEpoch = _session.epoch;
    bool current() =>
        !_disposed &&
        epoch == _locationsRefreshEpoch &&
        sessionEpoch == _session.epoch;
    isLoadingLocations = !keepShown;
    notifyListeners();
    try {
      final refreshed = await _api.locations();
      if (!current()) {
        _traceControllerPhase(
          'locations',
          'catalogue_refresh',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      if (_awaitingReconnectServer) _discardLocationSuggestion();
      final selected = selectedLocation;
      final preferredId =
          selected?.id ?? _unavailableLocationId ?? _confirmedReconnectServer;
      locations = refreshed;
      final next = preferredId == null
          ? _awaitingReconnectServer || _connectionChoicesPending
                ? null
                : preferredLocation(locations)
          : locations.where((item) => item.id == preferredId).firstOrNull ??
                (keepDeviceServer &&
                        selected != null &&
                        (selected.id == tunnelLocationId ||
                            _devicePlacedOn(selected))
                    ? selected
                    : null);
      if (preferredId == null || _selectionSuggested) {
        _suggestLocation(next);
      } else {
        selectedLocation = next;
      }
      // Only a deliberate choice can become unavailable. Quick Connect can
      // suggest another compatible server when a catalogue default vanishes.
      _locationSelectionUnavailable =
          !_selectionSuggested &&
          preferredId != null &&
          selectedLocation == null;
      _unavailableLocationId = _locationSelectionUnavailable
          ? preferredId
          : null;
      // The catalogue can withdraw a protocol after Settings was saved.
      // An absent suggestion still waits for Quick Connect or a held node.
      if (_selectionSuggested && next != null && !_connectionChoicesPending) {
        _resolveLocationForProtocol();
      } else {
        _restoreStealthSelection();
      }
      apiReachable = true;
      _locationsReadAt = _now();
      if (_deviceRegistry.refreshEpoch > 0 &&
          !isLoadingDevices &&
          _needsProfilePreparation) {
        _scheduleProfilePreparation();
      }
      _traceControllerPhase(
        'locations',
        'catalogue_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'locations',
        'catalogue_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (current() && !keepShown) apiReachable = false;
    } finally {
      if (!_disposed && epoch == _locationsRefreshEpoch) {
        isLoadingLocations = false;
        notifyListeners();
      }
    }
  }

  DeviceEnrollmentIssue? _locationCapacityIssue(ApiException error) => switch ((
    error.statusCode,
    error.errorCode,
  )) {
    (409, 'server_full') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.serverFull,
      title: 'Serveur complet',
      message: 'Ce serveur n’a plus de place. Choisissez un autre emplacement.',
    ),
    (503, 'capacity_unavailable') => const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.capacityUnavailable,
      title: 'Disponibilité non confirmée',
      message: 'La disponibilité de ce serveur ne peut pas être confirmée pour le moment. Choisissez un autre emplacement ou réessayez plus tard.',
    ),
    _ => null,
  };

  /// Admission changes only the refusal on the same choice. A queued
  /// selection takes precedence and keeps its ordering against a migration.
  Future<void> _saveLocationRefusal(String id, {required bool refused}) {
    final epoch = _session.epoch;
    bool current() =>
        !_disposed &&
        epoch == _session.epoch &&
        (selectedLocation?.id ?? _unavailableLocationId) == id &&
        (_fullLocationId == id) == refused;
    final write = _preferences.experienceWriteQueue.then((_) async {
      if (!current()) return;
      // Signing out clears migration tracking but keeps the server choice.
      var previous = _migration.savedChoice;
      if (previous == null) {
        // A failed read must leave the ordering of an unknown choice intact.
        final saved = await _store.selectedLocation();
        if (!current() || _migration.savedChoice != null) return;
        if (saved != null) previous = StoredLocationChoice.decode(saved);
      }
      if (previous != null && previous.id != id) return;
      if (!refused && previous?.refused != true) return;
      final choice = StoredLocationChoice(
        id,
        afterMigration: previous?.afterMigration,
        readingDeviceId: previous?.readingDeviceId,
        refused: refused,
      );
      await _store.saveSelectedLocation(choice.encode());
      if (current()) _migration.savedChoice = choice;
    });
    // A local failure cannot invalidate a working tunnel or the next write.
    return _preferences.experienceWriteQueue = write.catchError((_) {});
  }

  Future<void> _refreshAfterCapacityRejection(
    DeviceEnrollmentIssue issue,
    Location? rejectedLocation,
  ) async {
    if (_disposed) return;
    Future<void>? saveRefusal;
    if (issue.kind == DeviceEnrollmentIssueKind.serverFull &&
        rejectedLocation != null) {
      _fullLocationId = rejectedLocation.id;
      locations = locations
          .where((item) => item.id != rejectedLocation.id)
          .toList();
      if (selectedLocation?.id == rejectedLocation.id) {
        selectedLocation = null;
        _locationSelectionUnavailable = true;
        _unavailableLocationId = rejectedLocation.id;
        if (protocolPreference == VpnProtocolPreference.openVpn) {
          saveRefusal = _saveLocationRefusal(rejectedLocation.id, refused: true);
        }
      }
    }
    // Fetch a catalogue newer than the rejection. It must not delay native
    // cleanup or let an earlier, still pending GET reintroduce the full node.
    // Unknown capacity is not evidence that a server is full. The device may
    // be on another one, full too.
    unawaited(_readLocations(keepDeviceServer: true));
    if (saveRefusal != null) await saveRefusal;
  }

  Future<void> refreshDevices() async {
    final session = _diagnosticTraceSession;
    final availability = session.run(refreshStealth);
    await session.run(_refreshDevices);
    if (protocolPreference == VpnProtocolPreference.stealth) await availability;
    if (!_disposed) _scheduleProfilePreparation();
  }

  bool _isCurrentSession(int epoch, String? userId) =>
      !_disposed && _session.isCurrent(epoch, userId);

  void _invalidateSubscriptionRequest() {
    _subscriptionGeneration++;
    _subscriptionRequest = null;
    isLoadingSubscription = false;
  }

  void _clearSubscriptionState() {
    _invalidateSubscriptionRequest();
    subscription = null;
    subscriptionErrorMessage = null;
  }

  void _clearDnsFilterState() {
    _dnsFilterGeneration++;
    _dnsFilterRequest = null;
    dnsFilter = null;
    isLoadingDnsFilter = false;
    dnsFilterErrorMessage = null;
    _requestedAdBlocking = null;
  }

  /// Reads the account's ad blocker. Called by its settings panel when it
  /// appears or on retry, never by startup. Concurrent calls share a request.
  Future<void> refreshDnsFilter() => _startDnsFilterRequest(null);

  /// Saves the account's choice. It applies to every device within seconds,
  /// connected or not. Ignored until the current value is known.
  Future<void> setAdBlocking(bool value) {
    if (dnsFilter == null ||
        (value == adBlockingShown &&
            dnsFilterErrorMessage != _dnsFilterUnconfirmedMessage)) {
      return Future.value();
    }
    return _startDnsFilterRequest(value);
  }

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearDnsFilterState();
      notifyListeners();
      return Future.value();
    }
    final running = _dnsFilterRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _session.epoch;
    final userId = profile!.userId;
    final generation = ++_dnsFilterGeneration;
    final completion = Completer<void>();
    // Reserved before notifying, so that a listener joins this request.
    _dnsFilterRequest = completion.future;
    if (adBlocking == null) {
      isLoadingDnsFilter = true;
    } else {
      _requestedAdBlocking = adBlocking;
    }
    dnsFilterErrorMessage = null;
    notifyListeners();
    unawaited(
      _diagnosticTraceSession
          .run(() => _exchangeDnsFilter(epoch, userId, generation, adBlocking))
          .whenComplete(completion.complete),
    );
    return completion.future;
  }

  Future<void> _exchangeDnsFilter(
    int epoch,
    String userId,
    int generation,
    bool? adBlocking,
  ) async {
    bool current() =>
        _isCurrentSession(epoch, userId) && generation == _dnsFilterGeneration;
    final failure = adBlocking == null
        ? 'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.'
        : 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    var confirming = false;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        dnsFilterErrorMessage = failure;
        return;
      }
      DnsFilterSettings value;
      if (adBlocking == null) {
        value = await _api.dnsFilter(token);
      } else {
        try {
          value = await _api.setAdBlocking(token: token, enabled: adBlocking);
        } catch (error) {
          if (!current() || !_mayHaveBeenApplied(error)) rethrow;
          // The service may hold the new choice, for every device of the
          // account: what it holds is read before anything is claimed.
          confirming = true;
          value = await _api.dnsFilter(token);
        }
      }
      if (!current()) return;
      dnsFilter = value;
      if (confirming && value.adBlocking != adBlocking) {
        dnsFilterErrorMessage = failure;
      }
    } on ApiException catch (error) {
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        await _safe<void>(_expireLocalSession());
      } else {
        dnsFilterErrorMessage = confirming
            ? _dnsFilterUnconfirmedMessage
            : _localApiFailureMessage(error) ?? failure;
      }
    } catch (_) {
      if (!current()) return;
      dnsFilterErrorMessage = confirming
          ? _dnsFilterUnconfirmedMessage
          : failure;
    } finally {
      if (current()) {
        isLoadingDnsFilter = false;
        _requestedAdBlocking = null;
        _dnsFilterRequest = null;
      }
      if (!_disposed) notifyListeners();
    }
  }

  static const _dnsFilterUnconfirmedMessage =
      'Le changement du bloqueur de pub n’a pas pu être confirmé. Réessayez pour vérifier le réglage.';

  /// Whether the service may have carried out a request that failed with
  /// [error]: its answer was lost or unusable. A stated refusal, or a request
  /// that could not leave this computer, changed nothing.
  bool _mayHaveBeenApplied(Object error) {
    if (error is! ApiException) return true;
    if (_hasLocalApiCause(error)) return false;
    final status = error.observedHttpStatus;
    return status == null || status < 400 || status >= 500;
  }

  bool get _subscriptionApiBlocked =>
      runtimeOwnedByAnotherUser ||
      _runtimeVerificationPending ||
      _disconnectUnconfirmed;

  bool _isSubscriptionRefusal(ApiException error) =>
      error.statusCode == HttpStatus.forbidden &&
      error.observedHttpStatus == HttpStatus.forbidden &&
      error.errorCode == 'subscription_required';

  // Recovering an enrollment or giving back a profile is part of the same
  // connection. An account refusal there also ends the attempt.
  bool _isEnrollmentAccountRefusal(ApiException error) =>
      !_hasLocalApiCause(error) &&
      (error.isUnauthorized ||
          _isSubscriptionRefusal(error) ||
          (error.statusCode == HttpStatus.forbidden &&
              error.errorCode == 'email_verification_required'));

  String get _subscriptionApiBlockedMessage => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : runtimeOwnedByAnotherUser
      ? _otherSessionMessage
      : 'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';

  /// Called by the account panel on opening or retry, never by startup.
  /// Concurrent refreshes share a request; only the owning account/session can
  /// publish its result. The previous same-account value survives a failed retry.
  Future<void> refreshSubscription() {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearSubscriptionState();
      notifyListeners();
      return Future.value();
    }
    final running = _subscriptionRequest;
    if (running != null) return running;
    if (_subscriptionApiBlocked) {
      subscriptionErrorMessage = _subscriptionApiBlockedMessage;
      notifyListeners();
      return Future.value();
    }
    final epoch = _session.epoch;
    final userId = profile!.userId;
    final generation = ++_subscriptionGeneration;
    // Reserve before notifying: a listener can synchronously request the same
    // refresh, and must share this request rather than start another one.
    final completion = Completer<void>();
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    notifyListeners();
    unawaited(
      _diagnosticTraceSession
          .run(() => _refreshSubscription(epoch, userId, generation))
          .then(
            (_) => completion.complete(),
            onError: (Object error, StackTrace stack) =>
                completion.completeError(error, stack),
          ),
    );
    return completion.future;
  }

  Future<void> _refreshSubscription(
    int epoch,
    String userId,
    int generation,
  ) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_refresh', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration;
    try {
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'skipped',
          code: 'session_unavailable',
          durationMs: clock.elapsedMilliseconds,
        );
        _clearSubscriptionState();
        notifyListeners();
        return;
      }
      // The native state can change while protected storage is being read.
      if (_subscriptionApiBlocked) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'deferred',
          code: 'runtime_not_ready',
          durationMs: clock.elapsedMilliseconds,
        );
        subscriptionErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      final loaded = await _api.subscription(token);
      if (!current()) return;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        // The in-memory cache is invalidated before any protected-store work.
        // Storage failures must not escape into the account dialog's callback.
        await _safe<void>(_expireLocalSession());
        if (!_disposed) notifyListeners();
      } else if (_isSubscriptionRefusal(error)) {
        subscriptionErrorMessage = 'Abonnement requis';
      } else {
        subscriptionErrorMessage = _localApiFailureMessage(error) ?? 'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      subscriptionErrorMessage = 'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
    }
  }

  /// Re-read access before preparing WFP. Cached billing cannot decide a new
  /// connection: the user may have subscribed since the previous refusal.
  /// Failed or unrecognized billing responses leave enrollment authoritative.
  Future<bool> _checkSubscriptionBeforeConnection(
    String token, {
    int? operationId,
  }) async {
    final userId = profile?.userId;
    if (userId == null || !_acceptConnectionOperation(operationId)) {
      return false;
    }
    final epoch = _session.epoch;
    final generation = ++_subscriptionGeneration;
    final completion = Completer<void>();
    // Supersede older panel responses and let an account panel opened during
    // this check join it without issuing a competing request.
    _subscriptionRequest = completion.future;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_preflight', 'begin');
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        generation == _subscriptionGeneration &&
        _acceptConnectionOperation(operationId);
    notifyListeners();
    try {
      final loaded = await _api.subscription(token);
      if (!current()) return false;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      final denied =
          loaded.status != SubscriptionStatus.unknown && !loaded.hasAccess;
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'completed',
        code: denied
            ? 'access_denied'
            : loaded.status == SubscriptionStatus.unknown
            ? 'access_unknown'
            : 'access_allowed',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!denied) return true;
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      errorMessage = null;
      _setSubscriptionRequiredIssue();
      _diagnosticCandidate = DiagnosticError(
        code: 'subscription_required',
        domain: 'api',
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
      return false;
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      if (!_hasLocalApiCause(error) &&
          (error.isUnauthorized || _isSubscriptionRefusal(error))) {
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: false,
          operationId: operationId,
        );
        return false;
      }
      subscriptionErrorMessage = _localApiFailureMessage(error) ?? 'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      return true;
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      subscriptionErrorMessage = 'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';
      return true;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (_isCurrentSession(epoch, userId) &&
          generation == _subscriptionGeneration) {
        // The account dialog may have joined a connection that was then
        // cancelled. Its ignored reply cannot confirm the previous cache.
        if (!_acceptConnectionOperation(operationId)) {
          subscriptionErrorMessage ??=
              'Les informations d’abonnement sont indisponibles.';
        }
        isLoadingSubscription = false;
        _subscriptionRequest = null;
        notifyListeners();
      }
      completion.complete();
    }
  }

  void _finishAbandonedSubscriptionPreflight(int? operationId) {
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return;
    }
    if (requiresExplicitDisconnect) {
      _transitionConnection(
        operationId,
        _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
      );
      return;
    }
    _transitionConnection(
      operationId,
      activeProtocol == null &&
              !_runtimeVerificationPending &&
              !runtimeOwnedByAnotherUser
          ? VpnStatus.disconnected
          : VpnStatus.error,
    );
  }

  // ApiException also carries local resolver/bridge failures. A synthesized
  // status (e.g. 503) is not proof that the server replied or caused the error.
  bool _hasLocalApiCause(ApiException error) =>
      error.observedHttpStatus == null && error.localErrorCode != null;

  String? _localApiFailureMessage(ApiException error) {
    if (!_hasLocalApiCause(error)) return null;
    final code = _localDiagnosticCode(error.diagnosticErrorCode)!;
    if (code.startsWith('storage_') || code.startsWith('secure_storage_')) {
      return 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
    }
    return switch (code) {
      'api_bootstrap_unavailable' ||
      'api_resolution_unavailable' ||
      'api_resolver_invalid_response' ||
      'endpoint_resolution_failed' =>
        'FuzeVPN ne peut pas résoudre l’adresse du service de connexion.',
      'broker_unavailable' || 'service_unavailable' =>
        'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
      'broker_write_failed' ||
      'broker_response_timeout' ||
      'broker_protocol_error' => _wireGuardPlatformErrorMessage(code),
      'runtime_owned_by_another_user' => runtimeOwnedByAnotherUserMessage,
      'runtime_detection_failed' =>
        'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération WireGuard demandée.',
      'native_bridge_unavailable' ||
      'native_operation_failed' ||
      'broker_busy' ||
      'runtime_status_unavailable' ||
      'runtime_unavailable' ||
      'service_configuration_mismatch' ||
      'maintenance_in_progress' =>
        'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.',
      'network_timeout' || 'request_timeout' => 'La tentative de connexion réseau a échoué. Cela ne permet pas de déterminer si le service est indisponible.',
      _ =>
        'La vérification n’a pas abouti. La cause n’est pas encore identifiée.',
    };
  }

  DiagnosticError _apiFailureDiagnostic(
    ApiException error, {
    required String operation,
    required String stage,
  }) {
    final code = error.diagnosticErrorCode;
    final local = _hasLocalApiCause(error);
    final domain = error.observedHttpStatus != null
        ? 'api'
        : local &&
              (code.startsWith('storage_') ||
                  code.startsWith('secure_storage_'))
        ? 'storage'
        : local &&
              const {
                'broker_unavailable',
                'broker_write_failed',
                'broker_response_timeout',
                'broker_protocol_error',
                'broker_busy',
                'runtime_owned_by_another_user',
                'runtime_detection_failed',
                'runtime_status_unavailable',
                'runtime_unavailable',
                'native_bridge_unavailable',
                'native_operation_failed',
                'service_configuration_mismatch',
                'service_unavailable',
                'maintenance_in_progress',
                'permission_denied',
              }.contains(code)
        ? 'system'
        : 'client';
    final native = error.windowsError;
    final windowsError =
        native != null && native >= -0x80000000 && native <= 0xffffffff
        ? native
        : null;
    return DiagnosticError(
      code: code,
      domain: domain,
      operation: operation,
      stage: stage,
      httpStatus: error.observedHttpStatus,
      nativeDomain: windowsError == null ? null : 'win32',
      nativeCode: windowsError,
    );
  }

  /// The token of every authenticated API call: a renewable session is
  /// renewed first when its access expires within five minutes.
  Future<String?> _accessToken() => _sessions.accessToken();

  /// The window is back in the foreground: renew the session now if its
  /// access expires within five minutes, as before an authenticated call.
  void renewSessionIfDue() {
    if (_disposed ||
        _session.isSigningOut ||
        profile == null ||
        vpnStatus == VpnStatus.blocked ||
        _subscriptionApiBlocked) {
      return;
    }
    unawaited(_safe(_accessToken()));
  }

  /// [expectedGeneration] makes a passive observation give way to any command
  /// that began meanwhile: its state writes are not scoped to an operation.
  Future<void> _loadTunnelState({
    bool observationOnly = false,
    int? expectedGeneration,
    TrafficSampleKey? beforeStop,
  }) async {
    final sessionEpoch = _session.epoch;
    final generation = expectedGeneration ?? _connectionStateMachine.generation;
    bool superseded() =>
        sessionEpoch != _session.epoch ||
        !_isCurrentConnectionGeneration(generation);
    _collectingStartupState = true;
    var stage = 'startup_wireguard_connected';
    final queryClock = Stopwatch()..start();
    var disconnectAttempted = false;
    VpnProtocol? observedProtocol;
    try {
      _traceControllerPhase('runtime_state', stage, 'begin');
      final wireGuardConnected = await _wireguard.isConnected();
      _traceNativeState(
        stage,
        wireGuardConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      final wireGuardBackend = wireGuardConnected
          ? await _wireGuardBackend()
          : null;
      if (superseded()) return;
      if (wireGuardConnected) {
        _runtimeInteractionStarted = true;
        observedProtocol = wireGuardBackend;
      }
      stage = 'startup_openvpn_connected';
      queryClock.reset();
      _traceControllerPhase('runtime_state', stage, 'begin');
      final openVpnConnected = await _openVpn.isConnected();
      _traceNativeState(
        stage,
        openVpnConnected,
        durationMs: queryClock.elapsedMilliseconds,
      );
      if (superseded()) return;
      if (openVpnConnected) {
        _runtimeInteractionStarted = true;
        observedProtocol ??= VpnProtocol.openVpn;
      }
      final duplicate = wireGuardConnected && openVpnConnected;
      if (duplicate &&
          !PlatformFeatures.protocolsShareSession &&
          !observationOnly) {
        // Never leave two tunnels active after a stale or interrupted switch.
        stage = 'startup_duplicate_openvpn_disconnect';
        disconnectAttempted = true;
        await _changingApiPath(_openVpn.disconnect());
        if (superseded()) return;
      }
      stage = 'startup_protection_owner';
      final protectionOwner = await _networkProtectionOwner(
        tracePrefix: 'startup',
      );
      if (superseded()) return;
      if (PlatformFeatures.protocolsShareSession) {
        observedProtocol = await _resolveSharedObservation(
          observedProtocol,
          protectionOwner,
          recheckOwner: duplicate,
        );
        if (superseded()) return;
      }
      activeProtocol = observedProtocol;
      if (activeProtocol == null &&
          protectionOwner == null &&
          _nativeOwners.any(
            (protocol) => _nativeProtectionPresence[protocol] == null,
          )) {
        // A stopped tunnel does not prove that its persistent filters are
        // absent. Retry the snapshot and retain a stop action if still unknown.
        await _restoreNetworkStateAfterFailedDisconnect(
          null,
          expectedSessionEpoch: sessionEpoch,
          expectedGeneration: generation,
          beforeStop: beforeStop,
          restoringStartupState: true,
        );
        if (!_disposed) notifyListeners();
        return;
      }
      stage = 'startup_state_commit';
      if (_runtimeVerificationPending) errorMessage = null;
      _clearRuntimeVerification();
      // Passive verification cannot resolve duplicate tunnels by stopping one.
      // Preserve the explicit stop-both path until the user requests it.
      _disconnectUnconfirmed =
          observationOnly && duplicate && !PlatformFeatures.protocolsShareSession;
      _retainedProtectionProtocol = activeProtocol == null
          ? protectionOwner
          : null;
      connectedAt = null;
      vpnStatus = activeProtocol != null
          ? VpnStatus.connected
          : _retainedProtectionProtocol != null
          ? _retainedProtectionBlocksTraffic
                ? VpnStatus.blocked
                : VpnStatus.error
          : VpnStatus.disconnected;
      if (vpnStatus == VpnStatus.disconnected) {
        _runtimeInteractionStarted = false;
      }
      if (activeProtocol != null) {
        _openVpnProfileRefusal = null;
        _ignoreConnectivityEvents(const Duration(seconds: 10));
      }
      _forgetReplacedTunnelDetails(beforeStop);
      if (PlatformFeatures.sharedVpnConfiguration && !usesAnotherAccountsVpn) {
        _knownTunnel = _displayedTunnel ?? _knownTunnel;
      }
      tunnelLocationId = _knownLocationOf(activeProtocol);
      if (_selectionSuggested && _awaitingReconnectServer) {
        _restoreStealthSelection();
      }
      if (activeProtocol case final protocol?) {
        _restoreSplitTunnelNotice(protocol);
      }
      if (vpnStatus == VpnStatus.blocked) {
        errorMessage =
            _blockedOpenVpnProfileMessage ??
            'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
      } else if (_retainedProtectionProtocol != null) {
        errorMessage = _partialProtectionMessage;
      }
      if (runtimeOwnedByAnotherUser) errorMessage = _otherSessionMessage;
      notifyListeners();
    } catch (error) {
      if (superseded()) return;
      _traceNativeStateFailure(
        stage,
        error,
        durationMs: queryClock.elapsedMilliseconds,
      );
      // A failed observation cannot confirm absence. Initial uncertainty is
      // distinct from a previous tunnel/protection that needs to be stopped.
      await _restoreNetworkStateAfterFailedDisconnect(
        observedProtocol ?? activeProtocol,
        expectedSessionEpoch: sessionEpoch,
        expectedGeneration: generation,
        beforeStop: beforeStop,
        restoringStartupState: !disconnectAttempted,
      );
      if (!_disposed) notifyListeners();
    } finally {
      _collectingStartupState = false;
    }
  }

  String get _runtimeVerificationFailureMessage =>
      switch (_runtimeVerificationFailureCode) {
        'runtime_detection_failed' =>
          'Windows n’a pas permis de vérifier l’installation de FuzeVPN.',
        'broker_unavailable' =>
          'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN.',
        'broker_write_failed' ||
        'broker_response_timeout' ||
        'broker_protocol_error' => _wireGuardPlatformErrorMessage(
          _runtimeVerificationFailureCode!,
        ),
        _ => _runtimeVerificationMessage,
      };

  void _clearRuntimeVerification() {
    _runtimeVerificationPending = false;
    _runtimeVerificationFailureCode = null;
    _runtimeVerificationWindowsError = null;
    _runtimeVerificationRetries = 0;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
  }

  void _scheduleRuntimeVerificationRetry() {
    final delays = _runtimeVerificationFailureCode == 'broker_unavailable'
        ? _serviceStartupVerificationDelays
        : _runtimeVerificationDelays;
    if (_disposed ||
        _session.isSigningOut ||
        !isInitialized ||
        !_runtimeVerificationPending ||
        _runtimeVerificationTimer != null ||
        _runtimeVerificationRetries >= delays.length) {
      return;
    }
    final epoch = _session.epoch;
    final delay = delays[_runtimeVerificationRetries++];
    _runtimeVerificationTimer = Timer(Duration(milliseconds: delay), () {
      _runtimeVerificationTimer = null;
      if (!_disposed && epoch == _session.epoch) {
        unawaited(retryRuntimeVerification(automatic: true));
      }
    });
  }

  /// Repeats passive observations without stopping a tunnel or releasing
  /// filters. An automatic retry may resume a deferred launch connection only
  /// after confirming that both tunnels and their filters are absent. Explicit
  /// retries cancel that launch request and remain passive.
  Future<void> retryRuntimeVerification({bool automatic = false}) async {
    if (!automatic) _cancelStartupAutoConnect();
    if (_disposed ||
        _session.isSigningOut ||
        !_runtimeVerificationPending ||
        _runtimeVerificationInProgress ||
        // An explicit stop is disconnecting and will confirm the state by
        // itself: an observation must not write in the middle of it.
        _stopRequest != null) {
      return;
    }
    if (!automatic) {
      _runtimeVerificationTimer?.cancel();
      _runtimeVerificationTimer = null;
      _runtimeVerificationRetries = 0;
    }
    final epoch = _session.epoch;
    _runtimeVerificationInProgress = true;
    notifyListeners();
    // Only the observation itself is kept: an explicit stop waits for its
    // unscoped state writes, never for the requests that follow it.
    final observation = _loadTunnelState(observationOnly: true);
    _runtimeVerificationRun = observation;
    try {
      await observation;
    } finally {
      if (identical(_runtimeVerificationRun, observation)) {
        _runtimeVerificationRun = null;
      }
      _runtimeVerificationInProgress = false;
      if (!_disposed && epoch == _session.epoch) {
        _scheduleRuntimeVerificationRetry();
        notifyListeners();
      }
    }
    if (_disposed || epoch != _session.epoch || _runtimeVerificationPending) {
      return;
    }
    await _loadProtocolRuntimes();
    if (_disposed || epoch != _session.epoch) return;
    if (_session.validationPending) {
      await _recoverSavedSession(allowAutoConnect: false);
    } else if (!requiresExplicitDisconnect) {
      final saved = await _safe(_store.selectedLocation());
      if (!_disposed && epoch == _session.epoch) await refreshLocations(saved);
    }
    if (automatic && !_disposed && epoch == _session.epoch) {
      await _resumeDeferredStartupAutoConnect();
    }
  }

  Future<void> _resumeDeferredStartupAutoConnect() async {
    if (!_deferredStartupAutoConnect || _disposed || _session.isSigningOut) {
      return;
    }
    if (!_canAutoConnectOnLaunch ||
        runtimeOwnedByAnotherUser ||
        requiresExplicitDisconnect ||
        vpnStatus == VpnStatus.connected ||
        (profile == null && !savedSessionVerificationPending)) {
      _cancelStartupAutoConnect();
      return;
    }
    if (_runtimeVerificationPending ||
        savedSessionVerificationPending ||
        _isInstallingUpdate ||
        isConnectionBusy ||
        isLocationMigrationActive ||
        _connectionChoicesPending ||
        isLoadingLocations ||
        !apiReachable ||
        profile == null ||
        vpnStatus != VpnStatus.disconnected) {
      return;
    }
    _cancelStartupAutoConnect();
    _cancelSavedSessionVerificationRetry();
    await _startQuickConnect(requestedByUser: false);
  }

  void selectSection(AppSection value) {
    section = value;
    if (value == AppSection.devices) _refreshMissingDeviceOnDisplay();
    if (value == AppSection.locations) refreshLocationsIfStale();
    notifyListeners();
  }

  Future<void> selectLocation(Location value) async {
    if (isConnectionBusy) return;
    await _selectLocation(value);
  }

  Future<bool> _selectLocation(
    Location value, {
    int? operationId,
    bool userChoice = false,
  }) async {
    late final StoredLocationChoice choice;
    final saved = await _preferences.persistExperience(
      () async {
        choice = userChoice
            ? await _orderedLocationChoice(value.id)
            : StoredLocationChoice(value.id);
        await _store.saveSelectedLocation(choice.encode());
      },
      () {
        _migration.savedChoice = choice;
        // A refresh can complete while secure storage is writing. Publish
        // the latest capabilities, or a remembered unavailable choice.
        final latest = userChoice ? _currentDestination(value) : value;
        if (userChoice) _migration.chosenLocationId = value.id;
        if (latest == null) {
          _markUnavailableLocation(value.id);
        } else {
          _applyLocation(latest, operationId: operationId);
        }
      },
      'Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.',
      field: PreferenceField.location,
    );
    return saved;
  }

  void _markUnavailableLocation(String id) {
    selectedLocation = null;
    _locationSelectionUnavailable = true;
    _unavailableLocationId = id;
  }

  void _applyLocation(Location value, {int? operationId}) {
    final refused = locationRefusal != null;
    selectedLocation = value;
    _locationSelectionUnavailable = false;
    _unavailableLocationId = null;
    _fullLocationId = null;
    if (operationId != null && _acceptConnectionOperation(operationId)) {
      _connectionTargetLocation = value;
    }
    if (refused && locationRefusal == null) {
      errorMessage = vpnStatus == VpnStatus.blocked
          ? _killSwitchStillBlocksMessage
          : null;
      if (vpnStatus == VpnStatus.error && !requiresExplicitDisconnect) {
        _transitionConnection(null, VpnStatus.disconnected);
      }
    }
  }

  Future<void> toggleFavoriteLocation(Location location) =>
      _preferences.toggleFavorite(location);

  Future<void> setLaunchWithWindows(bool value) async {
    if (_uninstallingNetworkExtension) return;
    final applied = await _preferences.setLaunchWithWindows(value);
    if (applied && !_disposed && networkExtensionLoginItemFailed) {
      networkExtensionLoginItemFailed = false;
      networkExtensionFailed = false;
      notifyListeners();
    }
  }

  /// The window is active again: the login item may have changed in the
  /// system settings meanwhile.
  Future<void> refreshLaunchWithWindows() =>
      _preferences.refreshLaunchWithWindows();

  /// macOS: awaited before the menu bar icon is created (main.dart).
  Future<void> loadMenuBarIcon() => _preferences.loadMenuBarIcon();

  Future<void> setAutoConnectOnLaunch(bool value) async {
    if (await _preferences.setAutoConnectOnLaunch(value) && !value) {
      _cancelStartupAutoConnect();
    }
  }

  /// What the Notifications switch shows: the user's choice, unless macOS
  /// has been told not to show them.
  bool get showsNotifications =>
      windowsNotificationsEnabled && !_preferences.notificationsRefused;

  /// The window is active again, as for [refreshLaunchWithWindows].
  Future<void> refreshNotificationPermission() =>
      _preferences.refreshNotificationPermission();

  Future<void> setWindowsNotifications(bool value) =>
      _preferences.setWindowsNotifications(value);

  Future<void> setMenuBarIconVisible(bool value) =>
      _preferences.setMenuBarIconVisible(value);

  bool _uninstallingNetworkExtension = false;
  bool get isUninstallingNetworkExtension => _uninstallingNetworkExtension;

  /// Source text of the last network extension removal, and whether it
  /// failed. Cleared by the next one and by a connection of the user.
  String? networkExtensionMessage;
  bool networkExtensionFailed = false;
  bool networkExtensionLoginItemFailed = false;

  /// macOS: the extension can be removed only while nothing of the VPN is
  /// engaged, after a failed connection too. Removing it under a tunnel or a
  /// kill switch would end them without the explicit Disconnect.
  bool get canUninstallNetworkExtension =>
      PlatformFeatures.networkExtension &&
      isInitialized &&
      !_disposed &&
      !_uninstallingNetworkExtension &&
      !requiresExplicitDisconnect &&
      !isConnectionBusy &&
      !_runtimeVerificationPending &&
      !_session.isSigningOut &&
      (vpnStatus == VpnStatus.disconnected || vpnStatus == VpnStatus.error);

  // macOS refused the network extension at launch because FuzeVPN does not
  // run from the Applications folder. Only another process can change that.
  bool _applicationLocationRefused = false;

  /// macOS: FuzeVPN must be quit and opened from the Applications folder:
  /// macOS said so at launch, or refused the last connection for it. Known
  /// from the activation itself, never from the path: a developer Mac and an
  /// unsigned build accept other folders.
  bool get applicationLocationRequired =>
      errorMessage == applicationLocationRequiredMessage ||
      (_applicationLocationRefused &&
          errorMessage == null &&
          vpnStatus == VpnStatus.disconnected);

  /// macOS: tells about a wrong folder before the first connection fails.
  /// The answer only comes once macOS has settled the activation, or asked
  /// the user to approve it: the launch never waits for it.
  Future<void> _observeApplicationLocation() async {
    if (!PlatformFeatures.networkExtension) return;
    final code = await _safe(_window.networkExtensionError());
    if (_disposed || code != applicationLocationRequiredCode) return;
    _applicationLocationRefused = true;
    notifyListeners();
  }

  /// macOS: the kill switch can block traffic while its extension cannot run,
  /// for example not allowed again after FuzeVPN was reinstalled. The notice
  /// of a block found without a command then names the step to take.
  Future<void> _nameMissingExtension() async {
    if (!PlatformFeatures.networkExtension) return;
    final notice = errorMessage;
    final generation = _connectionStateMachine.generation;
    final code = await _safe(_window.networkExtensionError());
    final step = networkExtensionNotice(code);
    if (step == null ||
        !_isCurrentConnectionGeneration(generation) ||
        isConnectionBusy ||
        !retainsBlockingProtection ||
        !_retainedKillSwitchRequested ||
        errorMessage != notice) {
      return;
    }
    errorMessage = step;
    notifyListeners();
  }

  /// Disables on-demand, removes the VPN configuration and asks macOS to
  /// deactivate the network extension. Only a connection of the user
  /// installs them again, with the approvals macOS asks for: neither a
  /// connection that was waiting for the network or for its next attempt,
  /// nor the next launch and its launch connection, and FuzeVPN no longer
  /// opens at login.
  Future<void> uninstallNetworkExtension() async {
    if (!canUninstallNetworkExtension) return;
    const failed = 'L’extension réseau FuzeVPN n’a pas pu être désinstallée. Réessayez.';
    final generation = _connectionStateMachine.generation;
    _uninstallingNetworkExtension = true;
    networkExtensionMessage = null;
    networkExtensionFailed = false;
    networkExtensionLoginItemFailed = false;
    notifyListeners();
    // The state shown may be older than a session that macOS restored since.
    final states = await Future.wait([
      _readNativeState(_wireguard.networkProtectionStatus()),
      _readNativeState(_openVpn.networkProtectionStatus()),
    ]);
    if (_disposed) return;
    // Both families must explicitly confirm that the shared session is idle.
    if (states.any((status) => status?.active != false)) {
      _uninstallingNetworkExtension = false;
      if (states.contains(null)) {
        networkExtensionFailed = true;
        networkExtensionMessage = failed;
      }
      await _restoreRetainedNetworkProtection(expectedGeneration: generation);
      if (!_disposed) notifyListeners();
      return;
    }
    _noteUserStop();
    _cancelStartupAutoConnect();
    _cancelAutomaticReconnect();
    _migration.cancelReconnect();
    NetworkExtensionUninstallStatus status;
    try {
      status = await _window.uninstallNetworkExtension();
    } catch (_) {
      status = NetworkExtensionUninstallStatus.failed;
    }
    final removed =
        status == NetworkExtensionUninstallStatus.uninstalled ||
        status == NetworkExtensionUninstallStatus.uninstalledAfterRestart;
    unawaited(
      DiagnosticLog.record(
        area: 'runtime_state',
        event: removed ? 'completed' : 'failed',
        stage: 'extension_uninstall',
      ),
    );
    if (!_disposed && removed) {
      // The switch reflects whether the login item is enabled. A disabled
      // item can still be registered, and the last read may have failed.
      final cleared = await _preferences.setLaunchWithWindows(
        false,
        removing: true,
      );
      networkExtensionLoginItemFailed = !cleared;
    }
    _uninstallingNetworkExtension = false;
    if (_disposed) return;
    if (removed) _armedRuleOwner = null;
    // The failure of a connection says nothing of what is left.
    if (removed && vpnStatus == VpnStatus.error) _markNativeDisconnected();
    networkExtensionFailed = !removed || networkExtensionLoginItemFailed;
    networkExtensionMessage = switch (status) {
      NetworkExtensionUninstallStatus.uninstalled =>
        'L’extension réseau FuzeVPN a été désinstallée.',
      NetworkExtensionUninstallStatus.uninstalledAfterRestart => 'L’extension réseau FuzeVPN sera entièrement retirée au prochain redémarrage de votre Mac.',
      NetworkExtensionUninstallStatus.extensionKept => 'La configuration VPN de FuzeVPN a été retirée, mais macOS a gardé l’extension réseau. Réessayez pour la désinstaller.',
      NetworkExtensionUninstallStatus.unsupported ||
      NetworkExtensionUninstallStatus.failed => failed,
    };
    notifyListeners();
  }

  void _startTunnelHealthMonitoring() {
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = Timer.periodic(
      const Duration(seconds: 4),
      (_) => unawaited(_monitorTunnel()),
    );
  }

  Future<void> _monitorTunnel() async {
    // Checked first, in the same turn: the health check below starts at
    // once whenever a runtime exists.
    if (_observesProtectionWithoutRuntime) {
      await _observeProtectionWithoutRuntime();
    }
    unawaited(_observeConfigurationRequest());
    if (_observesSystemVpnState) await _observeSystemVpnState();
    await _checkTunnelHealth();
  }

  /// macOS: looks whether the running command, with nothing up nor blocked
  /// before it, waits for the user (see [vpnConfigurationRequested]).
  Future<void> _observeConfigurationRequest() async {
    if (!PlatformFeatures.systemVpnControls || _readingConfigurationRequest) {
      return;
    }
    var open = false;
    if (!_disposed &&
        _awaitsNativeCommand &&
        activeProtocol == null &&
        _retainedProtectionProtocol == null) {
      _readingConfigurationRequest = true;
      final status = await _readNativeState<NetworkProtectionStatus>(
        _wireguard.networkProtectionStatus(),
      );
      _readingConfigurationRequest = false;
      open = status?.configurationRequestOpen ?? false;
    }
    if (_disposed || _configurationRequestOpen == open) return;
    _configurationRequestOpen = open;
    notifyListeners();
  }

  bool get _observesProtectionWithoutRuntime =>
      !_disposed &&
      isInitialized &&
      _retainedProtectionRuntimeAbsent &&
      !runtimeOwnedByAnotherUser &&
      !_runtimeVerificationPending &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy;

  /// While no runtime process exists under a persisted protection, nothing
  /// publishes a change: the state is read again, passively, so that the
  /// window follows the service once Windows starts it. No call made here
  /// starts a runtime. The automatic reconnect that waited for one is
  /// scheduled as soon as a runtime answers under the same protection.
  Future<void> _observeProtectionWithoutRuntime() async {
    if (!_observesProtectionWithoutRuntime) return;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      await _loadTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
      );
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    if (!_isCurrentConnectionGeneration(generation) ||
        isConnectionBusy ||
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (_retainedProtectionProtocol == null) {
      // The protection is gone as well: the saved session, left unverified
      // under it, can be validated now.
      _scheduleSavedSessionVerificationRetry();
      return;
    }
    _scheduleAutomaticReconnect();
  }

  bool get _observesSystemVpnState =>
      PlatformFeatures.systemVpnControls &&
      !_disposed &&
      isInitialized &&
      // Sign-out performs its own read, even when the last one was idle.
      // A late monitor reply could hide the stop that read discovers.
      !_session.isSigningOut &&
      !_tunnelHealthCheckInProgress &&
      !isConnectionBusy &&
      !_runtimeVerificationPending &&
      !_tunnelHealthUnconfirmed &&
      !runtimeOwnedByAnotherUser &&
      const {
        VpnStatus.disconnected,
        VpnStatus.blocked,
        VpnStatus.error,
      }.contains(vpnStatus);

  /// Records what the runner reports of a stop made outside the application
  /// (macOS; Windows never reports one).
  void _noteStoppedOutsideApp(bool reported) {
    if (reported) {
      _stoppedOutsideAppSeenAt = _now();
    } else {
      // The runner no longer reports it: a later report is a new stop.
      _stoppedOutsideAppOverridden = false;
    }
  }

  /// One rule at most is on: a session that runs has replaced it, or is the
  /// one it started.
  void _noteOnDemandRule(VpnProtocol owner, NetworkProtectionStatus status) {
    if (status.onDemandArmed) {
      _armedRuleOwner = owner;
    } else if (status.active || _armedRuleOwner == owner) {
      _armedRuleOwner = null;
    }
  }

  /// macOS: the runner reports a stop made outside the application, and the
  /// user has not asked to connect since.
  bool get _stoppedOutsideAppObserved =>
      PlatformFeatures.systemVpnControls &&
      !_stoppedOutsideAppOverridden &&
      _nativeProtectionStates.values.any(
        (status) => status?.stoppedOutsideApp ?? false,
      );

  /// macOS: FuzeVPN was turned off outside the application (System
  /// Settings, the VPN menu, scutil, a removed configuration). Settled as an
  /// explicit Disconnect: nothing reconnects or resumes it on its own,
  /// nothing is retained, and no notice is shown, since the user did it.
  /// Without [operationId], nothing happens while a command runs.
  void _settleStoppedOutsideApp({int? operationId}) {
    if (operationId == null
        ? _nativeOperationBusy
        : !_acceptConnectionOperation(operationId)) {
      return;
    }
    _stoppedOutsideAppSeenAt = _now();
    if (!_stoppedOutsideAppSettled) {
      unawaited(
        DiagnosticLog.record(
          area: 'runtime_state',
          event: 'stopped_outside_app',
        ),
      );
    }
    _stoppedOutsideAppSettled = true;
    _noteUserStop();
    _cancelAutomaticReconnect();
    _cancelStartupAutoConnect();
    // A migration in progress must not re-arm the tunnel afterwards.
    _migration.cancelReconnect();
    _markNativeDisconnected(operationId: operationId);
    unawaited(_finishDeferredDeviceRemoval());
    notifyListeners();
  }

  /// macOS: on-demand, System Settings, the VPN menu and scutil start,
  /// restore and stop the session without this window. While it shows no
  /// session, the native state is read again on every monitor tick,
  /// passively: nothing here starts a session, and an unanswered read proves
  /// nothing.
  Future<void> _observeSystemVpnState() async {
    if (!_observesSystemVpnState) return;
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    final sessionEpoch = _session.epoch;
    bool superseded() =>
        !_isCurrentConnectionGeneration(generation) ||
        sessionEpoch != _session.epoch ||
        _nativeOperationBusy;
    final shown = vpnStatus;
    final doubted = _disconnectUnconfirmed;
    final proofLost = errorMessage == _unknownProtectionMessage;
    var changed = false;
    try {
      final states = await Future.wait([
        _readNativeState<NetworkProtectionStatus>(
          _wireguard.networkProtectionStatus(),
        ),
        _readNativeState<NetworkProtectionStatus>(
          _openVpn.networkProtectionStatus(),
        ),
      ]);
      if (superseded() || vpnStatus != shown) return;
      final armed = _armedRuleOwner;
      for (final (index, owner) in _nativeOwners.indexed) {
        if (states[index] case final status?) _noteOnDemandRule(owner, status);
      }
      if (_armedRuleOwner != armed) notifyListeners();
      final read = states.whereType<NetworkProtectionStatus>().toList();
      final reported = read.any((status) => status.stoppedOutsideApp);
      if (read.isNotEmpty) _noteStoppedOutsideApp(reported);
      if (reported) {
        if (!_stoppedOutsideAppOverridden &&
            (!_stoppedOutsideAppSettled || shown != VpnStatus.disconnected)) {
          _settleStoppedOutsideApp();
        }
        return;
      }
      if (read.length != states.length) {
        final owner = _retainedProtectionProtocol?.nativeOwner;
        final previous = _nativeProtectionStates[owner];
        if (owner != null && previous != null && previous.planConfirmed) {
          _nativeProtectionStates[owner] = previous.withoutConfirmation();
          _transitionConnection(null, VpnStatus.error);
          errorMessage = _unknownProtectionMessage;
          notifyListeners();
        }
        return;
      }
      final tunnel = read.any((status) => status.phase == 'tunnel');
      final prepared = read.any((status) => status.phase == 'prepared');
      final protectionChanged = _nativeOwners.indexed.any(
        (entry) =>
            !read[entry.$1].sameProtectionAs(_nativeProtectionStates[entry.$2]),
      );
      // Just after a stop made outside the application, a standby is the
      // system's restart of it, which the extension refuses.
      final seen = _stoppedOutsideAppSeenAt;
      final refusedRestart =
          _userStoppedVpn &&
          seen != null &&
          _now().difference(seen) < _stoppedOutsideAppRestarts;
      changed = switch (shown) {
        VpnStatus.disconnected => tunnel || (prepared && !refusedRestart),
        VpnStatus.blocked => tunnel || !prepared || protectionChanged,
        // An error stays over a partial protection that is still there.
        // A doubt about the session ends with this complete answer.
        _ =>
          tunnel ||
              doubted ||
              (prepared && protectionChanged && !refusedRestart) ||
              (_retainedProtectionProtocol != null && !prepared) ||
              (read.any((status) => status.blocksTraffic) && !refusedRestart),
      };
      if (changed) {
        await _loadTunnelState(
          observationOnly: true,
          expectedGeneration: generation,
        );
        if (superseded()) return;
        // A silent tunnel is read again at each tick, on the same path.
        if (vpnStatus != shown) _followApiPath();
      }
    } finally {
      _tunnelHealthCheckInProgress = false;
    }
    // The new state is already published. A concurrent preference write
    // delays the next command but cannot discard its reconnect decision.
    if (superseded()) return;
    if (changed && vpnStatus == VpnStatus.connected) {
      // The tunnel held the verification of the account while it was silent.
      unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
    }
    if (changed &&
        vpnStatus == VpnStatus.connected &&
        _userStoppedVpn &&
        (_stoppedTunnel == null ? doubted : !_stopWasReplaced)) {
      // The tunnel that a failed Disconnect left in doubt still runs.
      errorMessage = _tunnelStillActiveMessage;
      notifyListeners();
    } else if (changed && vpnStatus == VpnStatus.connected) {
      // A session came up without this window (on-demand restored it, or
      // the extension resumed it): no interruption or block holds any more.
      _acceptRestoredTunnel();
      errorMessage = _restoredElsewhereNotice;
      _cancelAutomaticReconnect();
      notifyListeners();
    } else if (changed &&
        retainsBlockingProtection &&
        _retainedKillSwitchRequested) {
      _onDemandGraceTicks = 0;
      unawaited(_nameMissingExtension());
      if (!_retainedProtectionAllowsRetry) return;
      if (vpnStatus == VpnStatus.blocked &&
          shown == VpnStatus.error &&
          !proofLost &&
          _blockedOpenVpnProfileMessage == null &&
          !usesAnotherAccountsVpn) {
        errorMessage = _userStoppedVpn
            ? _killSwitchStillBlocksMessage
            : _connectionFailedBlockedMessage;
        notifyListeners();
      }
      if (_verifiesSavedSessionWhileBlocked) {
        _scheduleSavedSessionVerificationRetry();
      }
      if (_retainedProtectionProtocol != null &&
          automaticReconnectEnabled &&
          !usesAnotherAccountsVpn &&
          !_userStoppedVpn &&
          !_reconnectNeedsUser.contains(deviceEnrollmentIssue?.kind)) {
        _automaticReconnectIntent ??= _retainedProtectionProtocol;
        _scheduleAutomaticReconnect();
      }
    } else if (changed &&
        vpnStatus == VpnStatus.disconnected &&
        shown != VpnStatus.disconnected) {
      // Nothing blocks any more: the kill-switch notice no longer holds.
      _noteSessionEnded('La connexion VPN s’est interrompue.');
      notifyListeners();
    } else if (_onDemandGraceTicks > 0 && --_onDemandGraceTicks == 0) {
      // Nothing came back meanwhile, or only for a moment: the automatic
      // reconnect resumes a vanished session once on-demand had its chance.
      _scheduleAutomaticReconnect();
    }
  }

  Future<void> _checkTunnelHealth() async {
    // A skipped timer tick is not a new observation. In particular it
    // cannot break a sequence of negative replies from a slow runtime.
    if (_disposed || _tunnelHealthCheckInProgress || isConnectionBusy) return;
    if (runtimeOwnedByAnotherUser) {
      _tunnelHealthCheckInProgress = true;
      try {
        // Ownership can be released from the other desktop. Refresh the
        // read-only snapshot so this window does not remain disabled forever.
        await _loadTunnelState();
      } finally {
        _tunnelHealthCheckInProgress = false;
      }
      return;
    }
    final protocol = activeProtocol;
    if ((vpnStatus != VpnStatus.connected && !_tunnelHealthUnconfirmed) ||
        protocol == null) {
      _consecutiveDisconnectedChecks = 0;
      return;
    }
    _tunnelHealthCheckInProgress = true;
    final generation = _connectionStateMachine.generation;
    try {
      final connected = await _isTunnelStillConnected(protocol);
      if (!_isCurrentConnectionGeneration(generation) ||
          (vpnStatus != VpnStatus.connected && !_tunnelHealthUnconfirmed) ||
          activeProtocol != protocol) {
        _consecutiveDisconnectedChecks = 0;
        return;
      }
      if (isConnectionBusy) return;
      if (connected) {
        _consecutiveDisconnectedChecks = 0;
        _consecutiveHealthFailures = 0;
        final now = _now();
        if (!(_tunnelUsedAt?.isAfter(now) ?? false)) _tunnelUsedAt = now;
        if (PlatformFeatures.sharedVpnConfiguration) {
          // A healthy engine may now serve another account or different
          // routes. Publish recovery together with the fresh observation.
          await _observeSessionOwner(protocol);
        } else if (_clearTunnelHealthFailure()) {
          _transitionConnection(null, VpnStatus.connected);
          notifyListeners();
        }
        return;
      }
      _consecutiveHealthFailures = 0;
      _consecutiveDisconnectedChecks++;
      if (_consecutiveDisconnectedChecks < 2) return;
      _consecutiveDisconnectedChecks = 0;
      _tunnelHealthUnconfirmed = false;
      _disconnectUnconfirmed = false;
      _followApiPath();
      final ofAnotherAccount = usesAnotherAccountsVpn;
      if (PlatformFeatures.systemVpnControls) {
        // Turned off outside the application: an explicit Disconnect, which
        // nothing may undo by reconnecting.
        await _networkProtectionOwner();
        if (!_isCurrentConnectionGeneration(generation) ||
            _nativeOperationBusy) {
          return;
        }
        if (_stoppedOutsideAppObserved) {
          _settleStoppedOutsideApp();
          return;
        }
      }
      _rememberTunnelLoss(protocol, foreign: ofAnotherAccount);
      final retainedProtection = await _restoreRetainedNetworkProtection(
        expectedGeneration: generation,
        message: 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
      );
      if (!_isCurrentConnectionGeneration(generation)) return;
      if (retainedProtection) {
        notifyListeners();
        return;
      }
      if (_transitionConnection(null, VpnStatus.disconnected)) {
        activeProtocol = null;
        _retainedProtectionProtocol = null;
        tunnelLocationId = null;
        connectedAt = null;
        // Without the kill switch the service releases the confinement by
        // itself once the tunnel is gone: traffic now flows without the VPN.
        _noteSessionEnded(_tunnelInterruption);
        notifyListeners();
      }
    } catch (_) {
      // Failure to observe the tunnel does not prove it is down. Bound the
      // time for which the UI may retain its last verified connected status.
      if (_isCurrentConnectionGeneration(generation) &&
          !isConnectionBusy &&
          activeProtocol == protocol &&
          (vpnStatus == VpnStatus.connected || _tunnelHealthUnconfirmed)) {
        _consecutiveDisconnectedChecks = 0;
        _consecutiveHealthFailures++;
        if (_consecutiveHealthFailures >= 3) {
          if (_consecutiveHealthFailures == 3) {
            _emitDiagnosticFailure(
              'runtime_status_unavailable',
              operation: 'probe',
              stage: 'network_check',
            );
          }
          _tunnelHealthUnconfirmed = true;
          _disconnectUnconfirmed = true;
          _transitionConnection(null, VpnStatus.error);
          errorMessage = 'L’état du tunnel VPN ne peut plus être confirmé. Réessayez la déconnexion ou attendez sa vérification.';
          notifyListeners();
        }
      }
    } finally {
      _tunnelHealthCheckInProgress = false;
      if (_isCurrentConnectionGeneration(generation) &&
          vpnStatus != VpnStatus.connected &&
          !_tunnelHealthUnconfirmed) {
        _scheduleAutomaticReconnect();
      }
    }
  }

  bool _clearTunnelHealthFailure() {
    if (!_tunnelHealthUnconfirmed) return false;
    _tunnelHealthUnconfirmed = false;
    _disconnectUnconfirmed = false;
    errorMessage = null;
    return true;
  }

  /// The location this window connected [protocol] to. It does not know that
  /// of a session of another macOS account.
  String? _knownLocationOf(VpnProtocol? protocol) =>
      usesAnotherAccountsVpn ? null : _knownTunnelLocationIds[protocol];

  String get _tunnelInterruption => killSwitchEnabled
      ? 'La connexion VPN s’est interrompue.'
      : 'La connexion VPN s’est interrompue. Sans kill switch, votre trafic n’est plus protégé par le VPN.';

  // Both a negative health check and a later owner snapshot can reveal a
  // loss. Only the account that lost its own tunnel can start a new episode.
  void _rememberTunnelLoss(VpnProtocol protocol, {required bool foreign}) {
    if (foreign ||
        usesAnotherAccountsVpn ||
        _userStoppedVpn ||
        !automaticReconnectEnabled ||
        !_mayReconnect(protocol)) {
      return;
    }
    _automaticReconnectIntent = protocol;
    _automaticReconnectAttempts = 0;
    _connectivityCycleRestarts = 0;
    _ignoreConnectivityEventsUntil = _now();
  }

  /// macOS: another account may replace the tunnel shown here without this
  /// window ever reading it as down (fast user switching).
  Future<void> _observeSessionOwner(VpnProtocol protocol) async {
    final before = usesAnotherAccountsVpn;
    final sessionEpoch = _session.epoch;
    final previous = _nativeProtectionStates[protocol.nativeOwner];
    final generation = _connectionStateMachine.generation;
    bool superseded() =>
        !_isCurrentConnectionGeneration(generation) ||
        sessionEpoch != _session.epoch ||
        _nativeOperationBusy;
    // A preference write can start during the read. It governs the next
    // command, and must not interrupt publication of the current session.
    final reading = await _readNativeProtection(protocol.nativeOwner);
    if (reading == null || superseded()) return;
    final next = reading.status;
    // A replacement may have the same protocol but a silent peer. A route
    // update also changes generation: keep the location if health checks out.
    final verifyPeer =
        next != null &&
        next.phase == 'tunnel' &&
        (next.ownedByAnotherUser != before ||
            next.sessionGeneration != previous?.sessionGeneration);
    final peerLost = verifyPeer && await _readFamilyHealth(protocol) != true;
    if (superseded()) return;
    _publishNativeProtection(protocol.nativeOwner, next, reading.active);
    final recovering = _clearTunnelHealthFailure();
    // Engine health alone cannot transfer a different desktop's session
    // to this account. Keep its ownership guard, discard the stale routes.
    if (reading.active != false &&
        previous != null &&
        previous.ownedByAnotherUser) {
      _nativeProtectionStates[protocol.nativeOwner] ??= previous
          .withoutConfirmation();
    }
    final current = _nativeProtectionStates[protocol.nativeOwner];
    if (reading.active == false ||
        peerLost ||
        (current != null &&
            (current.phase != 'tunnel' ||
                _differentWireGuardBackend(protocol) ||
                (current.sessionOwner != null &&
                    current.sessionOwner != previous?.sessionOwner)))) {
      // The health check may have preceded a replacement, suspension, or
      // an engine change within the WireGuard family.
      final foreign = before || usesAnotherAccountsVpn;
      final stopped = _stoppedOutsideAppObserved;
      await _loadTunnelState(
        observationOnly: true,
        expectedGeneration: generation,
      );
      if (superseded()) return;
      _followApiPath();
      if (vpnStatus == VpnStatus.connected) {
        if (_stopWasReplaced) _acceptRestoredTunnel();
        return;
      }
      if (stopped || _stoppedOutsideAppObserved) {
        _settleStoppedOutsideApp();
        return;
      }
      if (_runtimeVerificationPending || _disconnectUnconfirmed) return;
      _rememberTunnelLoss(protocol, foreign: foreign);
      if (vpnStatus == VpnStatus.disconnected) {
        // A vanished kill-switch session first gives on-demand its chance.
        _noteSessionEnded(_tunnelInterruption);
      }
      notifyListeners();
      return;
    }
    if (recovering) _transitionConnection(null, VpnStatus.connected);
    if (_stopWasReplaced) {
      _acceptRestoredTunnel();
      if (errorMessage == _tunnelStillActiveMessage) errorMessage = null;
    }
    if (usesAnotherAccountsVpn != before) {
      tunnelLocationId = _knownLocationOf(activeProtocol);
      connectedAt = null;
    } else if (!recovering &&
        (current?.sameProtectionAs(previous) ??
            (previous == null && _splitTunnelNotice == null))) {
      return;
    }
    _restoreSplitTunnelNotice(protocol);
    notifyListeners();
  }

  @visibleForTesting
  Future<void> checkTunnelHealthNow() => _monitorTunnel();

  @visibleForTesting
  Future<void> loadOpenVpnRenewalMarkerNow() => _loadOpenVpnRenewalRequest();

  /// Resolves the real server location before the UI asks the user to confirm
  /// an asynchronous move. It never makes the target appear active early.
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async {
    if (isConnectionBusy) return LocationChangePreparation.unavailable;
    if (isLocationMigrationActive) {
      return LocationChangePreparation.migrationInProgress;
    }
    _locationDialog = null;
    if (vpnStatus == VpnStatus.connected) {
      final activeLocationId = tunnelLocationId;
      if (activeLocationId == target.id) {
        return LocationChangePreparation.alreadyOnTarget;
      }
      if (_accountSessionEnded) return LocationChangePreparation.signInRequired;
      _locationDialog = (
        target: target,
        stop: _userStopEpoch,
        session: _session.epoch,
        userId: profile?.userId,
      );
      pendingTargetLocation = target;
      locationMigrationError = null;
      notifyListeners();
      return LocationChangePreparation.confirmationRequired;
    }
    return _saveLocationChoice(target);
  }

  /// Only a connection may ask the service to move the device.
  Future<LocationChangePreparation> _saveLocationChoice(
    Location target, {
    bool afterStop = false,
  }) async {
    final beforeSave = _userStopEpoch;
    if (!await _selectLocation(target, userChoice: true)) {
      return LocationChangePreparation.saveFailed;
    }
    final chosen = selectedLocation;
    if (chosen == null || chosen.id != target.id) {
      pendingTargetLocation = null;
      errorMessage = _locationUnavailableMessage;
      _notify();
      return LocationChangePreparation.unavailable;
    }
    if (afterStop || beforeSave != _userStopEpoch) {
      return LocationChangePreparation.selectedForLater;
    }
    _replaceAwaitedLocationChange(chosen);
    _noteLocationChosen(chosen);
    if (!vpnProtocol.usesWireGuardActivation) {
      pendingTargetLocation = chosen;
      locationMigrationError = null;
      notifyListeners();
    }
    return LocationChangePreparation.selectedLocally;
  }

  void _noteLocationChosen(Location target) {
    if (_failedLocationChange != null) _failedLocationChange = target;
    if (requiresExplicitDisconnect || _automaticReconnectIntent != null) {
      _locationChosenWhileDown = target;
    }
  }

  /// Closing a dialog cannot cancel a migration started under it.
  void dismissLocationDialog(Location target) {
    final dialog = _locationDialog;
    if (dialog == null || dialog.target.id != target.id) return;
    _locationDialog = null;
    if (!isLocationMigrationActive &&
        identical(pendingTargetLocation, dialog.target)) {
      pendingTargetLocation = null;
      _notify();
    }
  }

  /// Applies the single confirmation shared by WireGuard and OpenVPN.
  Future<void> confirmPreparedLocationChange() {
    if (pendingTargetLocation == null) return Future<void>.value();
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      (operationId) => _confirmPreparedLocationChange(operationId),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  /// Carries out the change to [target] that the user confirms in a dialog,
  /// under which the tunnel may have been lost, restored or stopped. A stop
  /// after the dialog opened permits only a choice for the next connection.
  Future<LocationChangePreparation> confirmLocationChange(
    Location target,
  ) async {
    final dialog = _locationDialog;
    if (dialog != null && dialog.target.id != target.id) {
      return LocationChangePreparation.unavailable;
    }
    dismissLocationDialog(target);
    final openedAt = dialog?.stop ?? _userStopEpoch;
    final stopping = isStoppingVpn;
    // An automatic attempt or a stop: the change follows it, never joins it.
    var running = _stopRequest ?? _connectionCommand;
    while (running != null) {
      await _safe<void>(running);
      running = _stopRequest ?? _connectionCommand;
    }
    bool current() => dialog == null
        ? !_disposed
        : _isCurrentSession(dialog.session, dialog.userId);
    if (!current()) return LocationChangePreparation.unavailable;
    final attemptMissing =
        !_userStoppedVpn &&
        vpnStatus == VpnStatus.error &&
        _automaticReconnectIntent == null;
    final latest = _currentDestination(target);
    if (latest == null) {
      pendingTargetLocation = null;
      errorMessage = _locationUnavailableMessage;
      notifyListeners();
      return LocationChangePreparation.unavailable;
    }
    // The original dialog cannot authorize a restart after a Disconnect.
    // Even if the old tunnel still runs, remember the next destination.
    if (stopping || _userStopEpoch != openedAt) {
      if (isConnectionBusy) return LocationChangePreparation.unavailable;
      if (isLocationMigrationActive) {
        return LocationChangePreparation.migrationInProgress;
      }
      pendingTargetLocation = null;
      return _saveLocationChoice(latest, afterStop: true);
    }
    final outcome = await prepareLocationChange(latest);
    _locationDialog = null;
    if (!current()) return LocationChangePreparation.unavailable;
    if (_userStopEpoch != openedAt &&
        outcome == LocationChangePreparation.selectedLocally) {
      return LocationChangePreparation.selectedForLater;
    }
    if (attemptMissing &&
        outcome == LocationChangePreparation.selectedLocally) {
      // No attempt is due that would go to the server chosen.
      await _runConnectionCommand(
        (operationId) => _startDeviceConnection(
          identityWasReset: false,
          operationId: operationId,
        ),
        initialState: VpnStatus.preparing,
        userConnect: true,
      );
      return LocationChangePreparation.confirmationRequired;
    }
    if (outcome == LocationChangePreparation.confirmationRequired) {
      await confirmPreparedLocationChange();
    }
    return outcome;
  }

  static const _locationChangeFailedMessage =
      'Le changement de serveur n’a pas pu être effectué.';

  Future<void> startPreparedLocationMigration({bool connectWhenReady = false}) {
    if (pendingTargetLocation == null || isLocationMigrationActive) {
      return Future<void>.value();
    }
    final wasConnected = vpnStatus == VpnStatus.connected;
    final reconnectProtocol = wasConnected ? activeProtocol : null;
    return _runConnectionCommand(
      (operationId) => _startPreparedLocationMigration(
        connectWhenReady: connectWhenReady,
        operationId: operationId,
        reconnectProtocol: reconnectProtocol,
      ),
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  /// Errors after which the server no longer carries the migration on.
  /// Transient ones (an unavailable signer, a pending migration, unknown
  /// codes) keep following it.
  /// The refusals of a location that may have left the service since the list
  /// was read.
  static const _locationMayBeGone = {
    HttpStatus.badRequest,
    HttpStatus.notFound,
    HttpStatus.gone,
    HttpStatus.unprocessableEntity,
  };

  static const _terminalLocationMigrationErrorCodes = {
    'location_migration_blocked',
    'target_ca_mismatch',
    'target_unavailable',
    'invalid_location',
    'location_migration_conflict',
  };

  /// Whether the server may be moving the device although the request that
  /// asks for it failed with [error]: its answer was lost or unusable, or it
  /// says that a change is in progress. A stated refusal moves nothing.
  bool _mayHaveStartedLocationMigration(ApiException error) =>
      error.errorCode == 'location_migration_pending' ||
      (!_hasLocalApiCause(error) &&
          (error.statusCode == HttpStatus.requestTimeout ||
              error.statusCode >= HttpStatus.internalServerError) &&
          _locationCapacityIssue(error) == null &&
          error.errorCode != 'openvpn_signer_unavailable' &&
          !_terminalLocationMigrationErrorCodes.contains(error.errorCode));

  /// Used by the interface and tests to retry a persisted migration without
  /// creating a second migration request.
  Future<void> pollLocationMigrationNow() =>
      _connectAfterLocationMigration(_pollLocationMigration());

  /// Re-reads the protected resume marker for the signed-in account.
  Future<void> resumeLocationMigration() {
    _migration.pollingStartedAt = _now();
    return _connectAfterLocationMigration(_resumeStoredLocationMigration());
  }

  Future<void> setTheme(ThemeMode value) async {
    await _preferences.persistExperience(
      () => _store.saveThemeMode(value.name),
      () => themeMode = value,
      'Le thème n’a pas pu être enregistré sur cet ordinateur.',
    );
  }

  static const languageSaveError =
      'La langue n’a pas pu être enregistrée sur cet ordinateur.';

  /// The sign-in dialog cannot show the settings page. Return this write's
  /// error independently of any other preferences that may also be pending.
  Future<String?> setLanguage(AppLanguage value) async {
    final saved = await _preferences.persistExperience(
      () => _store.saveAppLanguage(value.storageValue),
      () => language = value,
      languageSaveError,
      field: PreferenceField.language,
    );
    return saved ? null : languageSaveError;
  }

  Future<void> setVpnProtocol(VpnProtocol value) async {
    await setProtocolPreference(switch (value) {
      VpnProtocol.openVpn => VpnProtocolPreference.openVpn,
      VpnProtocol.wireGuard => VpnProtocolPreference.wireGuard,
      VpnProtocol.amneziaWg => VpnProtocolPreference.amneziaWg,
      VpnProtocol.stealth => VpnProtocolPreference.stealth,
    });
  }

  Future<void> setProtocolPreference(VpnProtocolPreference value) async {
    if (requiresExplicitDisconnect || isConnectionBusy) {
      errorMessage = 'Déconnectez-vous avant de modifier le protocole VPN.';
      notifyListeners();
      return;
    }
    await _persistProtocolPreference(value);
  }

  bool get canSwitchFromBlockedAmneziaWg =>
      !isConnectionBusy &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      profile != null &&
      activeProtocol == null &&
      vpnStatus == VpnStatus.blocked &&
      _retainedProtectionProtocol == VpnProtocol.amneziaWg;

  Future<void> chooseAmneziaWgAlternative(VpnProtocolPreference value) async {
    if (!requiresExplicitDisconnect) {
      await setProtocolPreference(value);
      return;
    }
    final selected = selectedLocation;
    if (!canSwitchFromBlockedAmneziaWg || selected == null) return;
    final protocol = switch (value) {
      VpnProtocolPreference.wireGuard => VpnProtocol.wireGuard,
      VpnProtocolPreference.openVpn when openVpnRuntimeAvailable =>
        VpnProtocol.openVpn,
      _ => null,
    };
    final reconnects = _automaticReconnectIntent != null;
    if (!selected.supportedProtocols.contains(protocol) ||
        !await _persistProtocolPreference(value) ||
        !canSwitchFromBlockedAmneziaWg ||
        selectedLocation?.id != selected.id) {
      return;
    }
    if (reconnects) {
      // The attempts go on with the protocol chosen, to the server selected:
      // the runtime could only resume the connection it lost.
      _automaticReconnectIntent = protocol;
      _locationChosenWhileDown = selected;
    }
    await _connectBetweenAttempts(
      (operationId) => _quickConnect(operationId, disconnect: false),
    );
  }

  Future<bool> _persistProtocolPreference(VpnProtocolPreference value) =>
      _preferences.persistExperience(
        () => _store.saveVpnProtocol(switch (value) {
          VpnProtocolPreference.automatic => 'auto',
          VpnProtocolPreference.wireGuard => 'wireguard',
          VpnProtocolPreference.openVpn => 'openvpn',
          VpnProtocolPreference.amneziaWg => 'amneziawg',
          VpnProtocolPreference.stealth => 'stealth',
        }),
        () {
          // The write queue blocks starts until this choice is durable.
          // Keep tracking any server-side move, without reconnecting the
          // protocol that the user just replaced.
          _cancelAutomaticReconnect();
          _migration.cancelReconnect();
          _preferences.applyProtocolPreference(value);
          if (!_connectionChoicesPending) _resolveLocationForProtocol();
          errorMessage = null;
          // A device enrolled under a manual choice has no alternative
          // profile yet: prepare them before the first blocked network.
          if (value == VpnProtocolPreference.automatic) {
            _scheduleProfilePreparation();
          }
        },
        'Le protocole VPN n’a pas pu être enregistré sur cet ordinateur.',
        field: PreferenceField.protocol,
      );

  Future<bool> _prepareConnectionNetworkProtection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    if (!_preparesConnectionNetworkProtection) return true;
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(
      area: area,
      event: 'network_protection_prepare_started',
    );
    // macOS: a prepare that the user did not ask for (automatic reconnect,
    // launch connection, migration) never undoes a stop made outside the
    // application: the runner refuses it with connection_cancelled.
    final automaticResume =
        PlatformFeatures.systemVpnControls && !_connectionRequestedByUser;
    _wireguard.automaticResume = automaticResume;
    _openVpn.automaticResume = automaticResume;
    try {
      await _changingApiPath(switch (protocol) {
        VpnProtocol.wireGuard => _wireguard.prepareNetworkProtection(),
        VpnProtocol.stealth => _wireguard.prepareStealthConnection(),
        VpnProtocol.openVpn => _openVpn.prepareNetworkProtection(),
        VpnProtocol.amneziaWg => _wireguard.prepareAmneziaWgConnection(),
      });
      if (!_acceptConnectionOperation(operationId)) return false;
      _retainedProtectionProtocol = protocol;
      await DiagnosticLog.record(
        area: area,
        event: 'network_protection_prepare_succeeded',
      );
      // An automatic attempt may have waited behind the extension's own.
      return !_automaticReconnectInProgress ||
          !await _adoptResumedSession(operationId);
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      // Preparing the kill switch can be the first call to request elevation.
      if (error.code == connectionCancelledCode && automaticResume) {
        // macOS: the runner refused to undo a stop made outside the
        // application. The command ends as a cancelled connect would.
        _recordNativeConnectionFailure(operationId, connectionCancelledCode);
        _settleStoppedOutsideApp(operationId: operationId);
        return false;
      }
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(operationId, area: area, error: error);
        notifyListeners();
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      _recordNativeConnectionFailure(operationId, error.code);
      // Set first: a tunnel still up keeps this notice over its connected
      // state; a retained protection replaces it with its own.
      final failure = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage(error.code)
          : _openVpnPlatformErrorMessage(error.code);
      errorMessage = failure;
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
      );
      if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = failure;
      }
      notifyListeners();
      return false;
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: area,
        event: 'network_protection_prepare_failed',
        stage: 'network_protection_prepare',
        error: error,
      );
      final failure = killSwitchEnabled
          ? 'Windows n’a pas pu préparer le kill switch avant la connexion VPN.'
          : protocol.nativeOwner == VpnProtocol.wireGuard
          ? 'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.'
          : 'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.';
      errorMessage = failure;
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
      );
      if (!retained && _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = failure;
      }
      notifyListeners();
      return false;
    }
  }

  bool get canChangeNetworkProtection =>
      !requiresExplicitDisconnect && !restartsOnDemand && !isConnectionBusy;

  bool get _canSaveDisconnectedSecuritySettings =>
      !requiresExplicitDisconnect &&
      !restartsOnDemand &&
      !_isInstallingUpdate &&
      !_session.isSigningOut &&
      _connectionCommand == null &&
      !_isRevokingCurrentDevice;

  bool get _canWritePreferences =>
      !_disposed && !_session.isSigningOut && !_isInstallingUpdate;

  Future<void> _persistSecuritySettingsChange({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? ipv4Only,
    bool? automaticReconnect,
    bool discardCorrupt = false,
    bool requiresDisconnectedTunnel = false,
  }) {
    if (!_canWritePreferences) return Future<void>.value();
    return _preferences.persistSecurity(
      killSwitch: killSwitch,
      dnsProtection: dnsProtection,
      webRtcProtection: webRtcProtection,
      ipv4Only: ipv4Only,
      automaticReconnect: automaticReconnect,
      discardCorrupt: discardCorrupt,
      mayStart: () => _canWritePreferences,
      mayCommit: () =>
          !requiresDisconnectedTunnel || _canSaveDisconnectedSecuritySettings,
      onApplied: () {
        _preferences.configureNative(_wireguard, _openVpn);
        if (!automaticReconnectEnabled) _cancelAutomaticReconnect();
      },
    );
  }

  Future<void> setKillSwitch(bool value) => _persistSecuritySettingsChange(
    killSwitch: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> retrySecuritySettings({bool discardCorrupt = false}) =>
      _persistSecuritySettingsChange(
        requiresDisconnectedTunnel: true,
        discardCorrupt: discardCorrupt,
      );

  Future<void> setDnsProtection(bool value) => _persistSecuritySettingsChange(
    dnsProtection: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setWebRtcProtection(bool value) =>
      _persistSecuritySettingsChange(
        webRtcProtection: value,
        requiresDisconnectedTunnel: true,
      );

  Future<void> setIpv4Only(bool value) => _persistSecuritySettingsChange(
    ipv4Only: value,
    requiresDisconnectedTunnel: true,
  );

  Future<void> setAutomaticReconnect(bool value) =>
      _persistSecuritySettingsChange(automaticReconnect: value);

  /// Saves the split-tunnel preferences, only while disconnected like the
  /// other network protections. They take effect at the next connection.
  Future<void> setSplitTunnel(SplitTunnelSettings value) =>
      _updateSplitTunnel(value);

  Future<void> retrySplitTunnelSettings({bool discardCorrupt = false}) =>
      _updateSplitTunnel(null, discardCorrupt: discardCorrupt);

  Future<void> _updateSplitTunnel(
    SplitTunnelSettings? value, {
    bool discardCorrupt = false,
  }) {
    if (!_canWritePreferences) return Future<void>.value();
    return _preferences.persistSplitTunnel(
      value,
      discardCorrupt: discardCorrupt,
      mayStart: () => _canWritePreferences,
      mayCommit: () => _canSaveDisconnectedSecuritySettings,
      onApplied: () => _preferences.configureNative(_wireguard, _openVpn),
    );
  }

  void _ignoreConnectivityEvents(Duration duration) {
    final candidate = _now().add(duration);
    if (candidate.isAfter(_ignoreConnectivityEventsUntil)) {
      _ignoreConnectivityEventsUntil = candidate;
    }
  }

  void _cancelAutomaticReconnect() {
    _reconnectGeneration++;
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectIntent = null;
    _failedLocationChange = null;
    _locationChosenWhileDown = null;
    _automaticReconnectAttempts = 0;
    _nativeResumeUnanswered = false;
    _connectivityCycleRestarts = 0;
    _onDemandGraceTicks = 0;
    _hintDuringReconnect = null;
  }

  /// macOS: the kill-switch session ended without a stop of this
  /// application, and nothing reports a stop made outside it yet. macOS
  /// on-demand restores such a session by itself: the automatic reconnect
  /// waits a few monitor ticks for it, or for the runner to report that
  /// FuzeVPN was turned off, before it starts a session itself.
  void _awaitOnDemandRestore() {
    if (!PlatformFeatures.systemVpnControls || !killSwitchEnabled) return;
    _reconnectGeneration++;
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _onDemandGraceTicks = _onDemandGrace;
  }

  /// The session ended, and nothing reports a stop made outside the
  /// application. After a Disconnect that failed, it is that stop, which
  /// only ended late. Otherwise [interruption] is shown and, on macOS, where
  /// the kill-switch session itself is gone, on-demand restores it or the
  /// user turned it off outside the application: a session started here at
  /// once could undo that stop.
  void _noteSessionEnded(String interruption) {
    if (_userStoppedVpn) {
      errorMessage = _killSwitchReleaseRefused
          ? _killSwitchReleaseRefusedMessage
          : null;
      return;
    }
    errorMessage = interruption;
    _awaitOnDemandRestore();
  }

  bool get _quickReconnectsUsed =>
      _automaticReconnectAttempts >= _reconnectDelays.length;

  /// The wait before the next automatic attempt, or null when none follows.
  /// On Windows the retained state then waits for a connectivity hint or
  /// the user. On macOS an outage beyond the router ends without any hint:
  /// the attempts go on, slowly, until one succeeds or the user stops them.
  Duration? get _nextReconnectDelay {
    if (!_quickReconnectsUsed) {
      return Duration(seconds: _reconnectDelays[_automaticReconnectAttempts]);
    }
    return PlatformFeatures.endlessReconnect &&
            !_reconnectNeedsUser.contains(deviceEnrollmentIssue?.kind)
        ? slowReconnectDelay
        : null;
  }

  void _scheduleAutomaticReconnect({Duration? delay}) {
    if (_automaticReconnectIntent == VpnProtocol.openVpn &&
        _openVpnProfileRefusal != null) {
      _cancelAutomaticReconnect();
      return;
    }
    final next = _nextReconnectDelay;
    if (_disposed ||
        _isInstallingUpdate ||
        _session.isSigningOut ||
        // After an explicit stop, only the user connects again.
        _userStoppedVpn ||
        // macOS on-demand may still restore the session (see
        // [_awaitOnDemandRestore]): the idle observer schedules it after.
        _onDemandGraceTicks > 0 ||
        // An attempt would start the runtime that does not exist: the tunnel
        // monitor schedules it once a runtime answers.
        _retainedProtectionRuntimeAbsent ||
        _nativeOwnedByAnotherUser ||
        !automaticReconnectEnabled ||
        _automaticReconnectIntent == null ||
        (_accountSessionEnded &&
            !_resumesWithoutAccount(_automaticReconnectIntent!)) ||
        next == null ||
        _automaticReconnectTimer != null) {
      return;
    }
    final generation = ++_reconnectGeneration;
    _automaticReconnectTimer = Timer(delay ?? next, () {
      if (generation == _reconnectGeneration) {
        unawaited(_reconnectAfterWindowsEvent());
      }
    });
    if (reconnectsByItself) notifyListeners();
  }

  /// Starts the attempts again from the shortest delay after a connectivity
  /// hint, within the restarts left to the episode.
  void _restartReconnectCycle(WindowsConnectivityEvent event) {
    if (_automaticReconnectIntent == null ||
        // Nothing can be scheduled while no runtime exists: the hint must
        // not use up the restarts of the cycle that follows.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (event == WindowsConnectivityEvent.systemResumed) {
      _connectivityCycleRestarts = 0;
    } else if (_connectivityCycleRestarts >= _connectivityCycleRestartLimit) {
      // The cycle already restarted that many times in this episode: the
      // attempts left in it still run.
      return;
    } else {
      _connectivityCycleRestarts++;
    }
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectAttempts = 0;
    _scheduleAutomaticReconnect(
      delay: event == WindowsConnectivityEvent.systemResumed
          ? const Duration(seconds: 2)
          : const Duration(seconds: 3),
    );
  }

  /// Validates the saved account without login, native identity work, cached
  /// tunnel reconnection or a location migration. Only confirmed authentication
  /// rejection may remove the saved credential. The launch connection, if it
  /// waits for this account, follows as it does after an automatic check.
  Future<void> retrySavedSessionVerification() async {
    if (_session.verificationDeferredByServer) return;
    _cancelSavedSessionVerificationRetry();
    _api.invalidateBootstrapCache();
    await _recoverSavedSession(allowAutoConnect: false);
    await _resumeDeferredStartupAutoConnect();
  }

  /// The network path to the API changed under this process: neither the
  /// addresses resolved for the previous one nor its kept connections serve.
  void _refreshApiPath() {
    _api.invalidateBootstrapCache();
    _api.resetConnections();
  }

  /// Runs a native tunnel operation, which moves this process to another
  /// path. The request that follows it (a server change, an enrollment)
  /// would otherwise leave on a connection of the previous path. Windows
  /// resolves the API the same way with and without a tunnel, so its answer
  /// is kept there; the macOS relay exists only without one.
  Future<T> _changingApiPath<T>(Future<T> operation) =>
      operation.whenComplete(_followApiPath);

  /// The same for a tunnel that came up or ended without a request of this
  /// window.
  void _followApiPath() {
    if (_disposed) return;
    if (PlatformFeatures.apiUnderKillSwitch) _api.invalidateBootstrapCache();
    _api.resetConnections();
  }

  Future<void> _handleWindowsConnectivityEvent(
    WindowsConnectivityEvent event,
  ) async {
    if (_connectionCommand != null) {
      // The adapter being started fires these hints. A fresh API resolution
      // would queue behind that connect on the single privileged worker and
      // outlive its own timeout, so the refresh waits for the command.
      _bootstrapInvalidationDeferred = true;
    } else {
      _refreshApiPath();
    }
    unawaited(_resumeDiagnostics());
    if (_isInstallingUpdate) return;
    // Without a saved session, the startup assignment (before it) or the end
    // of initialization (after it) clears this flag again.
    if (!isInitialized && _canAutoConnectOnLaunch) {
      // Before initialization ends, this hint cannot let the saved session
      // be verified nor the launch connection start, and the startup request
      // it may have disturbed fails meanwhile. The launch connection is
      // deferred, not dropped: the verification retries resume it once the
      // session is confirmed (see [_resumeDeferredStartupAutoConnect]).
      _deferredStartupAutoConnect = true;
    }
    // After an explicit stop the saved session is still validated, but the
    // launch connection it could start is not.
    await _recoverSavedSession(allowAutoConnect: !_userStoppedVpn);
    refreshLocationsIfStale();
    if (!isConnectionBusy &&
        isInitialized &&
        profile != null &&
        !_now().isBefore(_ignoreConnectivityEventsUntil)) {
      _scheduleProfilePreparation();
    }
    if (_disposed || _session.isSigningOut || _nativeOwnedByAnotherUser) return;
    if (!automaticReconnectEnabled ||
        (profile == null &&
            !savedSessionVerificationPending &&
            (_automaticReconnectIntent == null ||
                _retainedProtectionProtocol == null))) {
      return;
    }
    if (_automaticReconnectInProgress) {
      // Decided once the attempt ends (see [_performAutomaticReconnect]).
      if (_hintDuringReconnect != WindowsConnectivityEvent.systemResumed) {
        _hintDuringReconnect = event;
      }
      return;
    }
    if (_now().isBefore(_ignoreConnectivityEventsUntil)) return;
    if (vpnStatus == VpnStatus.connected && activeProtocol != null) {
      // macOS: a kill-switch session read as gone may have been turned off
      // outside the application. The health monitor confirms the loss and
      // leaves on-demand its chance (see [_awaitOnDemandRestore]).
      if (PlatformFeatures.systemVpnControls && killSwitchEnabled) return;
      final protocol = activeProtocol!;
      if (event == WindowsConnectivityEvent.networkAvailable ||
          PlatformFeatures.tunnelFollowsNetwork) {
        // A connectivity hint (any interface change, the tunnel's own
        // adapter included) is no evidence against a running tunnel: only a
        // tunnel the runtime reports down is reconnected. An unanswered read
        // is left to the health monitor, which bounds that uncertainty.
        final generation = _connectionStateMachine.generation;
        final running = await _safe<bool>(_isTunnelStillConnected(protocol));
        if (!_isCurrentConnectionGeneration(generation) ||
            vpnStatus != VpnStatus.connected ||
            activeProtocol != protocol ||
            running != false) {
          return;
        }
      }
      _automaticReconnectIntent = protocol;
    }
    if (isConnectionBusy) return;
    _restartReconnectCycle(event);
  }

  // Stealth needs a full connection even under a retained kill switch.
  // Without its cache the standby session cannot supply a destination.
  bool _needsReconnectServer(VpnProtocol protocol) =>
      selectedLocation == null &&
      !savedSessionVerificationPending &&
      _knownTunnelLocationIds[protocol] == null &&
      (_retainedProtectionProtocol == null ||
          (PlatformFeatures.endlessReconnect &&
              protocol == VpnProtocol.stealth &&
              _stealth.cache == null));

  // A reopened window can find a running tunnel without a saved choice.
  // The catalogue may arrive before the first loss, or before the device
  // list. Its first compatible entry never identifies the existing server.
  bool get _awaitingReconnectServer =>
      PlatformFeatures.endlessReconnect &&
      (selectedLocation == null || _selectionSuggested) &&
      !usesAnotherAccountsVpn &&
      (activeProtocol != null ||
          _retainedProtectionProtocol != null ||
          _automaticReconnectIntent != null);

  String? get _confirmedReconnectServer =>
      _awaitingReconnectServer &&
          currentDeviceId != null &&
          _deviceRegistry.serverEvidence == DeviceServerEvidence.confirmed
      ? realDeviceLocation?.id ?? _deviceRegistry.current?.location?.id
      : null;

  // An OpenVPN server absent from discovery may still hold this device.
  // A failed inventory is inconclusive, unlike an explicit capacity refusal.
  bool get _needsOpenVpnInventory =>
      protocolPreference == VpnProtocolPreference.openVpn &&
      currentDeviceId != null &&
      (selectedLocation == null || _selectionSuggested) &&
      (!devicesReachable ||
          _deviceRegistry.serverEvidence != DeviceServerEvidence.confirmed) &&
      (_fullLocationId == null || _unavailableLocationId != _fullLocationId);

  /// A native resume can proceed without either list. If it has no record,
  /// retry the missing data between attempts, without making Stop wait for
  /// the API. Either list may arrive first. A saved destination alone cannot
  /// confirm that an older device binding belongs to this account.
  void _refreshMissingReconnectData() {
    if (!PlatformFeatures.endlessReconnect ||
        _disposed ||
        _automaticReconnectTimer == null ||
        profile == null ||
        _session.isSigningOut ||
        _runtimeVerificationPending ||
        _savedSessionHeldByProtection ||
        usesAnotherAccountsVpn) {
      return;
    }
    final missing = selectedLocation == null;
    final known =
        _unavailableLocationId != null || _confirmedReconnectServer != null;
    if (missing && !isLoadingLocations && (known || !apiReachable)) {
      _refreshLocationsInBackground(keepDeviceServer: true);
    }
    if (!isLoadingDevices &&
        (_deviceRegistry.bindingUnknown ||
            _needsOpenVpnInventory ||
            (missing && !known && currentDeviceId != null))) {
      unawaited(refreshDevices());
    }
  }

  Future<void> _reconnectAfterWindowsEvent() async {
    _automaticReconnectTimer = null;
    final protocol = _automaticReconnectIntent;
    if (!automaticReconnectEnabled ||
        protocol == null ||
        (profile == null &&
            !savedSessionVerificationPending &&
            _retainedProtectionProtocol == null) ||
        (_accountSessionEnded && !_resumesWithoutAccount(protocol)) ||
        _automaticReconnectInProgress ||
        // Whatever armed this timer, nothing reconnects after an explicit
        // stop.
        _userStoppedVpn ||
        // No runtime process exists: the attempt would start one. The
        // intent is kept, and the tunnel monitor schedules the attempt
        // again once a runtime answers.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (_needsReconnectServer(protocol)) {
      // The account could be verified even though the catalogue failed.
      // Keep Stop available and retry the saved destination on the ordinary
      // backoff. Never select the first server to replace an unknown one.
      if (PlatformFeatures.endlessReconnect) {
        _automaticReconnectAttempts++;
        _scheduleAutomaticReconnect();
        if (!isConnectionBusy) _refreshMissingReconnectData();
      }
      return;
    }
    if (isConnectionBusy) {
      _scheduleAutomaticReconnect(delay: const Duration(seconds: 1));
      return;
    }
    if (_openVpnStillRetries(protocol)) {
      // The silent tunnel holds account verification and its preference
      // retries. Read the local choice here so Automatic can still use a
      // cached alternative. Keep OpenVPN intact until that choice is known.
      if (_preferences.protocolNeedsReload) {
        final generation = _reconnectGeneration;
        await _retryConnectionChoices();
        if (generation != _reconnectGeneration) return;
      }
      _scheduleAutomaticReconnect(delay: _openVpnRetryCheck);
      return;
    }
    _automaticReconnectAttempts++;
    await _runConnectionCommand(
      (operationId) =>
          _performAutomaticReconnect(operationId, protocol: protocol),
      initialState: VpnStatus.preparing,
    );
    // The account is not checked during an attempt: a network that came back
    // meanwhile would otherwise leave the next ones without it.
    await _safe<void>(_recoverSavedSession(allowAutoConnect: false));
  }

  /// Loads the saved account, the locations and the devices for the command
  /// [operationId] when no profile is loaded: once a resume succeeded under
  /// a retained lock, or on macOS under a blocking kill switch, through the
  /// extension's relay. Whether a profile is loaded for that command.
  Future<bool> _loadSavedAccount(int? operationId) async {
    if (profile != null) return true;
    final token = await _safe(_store.token());
    if (!_acceptConnectionOperation(operationId) || token == null) {
      return false;
    }
    final savedLocation = await _safe(_store.selectedLocation());
    if (!_acceptConnectionOperation(operationId)) return false;
    await Future.wait([refreshLocations(savedLocation), _loadProfile(token)]);
    if (!_acceptConnectionOperation(operationId)) return false;
    if (profile != null) {
      _migration.storedUnread = true;
      await refreshDevices();
    }
    return _acceptConnectionOperation(operationId) && profile != null;
  }

  /// macOS: the extension also resumes a kill-switch session by itself,
  /// sometimes while an automatic attempt of this window waits its turn. The
  /// tunnel that runs again is shown as it is, where a reconnection would
  /// stop it to build another one. Whether there was one.
  Future<bool> _adoptResumedSession(int? operationId) async {
    if (!PlatformFeatures.systemVpnControls) return false;
    final running = await _runningTunnelProtocol();
    if (running == null ||
        !_markNativeConnected(
          running,
          operationId: operationId,
          cached: true,
        )) {
      return false;
    }
    _followApiPath();
    errorMessage = _restoredElsewhereNotice;
    _cancelAutomaticReconnect();
    // As after a resume by this window: API access is safe again.
    if (profile == null && isInitialized) await _loadSavedAccount(operationId);
    return true;
  }

  /// The notice of a tunnel that came back on another server than the one the
  /// user wants since it was lost.
  String? get _restoredElsewhereNotice {
    final wanted = _locationChosenWhileDown ?? _failedLocationChange;
    return wanted == null || tunnelLocationId == wanted.id
        ? null
        : _locationChangeFailedMessage;
  }

  Future<void> _performAutomaticReconnect(
    int operationId, {
    required VpnProtocol protocol,
  }) async {
    _automaticReconnectInProgress = true;
    _slowReconnectAttempt =
        _automaticReconnectAttempts > _reconnectDelays.length;
    _hintDuringReconnect = null;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    vpnProtocol = protocol;
    deviceEnrollmentIssue = null;
    errorMessage = null;
    notifyListeners();
    var resuming = false;
    VpnProtocol? resumedProtocol;
    try {
      final protectionBeforeReconnect = await _networkProtectionOwner();
      if (!_acceptConnectionOperation(operationId)) return;
      if (_stoppedOutsideAppObserved) {
        // Turned off outside the application since this attempt was
        // scheduled: an explicit Disconnect, which it must not undo.
        _settleStoppedOutsideApp(operationId: operationId);
        return;
      }
      if (usesAnotherAccountsVpn) {
        // Another account connected since this attempt was scheduled: its
        // session is shown as it is.
        _cancelAutomaticReconnect();
        if (!await _restoreRetainedNetworkProtection(
              operationId: operationId,
              message: 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
            ) &&
            vpnStatus == VpnStatus.preparing) {
          // It ended meanwhile.
          _markNativeDisconnected(operationId: operationId);
        }
        return;
      }
      if (await _adoptResumedSession(operationId) ||
          !_acceptConnectionOperation(operationId)) {
        return;
      }
      if (PlatformFeatures.systemVpnControls &&
          killSwitchEnabled &&
          _retainedProtectionProtocol != null &&
          _nativeOwners.every(
            (owner) => _nativeProtectionPresence[owner] == false,
          )) {
        // The kill-switch session this attempt was scheduled under is gone,
        // with nothing reported yet: on-demand restores it, or it was turned
        // off outside the application (see [_awaitOnDemandRestore]). This
        // attempt does not count: one still follows the wait.
        _markNativeDisconnected(operationId: operationId);
        errorMessage = 'La connexion VPN s’est interrompue.';
        if (_automaticReconnectAttempts > 0) _automaticReconnectAttempts--;
        _awaitOnDemandRestore();
        return;
      }
      if (protectionBeforeReconnect != null) {
        _retainedProtectionProtocol = protectionBeforeReconnect;
      }
      if (_retainedProtectionRuntimeAbsent) {
        // The runtime stopped since this attempt was scheduled. Preparing
        // the protection would start one: the retained state is shown
        // again and the attempt waits for the tunnel monitor.
        if (!await _restoreRetainedNetworkProtection(
              operationId: operationId,
              message: 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
            ) &&
            vpnStatus == VpnStatus.preparing) {
          // Nothing is retained any more: the attempt must still end in a
          // state the next command can begin from.
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage ??=
              'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
        }
        return;
      }
      final chosen = _locationChosenWhileDown;
      if (chosen != null &&
          !_accountSessionEnded &&
          PlatformFeatures.apiUnderKillSwitch) {
        // Only a full connection reaches another server.
        await _loadSavedAccount(operationId);
        if (!_acceptConnectionOperation(operationId)) return;
      }
      // Without an account, only the native resume below can succeed.
      final accountEnded = _accountSessionEnded;
      final target = chosen ?? _stealth.cache?.location ?? selectedLocation;
      // A full connection needs a stored activation where a blocked window
      // cannot reach the service.
      final canConnectToTarget =
          profile != null &&
          (PlatformFeatures.apiUnderKillSwitch ||
              _offlineActivation(target, forced: protocol) != null);
      final automatic =
          !accountEnded &&
          !_preferences.protocolNeedsReload &&
          protocolPreference == VpnProtocolPreference.automatic &&
          (_stealth.cache != null || protocol == VpnProtocol.openVpn);
      // No server answered the configuration the runtime resumes from: only
      // a full connection can ask the service for another one.
      final unanswered =
          _nativeResumeUnanswered &&
          canConnectToTarget &&
          protocol.nativeOwner == VpnProtocol.wireGuard;
      // The runtime only resumes the tunnel that was lost.
      final elsewhere =
          chosen != null &&
          chosen.id != _knownTunnelLocationIds[protocol] &&
          (canConnectToTarget ||
              (profile != null && !_retainedProtectionBlocksTraffic));
      // A full connection needs the account, which may still have to be
      // checked, unless an activation stored here replaces the service.
      Future<void> connectFully(VpnProtocol? forcedProtocol) async {
        if (savedSessionVerificationPending &&
            _offlineActivation(_requestedLocation, forced: forcedProtocol) ==
                null &&
            (PlatformFeatures.apiUnderKillSwitch ||
                !_retainedProtectionBlocksTraffic)) {
          await _loadSavedAccount(operationId);
          if (!_acceptConnectionOperation(operationId)) return;
        }
        _connectionTargetLocation ??= selectedLocation;
        await _startDeviceConnection(
          identityWasReset: false,
          forcedProtocol: forcedProtocol,
          operationId: operationId,
        );
      }

      if (protocol == VpnProtocol.stealth ||
          automatic ||
          unanswered ||
          elsewhere) {
        // Never replay the broker's ordinary WireGuard or AmneziaWG cache.
        _connectionTargetLocation = target;
        await connectFully(automatic ? null : protocol);
      } else if (!accountEnded &&
          (_failedLocationChange != null ||
              (protocol == VpnProtocol.openVpn &&
                  _openVpnRenewalDueForReconnect))) {
        // The broker would replay its cached certificate without any date
        // check: one due for renewal is renewed through the control plane
        // first. A server change left nothing to replay. Like
        // [retryConnection], this never disconnects first: the
        // native prepare rebuilds a retained kill switch candidate-first, so
        // traffic stays blocked until the new tunnel is up.
        await _startDeviceConnection(
          identityWasReset: false,
          forcedProtocol: protocol,
          operationId: operationId,
        );
        if (_openVpnCertificateStillResumes(operationId)) {
          await _resumeOpenVpnBeforeRenewal(operationId);
        }
      } else {
        if (!await _prepareConnectionNetworkProtection(
          protocol,
          operationId: operationId,
        )) {
          return;
        }
        // Native resume can repair a protected tunnel even while WFP prevents
        // this GUI from contacting the API. No tunnel material enters Dart.
        if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
        resuming = true;
        final restored = await _changingApiPath(
          protocol.nativeOwner == VpnProtocol.wireGuard
              ? _wireguard.reconnect()
              : _openVpn.reconnect(),
        );
        resuming = false;
        if (!_acceptConnectionOperation(operationId)) return;
        if (restored) {
          // On macOS confirm the current engine and phase before publishing
          // the result of a replay that may already have ended.
          resumedProtocol = await _acceptNativeTunnel(
            protocol,
            operationId,
            replay: true,
          );
          if (resumedProtocol == null ||
              !_acceptConnectionOperation(operationId)) {
            return;
          }
        } else {
          final protectionNow = await _networkProtectionOwner();
          if (!_acceptConnectionOperation(operationId)) return;
          final protectionStatus =
              _nativeProtectionStates[protectionNow?.nativeOwner];
          final ipv4OnlyPrepared =
              ipv4OnlyEnabled &&
              !killSwitchEnabled &&
              protectionNow?.nativeOwner == protocol.nativeOwner &&
              protectionStatus != null &&
              protectionStatus.active &&
              !protectionStatus.killSwitch &&
              !protectionStatus.runtimeAbsent &&
              protectionStatus.phase == 'prepared';
          var fullConnect = false;
          if (!ipv4OnlyPrepared &&
              (protectionBeforeReconnect != null || protectionNow != null)) {
            _retainedProtectionProtocol =
                protectionNow ?? protectionBeforeReconnect;
            // macOS: the extension had nothing to resume from, and its relay
            // reaches the API through the kill switch. A full connect keeps
            // the block: the native prepare keeps the standby until the new
            // tunnel is up.
            fullConnect =
                PlatformFeatures.apiUnderKillSwitch &&
                _retainedKillSwitchVerified &&
                !usesAnotherAccountsVpn &&
                await _loadSavedAccount(operationId);
            if (!_acceptConnectionOperation(operationId)) return;
            _transitionConnection(
              operationId,
              _retainedProtectionBlocksTraffic
                  ? VpnStatus.blocked
                  : VpnStatus.error,
            );
            activeProtocol = null;
            tunnelLocationId = null;
            connectedAt = null;
            if (_accountSessionEnded &&
                !PlatformFeatures.extensionKeepsConnection) {
              // Nothing to resume from and no account to ask for more: every
              // attempt would end here until the user signs in again.
              _cancelAutomaticReconnect();
            }
            if (!fullConnect) {
              // macOS: the extension answers the same when it has nothing to
              // resume from and when its restore record failed, and the next
              // attempt may succeed or load the account. With an account, the
              // window offers to try again without a Disconnect (see
              // [canRetryWhileBlocked]).
              errorMessage = !_retainedProtectionBlocksTraffic
                  ? _partialProtectionMessage
                  : PlatformFeatures.apiUnderKillSwitch || profile != null
                  ? _reconnectionFailedBlockedMessage
                  : 'La configuration locale de reprise est indisponible. Le kill switch bloque toujours le trafic réseau. Déconnectez-vous avant de réessayer.';
              return;
            }
            _connectionTargetLocation ??= selectedLocation;
          }
          // A verified IPv4-only preparation can remain in place while the
          // control plane supplies a replacement for the missing cache.
          if (!ipv4OnlyPrepared && !fullConnect) {
            final protectionStates = await Future.wait([
              _safe<bool>(_wireguard.isNetworkProtectionActive()),
              _safe<bool>(_openVpn.isNetworkProtectionActive()),
            ]);
            if (!_acceptConnectionOperation(operationId)) return;
            if (protectionStates.any((active) => active != false)) {
              _disconnectUnconfirmed = true;
              _transitionConnection(operationId, VpnStatus.error);
              errorMessage = _unknownProtectionMessage;
              return;
            }
          }
          if (!fullConnect) {
            _transitionConnection(operationId, VpnStatus.disconnected);
          }
          _transitionConnection(operationId, VpnStatus.preparing);
          await connectFully(protocol);
        }
      }
      // Whatever ended this attempt (a stop, a sign-out, the end of the
      // account session) settles the state, which may be a working tunnel.
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected &&
          (activeProtocol == (resumedProtocol ?? protocol) ||
              automatic ||
              // Adopted (see [_adoptResumedSession]).
              _automaticReconnectIntent == null)) {
        // An adopted session has its notice already, and no intent any more.
        if (_automaticReconnectIntent != null) {
          errorMessage = _restoredElsewhereNotice;
        }
        _automaticReconnectIntent = null;
        _failedLocationChange = null;
        _locationChosenWhileDown = null;
        // A window reopened under a retained lock could not validate its saved
        // session yet. Once native resume succeeds, API access is safe again.
        // Native cache restoration does not attest a server destination.
        if (profile == null && isInitialized) {
          await _loadSavedAccount(operationId);
        }
      } else if (_connectCancelled(operationId)) {
        // The full connect this attempt fell back to was cancelled at the
        // user's request and already settled calmly by
        // [_settleCancelledConnect]: no failure notice, no further attempt.
        _cancelAutomaticReconnect();
      } else {
        final existingTunnelConnected =
            await _safe<bool>(_isTunnelStillConnected(protocol)) ?? false;
        final recovered = existingTunnelConnected
            ? await _acceptNativeTunnel(
                protocol,
                operationId,
                observedHealthy: true,
              )
            : null;
        if (!_acceptConnectionOperation(operationId)) return;
        if (recovered != null || vpnStatus == VpnStatus.connected) {
          _automaticReconnectIntent = null;
        } else if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: _reconnectionFailedBlockedMessage,
        )) {
          // With no retained protection, the attempt must still end in a
          // state the next command can begin from.
          if (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.connecting) {
            _transitionConnection(operationId, VpnStatus.error);
          }
          errorMessage ??=
              'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
        }
        if (_followsLocationChange) {
          // The server change this attempt asked for connects when it ends.
          // The attempts start again if that leads to no tunnel.
          _cancelAutomaticReconnect();
          _migration.restoration = TunnelRestoration.afterAnyFailure;
        }
        // Every request would get the same answer: only the card's action
        // replaces a revoked profile.
        if (deviceEnrollmentIssue?.kind ==
            DeviceEnrollmentIssueKind.openVpnProfileRevoked) {
          _cancelAutomaticReconnect();
        }
      }
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (error is PlatformException && error.code == connectionCancelledCode) {
        // Cancelled at the user's request: no further automatic attempt.
        await _settleCancelledConnect(
          operationId,
          area: protocol.diagnosticArea,
          error: error,
        );
        return;
      }
      if (protocol == VpnProtocol.openVpn && error is PlatformException) {
        _rememberOpenVpnCertificateRefusal(error.code);
      }
      if (resuming &&
          error is PlatformException &&
          AutomaticFlow._failedStoredTransport(error.code)) {
        _nativeResumeUnanswered = true;
      }
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      if (runtimeOwnedByAnotherUser) {
        _cancelAutomaticReconnect();
        errorMessage = _otherSessionMessage;
        return;
      }
      if (vpnStatus == VpnStatus.connected) {
        _automaticReconnectIntent = null;
        errorMessage = null;
      } else if (protocol == VpnProtocol.openVpn &&
          error is PlatformException &&
          _isOpenVpnProfileRefusal(error.code)) {
        _recordNativeConnectionFailure(operationId, error.code);
        if (vpnStatus != VpnStatus.blocked) {
          _transitionConnection(operationId, VpnStatus.error);
        }
        errorMessage = _disconnectUnconfirmed
            ? _unknownProtectionMessage
            : _retainedProtectionProtocol != null &&
                  vpnStatus != VpnStatus.blocked
            ? _partialProtectionMessage
            : _openVpnPlatformErrorMessage(error.code);
      } else if (error is PlatformException &&
          error.code == 'wireguard_ipv4_unavailable') {
        if (vpnStatus != VpnStatus.blocked) {
          _transitionConnection(operationId, VpnStatus.error);
        }
        errorMessage = _wireGuardPlatformErrorMessage(error.code);
      } else if (error is PlatformException &&
          networkExtensionNotice(error.code) != null) {
        if (vpnStatus != VpnStatus.blocked) {
          _transitionConnection(operationId, VpnStatus.error);
        }
        errorMessage = networkExtensionNotice(error.code);
      } else if (vpnStatus == VpnStatus.blocked) {
        errorMessage = _reconnectionFailedBlockedMessage;
      } else {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage =
            PlatformFeatures.silentTunnelKeepsRoutes &&
                _retainedProtectionProtocol != null
            ? _partialProtectionMessage
            : 'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
      }
    } finally {
      _automaticReconnectInProgress = false;
      final hint = _hintDuringReconnect;
      _hintDuringReconnect = null;
      if (vpnStatus != VpnStatus.connected) {
        _ignoreConnectivityEventsUntil = _now();
        // The attempt itself also causes network hints: one received
        // meanwhile only matters when no quick attempt follows this one.
        if (hint == WindowsConnectivityEvent.systemResumed ||
            (hint != null && _quickReconnectsUsed)) {
          _restartReconnectCycle(hint!);
        }
        _scheduleAutomaticReconnect();
        if (_acceptConnectionOperation(operationId)) {
          _refreshMissingReconnectData();
        }
      } else {
        _automaticReconnectAttempts = 0;
      }
      if (!_disposed) notifyListeners();
    }
  }

  Future<bool> signIn({required String email, required String password}) =>
      _performSignIn(() => _api.login(email: email, password: password));

  Future<bool> signInWithBrowser() async {
    if (_session.signInInProgress ||
        browserSignInBusy ||
        _session.isSigningOut ||
        _session.isExpiring ||
        _disposed) {
      return false;
    }
    browserSignInErrorMessage = null;
    final cancellation = Completer<void>();
    _browserCancellation = cancellation;
    var succeeded = false;
    try {
      succeeded = await _performSignIn(
        () => _authenticateWithBrowser(cancellation),
        browser: true,
      );
      if (!succeeded && !cancellation.isCompleted && !_disposed) {
        browserSignInErrorMessage = errorMessage;
      }
      return succeeded;
    } finally {
      if (identical(_browserCancellation, cancellation)) {
        if (!cancellation.isCompleted) cancellation.complete();
        _browserCancellation = null;
        final attempt = _browserAuthAttempt;
        _browserAuthAttempt = null;
        _browserAuthorizationUri = null;
        if (attempt != null) await attempt.dispose();
        browserSignInStatus = BrowserSignInStatus.idle;
        if (!_disposed) notifyListeners();
      }
    }
  }

  Future<bool> reopenBrowserSignIn() async {
    final url = _browserAuthorizationUri;
    final cancellation = _browserCancellation;
    if (browserSignInBlocked ||
        url == null ||
        cancellation == null ||
        cancellation.isCompleted ||
        browserSignInStatus != BrowserSignInStatus.waitingForBrowser) {
      return false;
    }
    bool current() =>
        !_disposed &&
        identical(_browserCancellation, cancellation) &&
        !cancellation.isCompleted &&
        browserSignInStatus == BrowserSignInStatus.waitingForBrowser;
    try {
      final opened = await _browserWork(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
        cancellation,
      );
      if (!opened) throw BrowserAuthException.launchFailed;
      if (!current()) return false;
      browserSignInErrorMessage = null;
      notifyListeners();
      return opened;
    } catch (_) {
      if (current()) {
        browserSignInErrorMessage = _browserSignInFailureMessage(
          'browser_auth_launch_failed',
        );
        _traceControllerPhase(
          'account',
          'browser_auth_open',
          'failed',
          code: 'browser_auth_launch_failed',
        );
        notifyListeners();
      }
      return false;
    }
  }

  void cancelBrowserSignIn() {
    final cancellation = _browserCancellation;
    if (cancellation == null || cancellation.isCompleted) return;
    cancellation.complete();
    _session.signInGeneration++;
    final attempt = _browserAuthAttempt;
    if (attempt != null) unawaited(attempt.cancel());
    browserSignInErrorMessage = null;
    errorMessage = null;
    _traceControllerPhase('account', 'account_authentication', 'cancelled');
    if (!_disposed) notifyListeners();
  }

  static String _browserSignInFailureMessage(String code) => switch (code) {
    'browser_auth_timeout' => 'La demande de connexion a expiré. Ouvrez à nouveau le navigateur depuis FuzeVPN.',
    'browser_auth_denied' => 'La connexion a été annulée dans le navigateur.',
    'browser_auth_launch_failed' => 'Le navigateur n’a pas pu être ouvert. Vérifiez votre navigateur par défaut puis réessayez.',
    'browser_auth_callback_unavailable' => 'FuzeVPN ne peut pas recevoir la connexion du navigateur sur cet appareil. Réessayez ou utilisez votre adresse e-mail et votre mot de passe.',
    _ => 'La réponse de connexion du navigateur est invalide. Recommencez depuis FuzeVPN.',
  };

  static const _disconnectBeforeSignInMessage =
      'Déconnectez le VPN avant de vous connecter à votre compte.';

  /// Native code of an identity change refused because a tunnel or a
  /// protection of the current identity is still active.
  static const _tunnelActiveCode = 'tunnel_active';

  /// A sign-in may replace the local identity, which stops a tunnel and
  /// releases its protection natively. It waits for no tunnel, no retained
  /// or unconfirmed protection (except where [signInKeepsVpn]) and no VPN
  /// command or stop to remain.
  bool get _signInBlockedByVpn =>
      _deviceRegistry.cleanup != null ||
      signInRequiresDisconnect ||
      _connectionCommand != null ||
      _stopRequest != null ||
      _runtimeVerificationInProgress ||
      _isRevokingCurrentDevice ||
      _isInstallingUpdate;

  /// Another Windows account left its VPN runtime (and possibly a persistent
  /// kill switch) engaged: an administrator of this PC releases it (M6). The
  /// service asks for administrator credentials itself; the native state is
  /// read again once it reports the release.
  Future<RuntimeReleaseStatus> releaseRuntimeAsAdministrator({
    RuntimeReleaseBridge bridge = const RuntimeReleaseBridge(),
  }) async {
    if (_disposed || !runtimeOwnedByAnotherUser) {
      return RuntimeReleaseStatus.failed;
    }
    final outcome = await bridge.releaseRuntimeAsAdministrator();
    if (outcome.status == RuntimeReleaseStatus.released &&
        !_disposed &&
        _connectionCommand == null &&
        _stopRequest == null) {
      await _safe<void>(
        _loadTunnelState(
          observationOnly: true,
          expectedGeneration: _connectionStateMachine.generation,
        ),
      );
      if (!_disposed) {
        if (!runtimeOwnedByAnotherUser &&
            errorMessage == _otherSessionMessage) {
          errorMessage = null;
        }
        notifyListeners();
      }
    }
    return outcome.status;
  }

  static String _signInFailureMessage({
    required bool credentialsAccepted,
    required bool profileLoaded,
    required bool networkFailure,
  }) {
    if (profileLoaded) {
      return 'Impossible de finaliser la connexion à ce compte. Réessayez.';
    }
    if (credentialsAccepted) {
      return 'Votre connexion a été acceptée, mais les informations du compte ne peuvent pas être chargées pour le moment. Réessayez plus tard.';
    }
    return networkFailure
        ? _serviceUnreachableMessage
        : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
  }

  Future<void> toggleConnection() {
    final disconnect = requiresExplicitDisconnect;
    return _runConnectionCommand(
      (operationId) => _toggleConnection(operationId, disconnect: disconnect),
      initialState: disconnect ? VpnStatus.disconnecting : VpnStatus.preparing,
      cancellable: !disconnect,
      stopReason: _StopReason.disconnect,
      userConnect: !disconnect,
    );
  }

  _DisplayedTunnel? get _displayedTunnel {
    final owner = activeProtocol ?? _retainedProtectionProtocol;
    if (owner == null) return null;
    final observed = _nativeProtectionStates[owner.nativeOwner];
    final generation = observed?.sessionGeneration;
    if (observed == null || !observed.active || generation == null) return null;
    return (
      protocol: owner,
      foreign: observed.ownedByAnotherUser,
      generation: generation,
    );
  }

  _DisplayedTunnel? get _lastVisibleLocalTunnel {
    final known = _knownTunnel;
    final protocol = activeProtocol ?? _retainedProtectionProtocol;
    if (known == null ||
        known.protocol != protocol ||
        known.foreign ||
        usesAnotherAccountsVpn ||
        _nativeProtectionPresence[known.protocol.nativeOwner] != true) {
      return null;
    }
    return known;
  }

  // SessionMutation.displayedGeneration on macOS combines two compact UUIDs.
  // A standby can replace just the first (routes) while the activation lives
  // on. Only passive recovery compares the latter. Commands use both UUIDs.
  static final _planAndActivation = RegExp(r'^[0-9A-Fa-f]{64}$');

  static bool _sameActivation(
    String before,
    String after, {
    bool keepOpaque = false,
  }) {
    if (before == after) return true;
    if (_planAndActivation.hasMatch(before) &&
        _planAndActivation.hasMatch(after)) {
      return before.substring(32) == after.substring(32);
    }
    // Older runners report only a plan. Without a stop, its change alone
    // cannot establish that the connected server changed.
    return keepOpaque;
  }

  bool get _stopWasReplaced {
    final stopped = _stoppedTunnel;
    final current = _displayedTunnel;
    if (stopped == null || current == null || current == stopped) return false;
    if (stopped.protocol != current.protocol ||
        stopped.foreign != current.foreign) {
      return true;
    }
    return !_sameActivation(stopped.generation, current.generation);
  }

  bool _replacesKnownTunnel(String? current) {
    final old = (_stoppedTunnel ?? _knownTunnel)?.generation;
    return old != null &&
        current != null &&
        !_sameActivation(old, current, keepOpaque: _stoppedTunnel == null);
  }

  void _acceptRestoredTunnel() {
    _userStoppedVpn = false;
    _stoppedTunnel = null;
    _stoppedOutsideAppSettled = false;
    _stoppedOutsideAppOverridden = false;
  }

  void _joinSharedStop(_StopReason reason) {
    if (!PlatformFeatures.protocolsShareSession) return;
    if (_sharedStop == null) {
      // An in-flight local connect can install a new generation of its own.
      // Cancellation follows that command, but never another desktop.
      final cancelling = _connectionCommandCancellable;
      final displayed = _displayedTunnel;
      final foreign = usesAnotherAccountsVpn;
      // Only a deliberate Disconnect can release an unidentified session
      // or a saved rule. Forget can cross desktops only for the exact
      // foreign session already displayed when the user chose that action.
      final unidentified =
          _runtimeVerificationPending ||
          (vpnStatus == VpnStatus.error && displayed == null);
      final scope = switch (reason) {
        _ when cancelling => _StopScope.local,
        _StopReason.disconnect
            when foreign || restartsOnDemand || unidentified =>
          _StopScope.shared,
        _ when foreign && displayed == null => _StopScope.unavailable,
        _StopReason.forget when foreign => _StopScope.shared,
        _ => _StopScope.local,
      };
      _sharedStop = _SharedStop(
        scope,
        displayed,
        trafficSampleKey,
        lastSeen: _lastVisibleLocalTunnel,
        cancelling: cancelling,
      );
    }
    _sharedStop!.participants++;
  }

  void _leaveSharedStop() {
    final stop = _sharedStop;
    if (stop != null && --stop.participants == 0) _sharedStop = null;
  }

  Future<void> _toggleConnection(
    int operationId, {
    required bool disconnect,
  }) async {
    if (disconnect) {
      await _explicitDisconnect(operationId);
      return;
    }
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    await _startDeviceConnection(
      identityWasReset: false,
      operationId: operationId,
    );
  }

  /// The explicit Disconnect: the only path that releases the protections.
  /// With [confirmIdle] (after a cancelled command, or from an unknown
  /// runtime state), the disconnected state is published only once native
  /// reads show both tunnels and both protections absent; otherwise the
  /// native truth is restored, as after any failed disconnect.
  ///
  /// It leaves an OpenVPN renewal as it stands: the marker and its CSR
  /// fingerprint, the known certificate date and any server refusal are
  /// kept, so the next connection replays the same pending CSR or renews as
  /// needed. The card of a step the block prevented stays as well.
  Future<void> _explicitDisconnect(
    int operationId, {
    bool confirmIdle = false,
  }) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    // Nothing connects on its own after this for the rest of the session.
    _noteUserStop();
    // Releasing a prepared kill switch is an explicit cancellation of any
    // delayed OpenVPN reconnect. The remote migration may keep progressing,
    // but it must not silently re-arm the tunnel afterwards.
    _migration.cancelReconnect();
    // The confirmation reads may already see another plan on the same
    // engine. Keep the pre-stop generation until recovery is complete.
    final beforeStop = _sharedStop?.beforeStop ?? trafficSampleKey;
    try {
      await _disconnectActiveTunnel(explicit: true);
      if (confirmIdle && !PlatformFeatures.protocolsShareSession) {
        await _confirmNativeDisconnect();
      }
      // The account panel can resolve a refusal while the native stop runs.
      final webStep = webStepIssues.contains(deviceEnrollmentIssue?.kind)
          ? deviceEnrollmentIssue
          : null;
      if (_markNativeDisconnected(operationId: operationId)) {
        deviceEnrollmentIssue = webStep;
        await _finishDeferredDeviceRemoval();
      }
    } catch (error) {
      await _restoreNetworkStateAfterFailedDisconnect(
        activeProtocol ?? _retainedProtectionProtocol,
        operationId: operationId,
        beforeStop: beforeStop,
      );
      if (error is PlatformException &&
          error.code == 'openvpn_cleanup_failed' &&
          _acceptConnectionOperation(operationId) &&
          requiresExplicitDisconnect &&
          !runtimeOwnedByAnotherUser) {
        errorMessage = _openVpnPlatformErrorMessage(error.code);
      }
    }
    if (_disposed || !_acceptConnectionOperation(operationId)) return;
    errorMessage = killSwitchReleaseNotice ?? errorMessage;
    notifyListeners();
  }

  /// Stops the VPN on the user's request, from the window, the
  /// notification-area menu or the Quit dialog: a running connection,
  /// reconnection or renewal is cancelled, as is on macOS a reconnection
  /// between two attempts, then both tunnels are stopped and the protections
  /// released, exactly as Disconnect does.
  ///
  /// Nothing aborts a native call or a request already in flight: the
  /// cancelled command ends at its next checkpoint, when that one call
  /// returns, and the disconnect is sent only then, so that it runs after a
  /// connection that completed late. A pause between two requests ends at
  /// once. The state is `disconnecting` meanwhile.
  /// After a cancellation, or from an unknown runtime state, the
  /// disconnected state is shown only once native reads confirm it; a
  /// failure leaves the native truth and the protections in place.
  ///
  /// Requests are single-flight. A command that already only disconnects is
  /// joined. Nothing happens during an update installation, a sign-out or
  /// the revocation of this device, which stop the VPN themselves, nor
  /// while another Windows session owns the runtime.
  Future<void> disconnectVpn() {
    if (_disposed ||
        _session.isSigningOut ||
        _isInstallingUpdate ||
        _isRevokingCurrentDevice ||
        runtimeOwnedByAnotherUser) {
      return Future<void>.value();
    }
    final stopping = _stopRequest;
    if (stopping != null) return stopping;
    final running = _connectionCommand;
    final cancelRunning = running != null && _connectionCommandCancellable;
    if (running != null && !cancelRunning) return running;
    if (!cancelRunning &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending &&
        !restartsOnDemand &&
        !_reconnectsEndlessly) {
      // An offline launch may still be waiting for its account or catalogue.
      if (_connectionChoicesPending && _deferredStartupAutoConnect) {
        _cancelledLaunchEnrollment = _session.epoch;
      }
      _cancelStartupAutoConnect();
      if (_migration.reconnectProtocol != null) {
        // No tunnel nor protection is left to stop, only the connection that
        // was to follow the server change.
        _noteUserStop();
        _cancelAutomaticReconnect();
        _migration.cancelReconnect();
        notifyListeners();
      }
      return Future<void>.value();
    }
    final completion = Completer<void>();
    _joinSharedStop(
      cancelRunning ? _StopReason.localCleanup : _StopReason.disconnect,
    );
    _stopRequest = completion.future;
    unawaited(() async {
      var confirmed = false;
      try {
        confirmed = await _stopVpn(cancelRunning: cancelRunning);
      } catch (_) {
        // The state already tells the outcome; a stop never throws.
      } finally {
        _stopRequest = null;
        _leaveSharedStop();
        completion.complete();
        if (!_disposed) notifyListeners();
      }
      // The saved session could not be validated under the protection just
      // released. It is now, without the launch connection.
      if (confirmed &&
          !_disposed &&
          !_session.isSigningOut &&
          !_session.verificationDeferredByServer &&
          savedSessionVerificationPending) {
        _cancelSavedSessionVerificationRetry();
        unawaited(_safe<void>(_recoverSavedSession(allowAutoConnect: false)));
      }
    }());
    return completion.future;
  }

  /// Returns whether the disconnected state was confirmed.
  Future<bool> _stopVpn({required bool cancelRunning}) async {
    final stateUnknown = _runtimeVerificationPending;
    _cancelStartupAutoConnect();
    _noteUserStop();
    // Before the invalidation: the cancelled command then finds no intent
    // to schedule another attempt from, nor a migration to reconnect after.
    _cancelAutomaticReconnect();
    _migration.cancelReconnect();
    if (cancelRunning || stateUnknown) {
      // The cancelled command may have prepared or connected either
      // protocol without recording it. Check both after the stop.
      _disconnectUnconfirmed = true;
    }
    final running = cancelRunning
        ? _invalidateConnectionOperation(state: VpnStatus.disconnecting)
        : null;
    notifyListeners();
    // The explicit disconnect below is still sent after a cancelled connect.
    await _endCancelledCommand(running);
    // A passive observation writes its state outside any command.
    final observation = _runtimeVerificationRun;
    if (observation != null) await _safe<void>(observation);
    // A preference being saved refuses every command for that short write.
    await _safe<void>(_preferences.securityWriteQueue);
    await _safe<void>(_preferences.experienceWriteQueue);
    // A sign-out performs its own stop.
    if (_disposed || _session.isSigningOut) return false;
    // So does the removal of this device, but only once the server has
    // accepted it: when that request fails, the stop asked for here is
    // still owed, and the cancelled state must not be left behind.
    final revocation = _deviceRevocationCommand;
    if (_isRevokingCurrentDevice && revocation != null) {
      await _safe<DeviceRevocationResult>(revocation);
      if (_disposed || _session.isSigningOut) return false;
    }
    // The removal may even have finished during a preference write. Its
    // refusal or warning is final too. Never retarget a replacement.
    if (_sharedStop?.release != null) {
      return vpnStatus == VpnStatus.disconnected &&
          !requiresExplicitDisconnect &&
          !restartsOnDemand &&
          !_runtimeVerificationPending;
    }
    if (cancelRunning || stateUnknown) _disconnectUnconfirmed = true;
    await _safe<void>(
      _runConnectionCommand(
        (operationId) => _explicitDisconnect(
          operationId,
          confirmIdle: cancelRunning || stateUnknown,
        ),
        initialState: VpnStatus.disconnecting,
        cancellable: false,
        fromStop: true,
      ),
    );
    if (_disposed || _session.isSigningOut || _isRevokingCurrentDevice) {
      return false;
    }
    if (_connectionCommand == null && vpnStatus == VpnStatus.disconnecting) {
      // The disconnect could not even start: never leave the transient
      // state behind, and never claim a release. The native truth decides.
      await _restoreNetworkStateAfterFailedDisconnect(null);
      if (_disposed) return false;
    }
    return vpnStatus == VpnStatus.disconnected &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending;
  }

  /// Connects with the selected compatible location. A first compatible
  /// location is chosen only when the user has never selected one; an
  /// incompatible existing selection is never replaced silently.
  Future<void> quickConnect() {
    if (savedSessionVerificationPending &&
        !canResumeOffline &&
        !requiresExplicitDisconnect &&
        !_runtimeVerificationPending &&
        !isConnectionBusy) {
      // Nothing connects before the account is verified, the launch
      // connection included: this request must not cancel it. Should the
      // service refuse the session, signing in resumes the connection. A
      // refusal that comes later does not: this request ended without one.
      _pendingSignIn = _SignInPrompt.connect;
      return retrySavedSessionVerification().whenComplete(() {
        if (savedSessionVerificationPending) _pendingSignIn = null;
      });
    }
    return _startQuickConnect(requestedByUser: true);
  }

  Future<void> _startQuickConnect({required bool requestedByUser}) {
    final disconnect = requiresExplicitDisconnect;
    if (!requestedByUser && disconnect) return Future<void>.value();
    // With a stored activation, the launch connection does not wait for the
    // service, nor for a network. Behind the kill switch, the account that
    // loads later resumes it (see [_reconnectWithLoadedAccount]).
    final early =
        !requestedByUser &&
        !killSwitchEnabled &&
        (profile == null || !apiReachable);
    if (early || (requestedByUser && !disconnect)) {
      return _connectBetweenAttempts(
        (operationId) => _quickConnect(operationId, disconnect: false),
        launching: early ? vpnProtocol : null,
      );
    }
    return _runConnectionCommand(
      (operationId) => _quickConnect(operationId, disconnect: disconnect),
      initialState: disconnect ? VpnStatus.disconnecting : VpnStatus.preparing,
      cancellable: !disconnect,
      stopReason: _StopReason.disconnect,
    );
  }

  Future<void> _quickConnect(
    int operationId, {
    required bool disconnect,
  }) async {
    if (disconnect) {
      await _toggleConnection(operationId, disconnect: true);
      return;
    }
    if (!_connectionRequestedByUser && _stoppedOutsideAppObserved) {
      // macOS: the launch connection never undoes a stop made outside the
      // application, with or without a prepare for the runner to refuse.
      _settleStoppedOutsideApp(operationId: operationId);
      return;
    }
    if (_connectionChoicesPending &&
        !await _resolveConnectionChoices(operationId)) {
      return;
    }
    if (profile == null && !canResumeOffline) {
      _pendingSignIn = _connectionRequestedByUser
          ? _SignInPrompt.connect
          : _SignInPrompt.account;
      _transitionConnection(operationId, VpnStatus.disconnected);
      errorMessage = null;
      notifyListeners();
      return;
    }
    if (!apiReachable && locations.isEmpty && selectedLocation == null) {
      // The list could not be read yet: nothing can be chosen without it.
      final saved = await _safe(_store.selectedLocation());
      if (!_acceptConnectionOperation(operationId)) return;
      await Future.any([refreshLocations(saved), _commandInterrupted]);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (_needsOpenVpnInventory &&
        (_unavailableLocationId != null || _selectionSuggested)) {
      await Future.any([_readDeviceServer(), _commandInterrupted]);
      if (!_acceptConnectionOperation(operationId)) return;
      // Discovery may have suggested another server while the inventory
      // was unavailable. Never confirm a move based on that suggestion.
      if (_selectionSuggested && _needsOpenVpnInventory) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage =
            _deviceRegistry.unreachableNotice ??
            'Impossible de vérifier l’emplacement de cet appareil.';
        _notify();
        return;
      }
      _connectionTargetLocation = selectedLocation;
    } else if (selectedLocation == null && _confirmedOpenVpnLocation != null) {
      // On Windows a filtered catalogue can leave only the running tunnel
      // identified. Use its confirmed server again after Disconnect.
      _restoreStealthSelection();
    }
    if (protocolPreference == VpnProtocolPreference.stealth) {
      await _readUnknownStealthAvailability(selectedLocation);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    _connectionTargetLocation ??= selectedLocation;
    if (protocolPreference == VpnProtocolPreference.stealth &&
        _stealth.unavailableLocation == selectedLocation?.id &&
        selectedLocation != null) {
      await refreshStealth();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (protocolPreference == VpnProtocolPreference.stealth &&
        !stealthAvailable) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _stealthUnavailableMessage;
      notifyListeners();
      return;
    }
    if (selectedLocation != null &&
        preferredLocation([selectedLocation!]) == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _locationIncompatibleMessage;
      section = AppSection.locations;
      notifyListeners();
      return;
    }
    if (selectedLocation == null) {
      if (_locationSelectionUnavailable) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _locationUnavailableMessage;
        section = AppSection.locations;
        notifyListeners();
        return;
      }
      final fallback = preferredLocation(
        protocolPreference == VpnProtocolPreference.stealth
            ? _stealthLocations
            : locations,
      );
      if (fallback == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = locations.isEmpty && !apiReachable
            ? 'La liste des emplacements ne peut pas être chargée pour le moment.'
            : 'Aucun emplacement compatible n’est disponible pour ce protocole.';
        notifyListeners();
        return;
      }
      if (!await _selectLocation(fallback, operationId: operationId)) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = preferenceError(PreferenceField.location);
        return;
      }
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _toggleConnection(operationId, disconnect: false);
  }

  /// The directory and Quick Connect use the same local engines and catalogue.
  Location? preferredLocation(List<Location> group) =>
      preferredLocationForGroup(
        group,
        selectedLocationId: selectedLocation?.id,
        protocolPreference: protocolPreference,
        openVpnRuntimeAvailable: openVpnRuntimeAvailable,
        amneziaWgRuntimeAvailable: _amneziaWgRuntimeAvailable,
        supportsStealth: _supportsStealth,
      );

  VpnProtocol? _protocolForLocation(Location location) {
    if (protocolPreference == VpnProtocolPreference.automatic) {
      if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
        return VpnProtocol.wireGuard;
      }
      return null;
    }
    if (vpnProtocol == VpnProtocol.stealth) {
      return _supportsStealth(location) ? VpnProtocol.stealth : null;
    }
    if (!location.supportedProtocols.contains(vpnProtocol) ||
        (vpnProtocol == VpnProtocol.openVpn && !openVpnRuntimeAvailable) ||
        (vpnProtocol == VpnProtocol.amneziaWg && !_amneziaWgRuntimeAvailable)) {
      return null;
    }
    return vpnProtocol;
  }

  VpnProtocol? _protocolForConnection({VpnProtocol? forcedProtocol}) {
    if (forcedProtocol != null) return forcedProtocol;
    if (protocolPreference != VpnProtocolPreference.automatic) {
      // Keep [vpnProtocol] as the concrete source for backwards-compatible
      // callers and for an in-progress manual location change.
      return vpnProtocol;
    }
    final location = _requestedLocation;
    if (location == null) return null;
    if (location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return VpnProtocol.wireGuard;
    }
    return null;
  }

  // A cancelled command may have prepared either family. A new desktop may
  // also have taken over after the stop. Only observe what remains.
  Future<void> _confirmNativeDisconnect() async {
    final states = await Future.wait([
      _safe<bool>(_wireguard.isConnected()),
      _safe<bool>(_openVpn.isConnected()),
      _nativeProtectionActive(VpnProtocol.wireGuard),
      _nativeProtectionActive(VpnProtocol.openVpn),
    ]);
    // A replacement may have armed its rule before starting a tunnel.
    // Keep device cleanup deferred until the rule is gone as well.
    if (_armedRuleOwner != null || !states.every((value) => value == false)) {
      throw PlatformException(code: 'vpn_cleanup_unconfirmed');
    }
  }

  Future<void> _disconnectActiveTunnel({bool explicit = false}) async {
    Future<void> stop(VpnProtocol protocol) => _disconnectProtocol(protocol);
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    final requestedProtocol =
        activeProtocol ?? _retainedProtectionProtocol ?? _armedRuleOwner;
    if (explicit && PlatformFeatures.protocolsShareSession) {
      // Either channel asks the runner to resolve and stop the shared
      // session once. A second command could target its replacement.
      final shared = _sharedStop!;
      if (shared.release == null) {
        _killSwitchReleaseRefused = false;
        shared.release = _disconnectProtocol(
          requestedProtocol ?? vpnProtocol,
          shared: shared,
        );
      }
      await shared.release;
      // A joined removal can arrive later. Check again before erasing keys.
      await _confirmNativeDisconnect();
      return;
    }
    if (_disconnectUnconfirmed) {
      Object? failure;
      StackTrace? failureStack;
      for (final protocol in _nativeOwners) {
        try {
          await stop(protocol);
        } catch (error, stackTrace) {
          if (PlatformFeatures.protocolsShareSession) rethrow;
          failure ??= error;
          failureStack ??= stackTrace;
        }
      }
      if (failure != null) Error.throwWithStackTrace(failure, failureStack!);
      return;
    }
    final first = requestedProtocol ?? VpnProtocol.wireGuard;
    await stop(first);

    // A prepared policy can atomically change the native WFP owner before the
    // UI has replaced its last connected protocol. If that operation is then
    // interrupted, stopping the cached protocol succeeds but intentionally
    // cannot remove the other protocol's filters. Resolve the authoritative
    // native owner once more so an explicit Disconnect always releases the
    // remaining FuzeVPN policy instead of requiring an application restart.
    final protectionStates = await Future.wait([
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    final remainingOwner = protectionStates[0] == true
        ? VpnProtocol.wireGuard
        : protectionStates[1] == true
        ? VpnProtocol.openVpn
        : await _readArmedRuleOwner();
    if (remainingOwner != null) {
      await stop(remainingOwner);
    } else {
      final otherProtocol = first.nativeOwner == VpnProtocol.wireGuard
          ? VpnProtocol.openVpn
          : VpnProtocol.wireGuard;
      final otherState = first.nativeOwner == VpnProtocol.wireGuard
          ? protectionStates[1]
          : protectionStates[0];
      if (otherState == null) {
        // An unavailable status read is not evidence that the other owner's
        // dynamic filters are absent. Its disconnect is idempotent and lets
        // the authenticated broker release a transferred prepared policy.
        await stop(otherProtocol);
      }
    }
  }

  /// macOS: the family whose rule would bring the VPN back after a stop that
  /// found no session, read again.
  Future<VpnProtocol?> _readArmedRuleOwner() async {
    if (!PlatformFeatures.systemVpnControls) return null;
    for (final protocol in _nativeOwners) {
      await _nativeProtectionActive(protocol);
    }
    return _armedRuleOwner;
  }

  Future<VpnProtocol?> _protocolRequiringDisconnect() async {
    final states = await Future.wait([
      _safe<bool>(_wireguard.isConnected()),
      _safe<bool>(_openVpn.isConnected()),
      _safe<bool>(_wireguard.isNetworkProtectionActive()),
      _safe<bool>(_openVpn.isNetworkProtectionActive()),
    ]);
    _disconnectUnconfirmed =
        _disconnectUnconfirmed || states.any((state) => state == null);
    if (activeProtocol case final protocol?) return protocol;
    if (states[0] == true || states[2] == true) {
      return _wireGuardBackend();
    }
    if (states[1] == true || states[3] == true) {
      return VpnProtocol.openVpn;
    }
    if (_retainedProtectionProtocol case final protocol?) return protocol;
    if (_disconnectUnconfirmed) {
      return states[0] == null || states[2] == null
          ? VpnProtocol.wireGuard
          : VpnProtocol.openVpn;
    }
    return _readArmedRuleOwner();
  }

  Future<void> _disconnectProtocol(
    VpnProtocol protocol, {
    _SharedStop? shared,
  }) async {
    // An unidentified foreign VPN was visible at removal time. Even a
    // local stop could now reach a different, newly installed session.
    if (shared?.scope == _StopScope.unavailable) {
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    if (shared != null) _stoppedTunnel = shared.displayedTunnel;
    final area = protocol.diagnosticArea;
    await DiagnosticLog.record(area: area, event: 'disconnect_started');
    final ownSession = PlatformFeatures.sharedVpnConfiguration;
    try {
      switch (protocol) {
        case VpnProtocol.openVpn:
          await _changingApiPath(
            shared != null
                ? _openVpn.disconnectSharedSession(
                    onlyCurrentUser: shared.onlyCurrentUser,
                    expectedSessionGeneration: shared.generation,
                  )
                : ownSession
                ? _openVpn.disconnectOwnSession()
                : _openVpn.disconnect(),
          );
          break;
        case VpnProtocol.wireGuard:
        case VpnProtocol.stealth:
        case VpnProtocol.amneziaWg:
          await _changingApiPath(
            shared != null
                ? _wireguard.disconnectSharedSession(
                    onlyCurrentUser: shared.onlyCurrentUser,
                    expectedSessionGeneration: shared.generation,
                  )
                : ownSession
                ? _wireguard.disconnectOwnSession()
                : _wireguard.disconnect(),
          );
          break;
      }
      if (_retainedProtectionProtocol?.nativeOwner == protocol.nativeOwner) {
        _retainedProtectionProtocol = null;
      }
      if (_armedRuleOwner == protocol.nativeOwner) _armedRuleOwner = null;
      await DiagnosticLog.record(area: area, event: 'disconnect_acknowledged');
    } on PlatformException catch (error) {
      if (_isKillSwitchReleaseRefusal(error)) _killSwitchReleaseRefused = true;
      // The requested family alone may be inactive precisely because the
      // shared session now belongs to another account. Never turn a refusal
      // into a successful stop, a profile revocation or a protocol switch.
      if (PlatformFeatures.sharedVpnConfiguration &&
          (error.code == 'runtime_owned_by_another_user' ||
              error.code == 'runtime_status_unavailable' ||
              error.code == connectionCancelledCode)) {
        rethrow;
      }
      // The broker publishes its status before writing the IPC response. A
      // lost response must not turn a completed disconnection into a GUI
      // error.
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: error.code,
      );
      rethrow;
    } catch (_) {
      if (await _recoverNativeDisconnection(protocol)) {
        await DiagnosticLog.record(
          area: area,
          event: 'disconnect_state_recovered',
        );
        return;
      }
      await DiagnosticLog.record(
        area: area,
        event: 'disconnect_failed',
        code: 'unexpected_error',
      );
      rethrow;
    }
  }

  /// Refuses to request a tunnel configuration for a location that the API has
  /// not yet confirmed for this logical device.
  Future<bool> _ensureSelectedLocationMatchesDevice({int? operationId}) async {
    final request = _requestedLocation;
    if (request == null || currentDeviceId == null || profile == null) {
      return false;
    }
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId)) return true;
    if (!devicesReachable) {
      errorMessage =
          _deviceRegistry.unreachableNotice ??
          'Impossible de vérifier l’emplacement de cet appareil.';
      notifyListeners();
      return true;
    }
    if (isLocationMigrationActive) {
      // Resumed since this connection began, which now waits for it.
      _migration.reconnectProtocol = VpnProtocol.openVpn;
      _migration.reconnectRequestedByUser = _connectionRequestedByUser;
      errorMessage =
          locationMigrationMessage ?? 'Changement de serveur en cours…';
      if (!_migration.hasScheduledPoll && !isPollingLocationMigration) {
        _scheduleLocationMigrationPoll(1);
      }
      notifyListeners();
      return true;
    }
    // Both the catalogue and this device's own capabilities may have
    // changed while the authenticated inventory was being refreshed.
    final desired = _currentDestination(request);
    if (desired == null ||
        !desired.supportedProtocols.contains(VpnProtocol.openVpn)) {
      errorMessage = desired == null
          ? _locationUnavailableMessage
          : _locationIncompatibleMessage;
      pendingTargetLocation = null;
      notifyListeners();
      return true;
    }
    final device = _deviceRegistry.current;
    if (device == null) return false;
    var deviceLocation = device.location;
    if (deviceLocation != null) realDeviceLocation = deviceLocation;
    final marker =
        deviceLocation?.id != desired.id ||
            _migration.storedUnread ||
            _migration.hasScheduledPoll
        ? await _safe(_store.locationMigration())
        : null;
    if (!_acceptConnectionOperation(operationId)) return true;
    if (marker != null &&
        marker.userId == profile?.userId &&
        marker.deviceId == device.deviceId &&
        // A change that was interrupted is finished before the device is
        // asked to go anywhere else, or used where it is about to leave,
        // unless the user has chosen this location since.
        (marker.targetLocationId == desired.id
            ? deviceLocation?.id != desired.id
            : _migration.chosenLocationId != desired.id)) {
      pendingTargetLocation =
          locations
              .where((item) => item.id == marker.targetLocationId)
              .firstOrNull ??
          (marker.targetLocationId == desired.id ? desired : null);
      _migration.reconnectProtocol = VpnProtocol.openVpn;
      _migration.reconnectRequestedByUser = _connectionRequestedByUser;
      errorMessage = 'Le changement de serveur est en cours. Réessayez dans quelques instants.';
      await _resumeStoredLocationMigration(operationId: operationId);
      if (!_acceptConnectionOperation(operationId)) return true;
      if (isLocationMigrationActive ||
          _migration.hasScheduledPoll ||
          vpnStatus != VpnStatus.preparing) {
        notifyListeners();
        return true;
      }
      // The server no longer knows that change, or has moved the device
      // since: the marker is gone, and the location asked for decides.
      _migration.reconnectProtocol = null;
      deviceLocation = _deviceRegistry.current?.location;
    }
    if (deviceLocation == null || deviceLocation.id == desired.id) {
      // Browser extensions and other account entries can have no VPN
      // location. That is missing metadata, not a failed device request.
      errorMessage = null;
      notifyListeners();
      return false;
    }
    // The user selected this destination while disconnected. Connecting
    // is the explicit confirmation: start the migration now and reconnect
    // OpenVPN only after the API confirms `ready`.
    pendingTargetLocation = desired;
    errorMessage = null;
    await _startPreparedLocationMigration(
      connectWhenReady: true,
      operationId: operationId,
      reconnectProtocol: VpnProtocol.openVpn,
      destinationProtocol: VpnProtocol.openVpn,
    );
    notifyListeners();
    return true;
  }

  /// A retry is offered only when it cannot hide a state that needs an
  /// explicit Disconnect: an unconfirmed or foreign runtime, partial or
  /// unknown protection, a live tunnel or a server migration in progress.
  bool get canRetryConnection =>
      profile != null &&
      !isConnectionBusy &&
      activeProtocol == null &&
      vpnStatus != VpnStatus.connected &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      (_retainedProtectionProtocol == null || _retainedProtectionAllowsRetry);

  /// The notice of a server change that failed offers to connect again.
  bool get canRetryLocationChange =>
      canRetryConnection && errorMessage == _locationChangeFailedMessage;

  /// Re-runs the same connection. Unlike [toggleConnection], it never
  /// releases a retained kill switch: the native prepare rebuilds the same
  /// policy candidate-first, so traffic stays blocked until the tunnel is up.
  Future<void> retryConnection() {
    if (!canRetryConnection) return Future<void>.value();
    return _connectBetweenAttempts((operationId) {
      _ignoreConnectivityEvents(const Duration(seconds: 12));
      return _startDeviceConnection(
        identityWasReset: false,
        operationId: operationId,
      );
    });
  }

  /// Runs [connect] for the user, maybe between two automatic attempts: it
  /// comes before the next one, and does not end them if it fails. With
  /// [launching], the protocol of a launch connection that the user did not
  /// ask for, it is the first of them.
  Future<void> _connectBetweenAttempts(
    Future<void> Function(int operationId) connect, {
    VpnProtocol? launching,
  }) {
    final reconnecting =
        launching ??
        _automaticReconnectIntent ??
        (_migration.restoration == TunnelRestoration.none
            ? null
            : _migration.reconnectProtocol);
    final chosen = _locationChosenWhileDown;
    final failedChange = _failedLocationChange ?? _migration.awaitedTarget;
    return _runConnectionCommand(
      (operationId) async {
        final generation = _reconnectGeneration;
        await connect(operationId);
        await _settleUnderRetainedProtection(operationId);
        if (reconnecting == null || _userStoppedVpn) return;
        // Nothing announced these attempts yet: they do not follow an outcome
        // that ends them, nor a cause that no network settles, such as the
        // VPN configuration refused, which macOS would ask for again.
        if (launching != null &&
            (vpnStatus != VpnStatus.error ||
                generation != _reconnectGeneration ||
                sharedRuntimeErrorMessage(
                      _nativeConnectionFailure?.code ?? '',
                    ) !=
                    null)) {
          return;
        }
        final settled = _acceptConnectionOperation(operationId)
            ? vpnStatus == VpnStatus.connected ||
                  _disconnectUnconfirmed ||
                  usesAnotherAccountsVpn ||
                  (_retainedKillSwitchRequested &&
                      !_retainedProtectionAllowsRetry) ||
                  _connectCancelled(operationId) ||
                  _reconnectNeedsUser.contains(deviceEnrollmentIssue?.kind)
            // The end of the account session interrupts this attempt, not
            // the native ones (see [_expireLocalSession]).
            : !_resumesWithoutAccount(reconnecting);
        if (settled) return;
        if (_migration.reconnectProtocol != null) {
          _migration.restoration = TunnelRestoration.afterAnyFailure;
          return;
        }
        // The option may have been turned off meanwhile.
        if (automaticReconnectEnabled) _automaticReconnectIntent = reconnecting;
        _locationChosenWhileDown = chosen;
        _failedLocationChange = failedChange;
        _scheduleAutomaticReconnect();
      },
      initialState: VpnStatus.preparing,
      userConnect: launching == null,
    );
  }

  /// Whether the blocked window offers to connect without releasing the kill
  /// switch first, and does so when the user chooses another server. Not
  /// after a Disconnect that failed: that stop is what the user wants.
  bool get canRetryWhileBlocked => _blockedForRetry && canRetryConnection;

  bool get _blockedForRetry =>
      (vpnStatus == VpnStatus.blocked ||
          (vpnStatus == VpnStatus.error && _retainedProtectionAllowsRetry)) &&
      !_userStoppedVpn &&
      !usesAnotherAccountsVpn;

  /// A favorite or another preference can be queued while the window saves
  /// the destination. Wait for those writes without losing the user's retry
  /// or carrying it over to a different account, server or VPN session.
  Future<void> retrySelectedLocationWhileBlocked(Location target) async {
    if (_preferenceWritesPending) {
      final choice = _migration.savedChoice;
      final generation = _connectionStateMachine.generation;
      final plan = _displayedTunnel;
      final epoch = _session.epoch;
      final userId = profile?.userId;
      do {
        if (!_blockedForRetry || _nativeOperationBusy) return;
        await Future.wait([
          _preferences.experienceWriteQueue,
          _preferences.securityWriteQueue,
        ]);
        if (!_isCurrentSession(epoch, userId) ||
            !_isCurrentConnectionGeneration(generation) ||
            plan != _displayedTunnel ||
            !identical(choice, _migration.savedChoice)) {
          return;
        }
      } while (_preferenceWritesPending);
    }
    if (selectedLocation?.id == target.id && canRetryWhileBlocked) {
      await retryConnection();
    }
  }

  /// Some early exits of a connection assume they started idle, and a refusal
  /// before the tunnel ends in an error. Over a kill switch that still blocks
  /// the traffic, the window says so and keeps the reason of a refusal. The
  /// text of an idle state (a migration in progress) would promise a
  /// resumption that nothing schedules: the kill-switch notice replaces it.
  Future<void> _settleUnderRetainedProtection(int operationId) async {
    if (!_acceptConnectionOperation(operationId) ||
        activeProtocol != null ||
        _disconnectUnconfirmed ||
        !_retainedProtectionBlocksTraffic ||
        !const {
          VpnStatus.disconnected,
          VpnStatus.preparing,
          VpnStatus.error,
        }.contains(vpnStatus)) {
      return;
    }
    await _restoreRetainedNetworkProtection(
      operationId: operationId,
      message: vpnStatus == VpnStatus.error ? errorMessage : null,
    );
  }

  /// [replaceCurrentDevice] retires this PC's device on the server first: an
  /// unreadable local key leaves a live device that would otherwise keep
  /// counting against the account's device limit.
  Future<void> retryAfterIdentityReset({bool replaceCurrentDevice = false}) =>
      _runConnectionCommand(
        (operationId) => _retryAfterIdentityReset(
          operationId,
          replaceCurrentDevice: replaceCurrentDevice,
        ),
        initialState: VpnStatus.preparing,
        userConnect: true,
      );

  Future<void> _retryAfterIdentityReset(
    int operationId, {
    required bool replaceCurrentDevice,
  }) async {
    if (vpnProtocol == VpnProtocol.amneziaWg) {
      await _retryAfterAmneziaWgIdentityReset(operationId);
      return;
    }
    if (!vpnProtocol.usesWireGuardActivation) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          'Sélectionnez WireGuard pour renouveler une identité WireGuard.';
      notifyListeners();
      return;
    }
    final activeProfile = profile;
    final token = await _safe(_accessToken());
    if (activeProfile == null || token == null || _requestedLocation == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous à votre compte avant de vous connecter.';
      notifyListeners();
      return;
    }

    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    if (!await _prepareConnectionNetworkProtection(
      vpnProtocol,
      operationId: operationId,
    )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
    );
    if (replaceCurrentDevice) {
      await _retireUnreadableDevice(token);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    try {
      // Stop, erase and recreate inside one privileged native request. The UI
      // never observes or attempts to use a half-reset identity.
      await _wireguard.recreateIdentityForAccount(activeProfile.userId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _forgetCurrentDeviceBinding();
      await _enrollAndConnect(
        token,
        identityWasReset: true,
        operationId: operationId,
      );
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(operationId: operationId);
      }
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: error.code,
      );
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
    } catch (_) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
    } finally {
      notifyListeners();
    }
  }

  Future<void> _startDeviceConnection({
    required bool identityWasReset,
    bool skipLocationMigrationCheck = false,
    VpnProtocol? forcedProtocol,
    bool activationRenewed = false,
    int? operationId,
  }) async {
    if (_connectionChoicesPending &&
        !await _resolveConnectionChoices(operationId)) {
      return;
    }
    final epoch = _session.epoch;
    final userId = profile?.userId;
    try {
      await _connectDeviceWithProfiles(
        identityWasReset: identityWasReset,
        skipLocationMigrationCheck: skipLocationMigrationCheck,
        forcedProtocol: forcedProtocol,
        activationRenewed: activationRenewed,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_isEnrollmentAccountRefusal(error)) rethrow;
      if (!_isCurrentSession(epoch, userId) ||
          !_acceptConnectionOperation(operationId)) {
        return;
      }
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
      if (_isCurrentSession(epoch, userId) &&
          _acceptConnectionOperation(operationId)) {
        await _restoreRetainedNetworkProtection(operationId: operationId);
      }
      if (!_disposed) notifyListeners();
    }
  }

  Future<void> _connectDeviceWithProfiles({
    required bool identityWasReset,
    required bool skipLocationMigrationCheck,
    required VpnProtocol? forcedProtocol,
    required bool activationRenewed,
    required int? operationId,
  }) async {
    if (_deviceRegistry.bindingUnknown) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _deviceStorageError;
      _notify();
      return;
    }
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (_lostTunnelInTheWay(forcedProtocol)) {
      // After a failure, the attempt goes on as it would have.
      await _safe(_stopLostTunnel());
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final preparation = _profiles.preparation;
    if (preparation != null &&
        _offlineActivation(_requestedLocation, forced: forcedProtocol) == null) {
      await _joinPreparation(preparation, forcedProtocol, operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final stealth =
        _protocolForConnection(forcedProtocol: forcedProtocol) ==
        VpnProtocol.stealth;
    if (profile != null &&
        currentDeviceId != null &&
        (_deviceRegistry.serverEvidence == DeviceServerEvidence.uncertain &&
                _offlineActivation(
                      _requestedLocation,
                      forced: forcedProtocol,
                    ) !=
                    null ||
            stealth && currentDeviceId == _stealth.rejectedDevice)) {
      // The device may have left this server, or the account, without the
      // application knowing. Without an answer, what is stored is still
      // tried as it is.
      await _readDeviceServer();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    // A cached activation must work even when token renewal, billing and the
    // entire control plane are unreachable. The broker checks the local key.
    final replay = _offlineActivation(
      _requestedLocation,
      forced: forcedProtocol,
    );
    final token = await _safe(replay == null ? _accessToken() : _store.token());
    if (!_acceptConnectionOperation(operationId)) return;
    // A location switch may begin by stopping the previous tunnel. Its
    // enrollment/recovery result belongs to the new connection attempt.
    if (_diagnosticOperation != 'renew') _diagnosticOperation = 'connect';
    if ((profile == null && replay == null) || token == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          (savedSessionVerificationPending
              ? savedSessionVerificationErrorMessage
              : null) ??
          'Connectez-vous à votre compte avant de vous connecter.';
      notifyListeners();
      return;
    }
    if (_requestedLocation == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _locationSelectionUnavailable
          ? _locationUnavailableMessage
          : 'Choisissez un emplacement avant de vous connecter.';
      notifyListeners();
      return;
    }
    final resolvedProtocol = _protocolForConnection(
      forcedProtocol: forcedProtocol,
    );
    if (resolvedProtocol == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          'Aucun protocole compatible n’est disponible sur cet emplacement.';
      notifyListeners();
      return;
    }
    vpnProtocol = resolvedProtocol;
    if (replay != null &&
        !await _ensureStoredBinding(
          replay.configuration.deviceId,
          vpnProtocol,
          operationId,
        )) {
      return;
    }
    if (replay == null && await _refuseRemovedDevice(operationId)) return;
    final amneziaWgRetry = _amneziaWgRetry;
    if (replay == null &&
        vpnProtocol == VpnProtocol.amneziaWg &&
        amneziaWgRetry != null &&
        amneziaWgRetry.userId == profile?.userId) {
      final remaining = amneziaWgRetry.until - _retryElapsed();
      if (remaining > Duration.zero) {
        final seconds = (remaining.inMilliseconds + 999) ~/ 1000;
        _transitionConnection(operationId, VpnStatus.error);
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.rateLimited,
          title: 'Trop de tentatives',
          message: 'Réessayez dans $seconds secondes.',
          retryAfterSeconds: seconds,
        );
        await _restoreRetainedNetworkProtection(operationId: operationId);
        notifyListeners();
        return;
      }
    }
    if (isLocationMigrationActive) {
      // This command is the Connect request itself, so its state is already
      // `preparing`: with no tunnel up, the request waits for the migration
      // and connects once the server confirms the destination.
      if (activeProtocol == null) {
        _migration.reconnectProtocol = vpnProtocol;
        _migration.reconnectRequestedByUser = _connectionRequestedByUser;
      }
      errorMessage =
          locationMigrationMessage ?? 'Changement de serveur en cours…';
      // A migration that nothing follows any more is followed again now.
      if (!_migration.hasScheduledPoll && !isPollingLocationMigration) {
        _scheduleLocationMigrationPoll(1);
      }
      if (!await _restoreRetainedNetworkProtection(
            operationId: operationId,
            message: errorMessage,
          ) &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      notifyListeners();
      return;
    }
    if (stealth) {
      await _readUnknownStealthAvailability(_requestedLocation);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    if (stealth && !_supportsStealth(_requestedLocation!)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _stealthUnavailableMessage;
      notifyListeners();
      return;
    }
    if (!stealth &&
        !_requestedLocation!.supportedProtocols.contains(vpnProtocol)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = vpnProtocol == VpnProtocol.openVpn
          ? 'OpenVPN n’est pas encore disponible sur cet emplacement.'
          : 'Ce protocole n’est pas disponible sur cet emplacement.';
      notifyListeners();
      return;
    }
    // AmneziaWG has no split tunnel. The setting itself is refused, even
    // with an empty list, so that the refusal does not depend on its content.
    if (vpnProtocol == VpnProtocol.amneziaWg &&
        (!_amneziaWgRuntimeAvailable || splitTunnel.enabled)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = !_amneziaWgRuntimeAvailable
          ? 'AmneziaWG est indisponible sur cet ordinateur.'
          : 'Désactivez le tunnel fractionné pour utiliser AmneziaWG.';
      notifyListeners();
      return;
    }
    if (vpnProtocol == VpnProtocol.openVpn && !openVpnRuntimeAvailable) {
      _transitionConnection(operationId, VpnStatus.error);
      _setOpenVpnIssue(
        DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        'Le composant OpenVPN intégré n’a pas pu être préparé sur cet ordinateur. Fermez puis rouvrez FuzeVPN et acceptez la demande Windows.',
      );
      notifyListeners();
      return;
    }
    final subscriptionEpoch = _session.epoch;
    final subscriptionUserId = profile?.userId;
    if (replay == null &&
        !await _checkSubscriptionBeforeConnection(
          token,
          operationId: operationId,
        )) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return;
    }
    if (!_isCurrentSession(subscriptionEpoch, subscriptionUserId) ||
        !_acceptConnectionOperation(operationId)) {
      _finishAbandonedSubscriptionPreflight(operationId);
      return;
    }
    // Admission may change while subscription, device or native checks run.
    // A withdrawn server cannot justify giving up a profile on another node.
    String? refreshDestination() {
      if (replay != null) return null;
      final request = _requestedLocation;
      if (request == null) return _locationUnavailableMessage;
      final latest = _currentDestination(request);
      if (latest == null) return _locationUnavailableMessage;
      if (stealth
          ? !_supportsStealth(latest)
          : !latest.supportedProtocols.contains(vpnProtocol)) {
        return _locationIncompatibleMessage;
      }
      _connectionTargetLocation = latest;
      return null;
    }

    Future<void> refuseDestination(String message) async {
      _transitionConnection(operationId, VpnStatus.error);
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: message,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = message;
      _notify();
    }

    if (refreshDestination() case final message?) {
      return refuseDestination(message);
    }
    var recoverWireGuard = false;
    if (replay == null && currentDeviceId == null) {
      bool current() =>
          _isCurrentSession(subscriptionEpoch, subscriptionUserId) &&
          _acceptConnectionOperation(operationId);
      String? failure;
      try {
        final pending = await _store.pendingDeviceEnrollment(
          subscriptionUserId!,
        );
        if (!current()) return;
        recoverWireGuard = pending?.protocol == VpnProtocol.wireGuard;
        if (currentDeviceId == null &&
            pending != null &&
            !_connectionRequestedByUser) {
          // A first POST can lose its answer after the user has removed
          // that very device. An automatic retry must not add it again.
          final listed = await _readEnrollmentDevices(current);
          if (!current()) return;
          if (!listed ||
              !devices.any(
                (device) =>
                    device.location?.id == pending.locationId &&
                    (recoverWireGuard
                        ? device.hasWireGuardProfile == true
                        : device.hasAmneziaWgProfile),
              )) {
            _cancelAutomaticReconnect();
            failure = deviceErrorMessage ??
                (recoverWireGuard
                    ? _wireGuardPlatformErrorMessage('unexpected_error')
                    : _amneziaWgConnectionFailedMessage);
          }
        }
        if (failure == null &&
            currentDeviceId == null &&
            pending != null &&
            pending.protocol == VpnProtocol.amneziaWg &&
            (vpnProtocol != VpnProtocol.amneziaWg ||
                pending.locationId != _requestedLocation!.id)) {
          // AmneziaWG identifies this PC with a different key. Recover on
          // the original server before another family can reserve a place.
          if (!await _resumeAmneziaEnrollment(
            token,
            accountId: subscriptionUserId,
            locationId: pending.locationId,
            current: current,
          )) {
            failure = _amneziaWgConnectionFailedMessage;
          }
        }
      } catch (error) {
        if (error is ApiException && _isEnrollmentAccountRefusal(error)) {
          rethrow;
        }
        failure = _wireGuardPlatformErrorMessage('storage_error');
      }
      if (!current()) return;
      if (failure != null) {
        _transitionConnection(operationId, VpnStatus.error);
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: failure,
        );
        if (!current()) return;
        errorMessage = failure;
        notifyListeners();
        return;
      }
    }
    // An AmneziaWG profile ties this device to its server. The user asked
    // for another one: give the profile back here instead of asking them
    // to remove it. An unknown device location is left to the checks below.
    if (refreshDestination() case final message?) {
      return refuseDestination(message);
    }
    final profileServer = _currentStealthLocation;
    if (replay == null &&
        currentDeviceHasAmneziaWgProfile &&
        activeProtocol != VpnProtocol.amneziaWg &&
        profileServer != null &&
        profileServer.id != _requestedLocation!.id &&
        !await _releaseAmneziaWgLock(
          token,
          current: () => _acceptConnectionOperation(operationId),
        )) {
      if (!_acceptConnectionOperation(operationId)) return;
      _transitionConnection(operationId, VpnStatus.error);
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _locationChangeFailedMessage,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      errorMessage = _locationChangeFailedMessage;
      notifyListeners();
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (refreshDestination() case final message?) {
      return refuseDestination(message);
    }
    // Connecting on the server the profile was given back on means the
    // device stays there: AmneziaWG may be prepared on it again.
    if (_profiles.removedAt == _requestedLocation!.id) {
      _profiles.removedAt = null;
    }
    if (replay == null &&
        vpnProtocol == VpnProtocol.amneziaWg &&
        !await _checkAmneziaWgDeviceLocation(
          token,
          operationId,
          recoverWireGuard: recoverWireGuard,
        )) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: errorMessage,
      );
      return;
    }
    if (replay == null &&
        vpnProtocol.usesWireGuardActivation &&
        currentDeviceId != null &&
        _supportsPreparedProfiles &&
        _devicePlacedOn(_requestedLocation!) &&
        _deviceRegistry.serverEvidence != DeviceServerEvidence.confirmed) {
      // The answer to an attachment does not name the device's server.
      await _readDeviceServer();
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final device = _deviceRegistry.current;
    final wireGuardAttachmentDeviceId =
        vpnProtocol.usesWireGuardActivation &&
            (currentDeviceHasAmneziaWgProfile ||
                (_supportsPreparedProfiles &&
                    _deviceRegistry.serverEvidence ==
                        DeviceServerEvidence.confirmed &&
                    _devicePlacedOn(_requestedLocation!)))
        ? currentDeviceId
        : null;
    if (wireGuardAttachmentDeviceId != null) {
      final deviceLocation = device?.location ?? realDeviceLocation;
      if (locationLockedByAmneziaWg(_requestedLocation!)) {
        final message = deviceLocation == null
            ? 'Impossible de vérifier l’emplacement de cet appareil.'
            : 'Sélectionnez le serveur actuel de cet appareil.';
        _transitionConnection(operationId, VpnStatus.error);
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: message,
        );
        if (!_acceptConnectionOperation(operationId)) return;
        errorMessage = message;
        notifyListeners();
        return;
      }
    }
    if (refreshDestination() case final message?) {
      return refuseDestination(message);
    }
    final previousProtocol = activeProtocol;
    if (previousProtocol != null &&
        previousProtocol != vpnProtocol &&
        (previousProtocol == VpnProtocol.amneziaWg ||
            vpnProtocol == VpnProtocol.amneziaWg ||
            (PlatformFeatures.protocolsShareSession &&
                previousProtocol.nativeOwner != vpnProtocol.nativeOwner)) &&
        !await _suspendForLocationChange(
          previousProtocol,
          operationId: operationId,
        )) {
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (previousProtocol != null &&
        activeProtocol == null &&
        !_transitionConnection(operationId, VpnStatus.preparing)) {
      return;
    }
    // The device list may have been read again above, and below for OpenVPN.
    if (replay == null && await _refuseRemovedDevice(operationId)) return;
    if (refreshDestination() case final message?) {
      return refuseDestination(message);
    }
    if (!await _prepareConnectionNetworkProtection(
      vpnProtocol,
      operationId: operationId,
    )) {
      return;
    }
    if (vpnProtocol == VpnProtocol.openVpn &&
        !skipLocationMigrationCheck &&
        await _ensureSelectedLocationMatchesDevice(operationId: operationId)) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected) {
        notifyListeners();
        return;
      }
      if (!await _restoreRetainedNetworkProtection(
            operationId: operationId,
            message:
                locationMigrationError ??
                errorMessage ??
                _openVpnPreparationProgressMessage,
          ) &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      notifyListeners();
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (replay == null && await _refuseRemovedDevice(operationId)) return;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    notifyListeners();
    final diagnosticArea = vpnProtocol.diagnosticArea;
    await DiagnosticLog.record(
      area: diagnosticArea,
      event: 'connection_started',
    );
    Future<bool> connectStored(StealthCache activation) async {
      if (activationRenewed) {
        await _connectPrepared(activation, token, operationId: operationId);
        return false;
      }
      return _connectStored(
        activation,
        token,
        operationId: operationId,
        connectAgain: () => _startDeviceConnection(
          identityWasReset: identityWasReset,
          skipLocationMigrationCheck: skipLocationMigrationCheck,
          forcedProtocol: forcedProtocol,
          activationRenewed: true,
          operationId: operationId,
        ),
      );
    }

    try {
      if (vpnProtocol.usesWireGuardActivation) {
        // Stop only a tunnel that is actually active. Calling the inactive
        // OpenVPN bridge here left the next WireGuard connection waiting on
        // an unrelated native teardown after a normal disconnect.
        if (activeProtocol == VpnProtocol.openVpn) {
          await _disconnectProtocol(VpnProtocol.openVpn);
        }
        final activation = stealth
            ? _stealthActivation(_requestedLocation)
            : replay;
        if (activation != null) {
          if (await connectStored(activation)) return;
        } else {
          await _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            attachmentDeviceId: wireGuardAttachmentDeviceId,
            operationId: operationId,
          );
        }
      } else if (vpnProtocol == VpnProtocol.amneziaWg) {
        if (replay != null) {
          if (await connectStored(replay)) return;
        } else {
          await _enrollAndConnectAmneziaWg(
            token,
            identityWasReset: identityWasReset,
            operationId: operationId,
          );
        }
      } else {
        // The active tunnel was already stopped by the Disconnect action.
        // Do not send a second stop request to the other native engine on a
        // later connection attempt.
        if (activeProtocol?.usesWireGuardActivation == true) {
          await _disconnectProtocol(activeProtocol!);
        }
        await _enrollAndConnectOpenVpn(token, operationId: operationId);
      }
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message:
              stealth ||
                  vpnProtocol == VpnProtocol.amneziaWg ||
                  (vpnProtocol == VpnProtocol.wireGuard &&
                      wireGuardAttachmentDeviceId != null)
              ? errorMessage
              : null,
        );
      }
    } on PlatformException catch (error) {
      // Stopping the other native tunnel is part of every protocol switch. If
      // that privileged operation fails, never leave the UI in a permanent
      // `connecting` state: the next user attempt must start from a clean,
      // explicit error state.
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: diagnosticArea,
          error: error,
        );
        notifyListeners();
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: diagnosticArea,
        event: 'connection_failed',
        error: error,
      );
      _recordNativeConnectionFailure(operationId, error.code);
      errorMessage = switch (vpnProtocol) {
        VpnProtocol.openVpn => _openVpnPlatformErrorMessage(error.code),
        VpnProtocol.wireGuard => _wireGuardPlatformErrorMessage(error.code),
        VpnProtocol.stealth =>
          sharedRuntimeErrorMessage(error.code) ??
              _stealthConnectionFailedMessage,
        VpnProtocol.amneziaWg => _amneziaWgFailureMessage(error),
      };
      if (vpnProtocol.usesWireGuardActivation &&
          error.code == 'key_unavailable') {
        deviceEnrollmentIssue = _localIdentityUnavailableIssue;
      }
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: stealth || vpnProtocol == VpnProtocol.amneziaWg
            ? errorMessage
            : null,
      );
    } catch (error) {
      if (error is ApiException && _isEnrollmentAccountRefusal(error)) rethrow;
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: diagnosticArea,
        event: 'connection_failed',
        code: 'unexpected_error',
      );
      errorMessage =
          _serviceUnreachableNotice(error) ??
          switch (vpnProtocol) {
            VpnProtocol.openVpn => 'Le tunnel OpenVPN n’a pas pu être démarré.',
            VpnProtocol.stealth => _stealthConnectionFailedMessage,
            VpnProtocol.wireGuard => _wireGuardPlatformErrorMessage(
              'unexpected_error',
            ),
            VpnProtocol.amneziaWg => _amneziaWgConnectionFailedMessage,
          };
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: stealth || vpnProtocol == VpnProtocol.amneziaWg
            ? errorMessage
            : null,
      );
    }
    notifyListeners();
  }

  Future<void> _enrollAndConnect(
    String token, {
    required bool identityWasReset,
    String? attachmentDeviceId,
    bool allowOpenVpnProfileRelease = true,
    bool allowAmneziaWgRelease = true,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _deviceRegistry.invalidateSnapshots();
    _nativeConnectionFailure = null;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      // The native bridge creates and retains the private key. Dart receives
      // the public key only, then asks the API for a short, complete tunnel
      // configuration for the selected location.
      final publicKey = await _wireguard.getOrCreatePublicKey(
        accountId: profile!.userId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'local_identity_ready',
      );
      // The device list may have placed the device elsewhere since the
      // attachment was chosen.
      if (!_devicePlacedOn(_requestedLocation!)) attachmentDeviceId = null;
      final registration = await _registerDevice(
        token: token,
        publicKey: publicKey,
        attachmentDeviceId: attachmentDeviceId,
        operationId: operationId,
      );
      if (registration == null) return;
      final configuration = registration.configuration;
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'api_configuration_received',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      currentDeviceId = configuration.deviceId;
      if (!await _saveDeviceBinding(
        configuration.deviceId,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
      )) {
        // A local storage failure is not a WireGuard startup failure.
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _confirmDeviceServer(_requestedLocation!);
      if (_supportsPreparedProfiles) {
        final activation = await _rememberActivation(publicKey, configuration);
        if (!_acceptConnectionOperation(operationId)) return;
        if (vpnProtocol == VpnProtocol.stealth ||
            protocolPreference == VpnProtocolPreference.automatic) {
          await _connectPrepared(
            activation,
            token,
            operationId: operationId,
            newlyEnrolled: true,
          );
          return;
        }
      } else if (vpnProtocol == VpnProtocol.stealth) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _stealthUnavailableMessage;
        return;
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      notifyListeners();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_started',
      );
      // If a native attempt fails ambiguously, its cache may already contain
      // the new destination. Only a confirmed success can attest it again.
      if (!_acceptConnectionOperation(operationId)) return;
      _knownTunnelLocationIds.remove(VpnProtocol.wireGuard);
      await _changingApiPath(_wireguard.connect(configuration));
      if (!_acceptConnectionOperation(operationId)) return;
      // The native connect call returns success only after Windows reports the
      // WireGuard service running and the requested protections are active.
      // A second SCM query from the unelevated UI can briefly be denied even
      // though that confirmed tunnel is already carrying traffic.
      await _acceptNativeTunnel(VpnProtocol.wireGuard, operationId);
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_acknowledged',
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (attachmentDeviceId == null &&
          allowOpenVpnProfileRelease &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_location_locked') {
        await _refreshCurrentAmneziaWgProfile(token);
        if (!_acceptConnectionOperation(operationId)) return;
        if (currentDeviceHasAmneziaWgProfile) {
          // The profile was not known when the connection started. Give
          // it back now and enroll once more on the requested server.
          if (allowAmneziaWgRelease &&
              await _releaseAmneziaWgLock(
                token,
                current: () => _acceptConnectionOperation(operationId),
              )) {
            await _enrollAndConnect(
              token,
              identityWasReset: identityWasReset,
              allowOpenVpnProfileRelease: allowOpenVpnProfileRelease,
              allowAmneziaWgRelease: false,
              operationId: operationId,
            );
            return;
          }
          if (!_acceptConnectionOperation(operationId)) return;
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = _locationChangeFailedMessage;
          return;
        }
        // OpenVPN still holds this device's location: the expected first
        // step of a protocol switch, so neither a failure nor an incident.
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'openvpn_profile_release_required',
          code: error.diagnosticFailureCode,
          httpStatus: error.diagnosticHttpStatus,
        );
        if (await _releaseOpenVpnProfileForWireGuard(
          token,
          replacement: vpnProtocol,
          operationId: operationId,
        )) {
          await _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            allowOpenVpnProfileRelease: false,
            operationId: operationId,
          );
          return;
        }
        if (!_acceptConnectionOperation(operationId) ||
            operationId != null && _connectCancelled(operationId)) {
          return;
        }
      }
      if (attachmentDeviceId != null &&
          error.observedHttpStatus == HttpStatus.notFound &&
          await _readDeviceServer() &&
          _acceptConnectionOperation(operationId) &&
          currentDeviceId == null &&
          _mayEnrollDevice) {
        // The account no longer holds this device, now forgotten: the
        // connection the user asked for enrolls the computer again.
        await _enrollAndConnect(
          token,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          !identityWasReset &&
          // A new key for a device that is still there adds nothing.
          (attachmentDeviceId != null || await _mayReplaceIdentity())) {
        if (await _recreateWireGuardIdentityForRecovery(
          operationId: operationId,
          preserveDeviceBinding: attachmentDeviceId != null,
        )) {
          await _enrollAndConnect(
            token,
            identityWasReset: true,
            attachmentDeviceId: attachmentDeviceId,
            operationId: operationId,
          );
          return;
        }
        if (operationId != null && _connectCancelled(operationId)) return;
      }
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: identityWasReset,
        attachingWireGuardProfile: attachmentDeviceId != null,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return;
      }
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: error.code,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _recordNativeConnectionFailure(operationId, error.code);
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: error,
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _wireGuardPlatformErrorMessage(error.code);
      if (error.code == 'key_unavailable' && attachmentDeviceId == null) {
        deviceEnrollmentIssue = _localIdentityUnavailableIssue;
      }
    } catch (error) {
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.wireGuard,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'native_state_recovered',
          code: 'unexpected_error',
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_failed',
        code: 'unexpected_error',
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          (nativeConnectAttempted ? null : _serviceUnreachableNotice(error)) ??
          _wireGuardPlatformErrorMessage('unexpected_error');
    }
  }

  Future<bool> _recreateWireGuardIdentityForRecovery({
    int? operationId,
    bool preserveDeviceBinding = false,
  }) async {
    if (!_acceptConnectionOperation(operationId) || profile == null) {
      return false;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'identity_reset_started',
      code: 'automatic_revocation_recovery',
    );
    try {
      await _wireguard.recreateIdentityForAccount(profile!.userId);
      if (!_acceptConnectionOperation(operationId)) return false;
      if (!preserveDeviceBinding) await _forgetCurrentDeviceBinding();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_completed',
      );
      return true;
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return false;
      }
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'identity_reset_failed',
        error: error,
      );
      return false;
    } catch (_) {
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'identity_reset_failed',
        code: 'unexpected_error',
      );
      return false;
    }
  }

  /// The API keeps a logical device count of one, but an old OpenVPN
  /// credential must be revoked before WireGuard can use its fast direct node
  /// update. This never resets or exposes the WireGuard identity and retries
  /// enrollment at most once.
  ///
  /// The protection of the [replacement] is already prepared. Where both
  /// share a session, the OpenVPN tunnel that the extension may have resumed
  /// since still owns it, and stopping OpenVPN would release its kill switch:
  /// only that tunnel stops, then the session changes owner.
  Future<bool> _releaseOpenVpnProfileForWireGuard(
    String token, {
    required VpnProtocol replacement,
    required int? operationId,
  }) async {
    final deviceId = currentDeviceId;
    if (deviceId == null || deviceId.isEmpty) return false;
    final epoch = _session.epoch;
    final userId = profile?.userId;
    final clock = Stopwatch()..start();
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'openvpn_profile_release_started',
    );
    try {
      if (PlatformFeatures.sharedVpnConfiguration &&
          !_connectionRequestedByUser) {
        // The enrollment request may have outlived our session. The native
        // operation checks again if another account takes over after this.
        await _networkProtectionOwner();
        if (!_acceptConnectionOperation(operationId) ||
            usesAnotherAccountsVpn) {
          return false;
        }
      }
      if (PlatformFeatures.protocolsShareSession &&
          _preparesConnectionNetworkProtection) {
        await _changingApiPath(_openVpn.suspendForMigration());
        if (!_acceptConnectionOperation(operationId) ||
            !await _prepareConnectionNetworkProtection(
              replacement,
              operationId: operationId,
            )) {
          return false;
        }
      } else {
        await _disconnectProtocol(VpnProtocol.openVpn);
      }
      if (!_acceptConnectionOperation(operationId) ||
          currentDeviceId != deviceId) {
        return false;
      }
      await _api.revokeOpenVpnProfile(token: token, deviceId: deviceId);
      await _openVpn.deleteProfile();
      // The pending key goes with the profile: nothing remains to replay.
      await _forgetOpenVpnRenewalRequest();
      _forgetOpenVpnCertificate();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'openvpn_profile_release_completed',
        durationMs: clock.elapsedMilliseconds,
      );
      return true;
    } on ApiException catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      // The stop may already have cancelled this connection. The release
      // still reports expiry of its own session, never that of a later one.
      if (error.isUnauthorized &&
          !_hasLocalApiCause(error) &&
          _isCurrentSession(epoch, userId)) {
        await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
        return false;
      }
      if (_isEnrollmentAccountRefusal(error)) rethrow;
      return false;
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'openvpn_profile_release_failed',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
      return false;
    }
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerDevice({
    required String token,
    required String publicKey,
    String? attachmentDeviceId,
    int? operationId,
  }) async {
    final epoch = _session.epoch;
    final userId = profile?.userId;
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return null;
    final target = _requestedLocation!;
    if (attachmentDeviceId != null) {
      void verifyDeviceBinding() {
        if (currentDeviceId != attachmentDeviceId) {
          throw const ApiException(
            statusCode: HttpStatus.notFound,
            errorCode: 'not_found',
          );
        }
      }

      verifyDeviceBinding();
      // The server holds the location and IP families of this device.
      final configuration = await _api.attachWireGuardProfile(
        token: token,
        deviceId: attachmentDeviceId,
        publicKey: publicKey,
      );
      if (!current()) return null;
      verifyDeviceBinding();
      if (_devicePlacedOn(target)) {
        return (configuration: configuration, requestedDualStack: false);
      }
      // The device left this server meanwhile, so the answer describes
      // another one. An enrollment brings it back.
    }
    return _registerNewActivation(
      token,
      publicKey,
      target,
      current,
      destinationAllowed: () =>
          _allowsEnrollmentAt(target, VpnProtocol.wireGuard, operationId),
    );
  }

  Future<({DeviceConfiguration configuration, bool requestedDualStack})?>
  _registerNewActivation(
    String token,
    String publicKey,
    Location target,
    bool Function() current, {
    bool Function()? destinationAllowed,
  }) async {
    final requestDualStack =
        (currentDeviceId == null || currentDeviceId!.isEmpty) &&
        target.supportsIpv6;
    final requestedFamilies = requestDualStack ? dualStackIpFamilies : null;
    final name = await _deviceRegistry.name();
    if (!current()) return null;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    // The service keeps what it answered, even to a cancelled command.
    Future<DeviceConfiguration?> enroll(List<IpFamily>? ipFamilies) async {
      final started = _deviceRegistry.mutationEpoch;
      final configuration = await _requestEnrollment(
        protocol: VpnProtocol.wireGuard,
        locationId: target.id,
        current: current,
        destinationAllowed: destinationAllowed,
        send: () => _api.registerDevice(
          token: token,
          name: name,
          publicKey: publicKey,
          locationId: target.id,
          ipFamilies: ipFamilies,
        ),
      );
      if (configuration == null) return null;
      if (!await _acceptEnrolledDevice(userId, configuration.deviceId, started)) {
        return null;
      }
      if (_isCurrentSession(sessionEpoch, userId)) {
        _forgetStoredLocationMigration();
      }
      if (current()) return configuration;
      if (_isCurrentSession(sessionEpoch, userId) &&
          currentDeviceId == deviceId &&
          await _keepAnsweredDevice(configuration.deviceId, target) &&
          _supportsPreparedProfiles) {
        await _rememberActivation(publicKey, configuration, target: target);
      }
      return null;
    }

    try {
      final configuration = await enroll(requestedFamilies);
      if (configuration == null) return null;
      return (
        configuration: configuration,
        requestedDualStack: requestDualStack,
      );
    } on ApiException catch (error) {
      if (!current()) return null;
      if (!requestDualStack ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'network',
        event: 'ipv6_enrollment_fallback',
        code: 'ipv6_unavailable',
      );
      if (!current()) return null;
      final configuration = await enroll(null);
      if (configuration == null) return null;
      return (configuration: configuration, requestedDualStack: false);
    }
  }

  /// Every path that adopts a binding, including a recalled or automatically
  /// prepared device, owes the same protected write. A subsequent OpenVPN
  /// connection must retry it even if the caller handled the failure quietly.
  Future<void> _persistBoundDeviceId(String deviceId) async {
    final userId = profile?.userId;
    _deviceRegistry.unsavedDeviceId = deviceId;
    await _store.saveCurrentDeviceId(deviceId);
    if (_deviceRegistry.unsavedDeviceId == deviceId) {
      _deviceRegistry.unsavedDeviceId = null;
      if (userId != null) {
        unawaited(_safe<void>(_store.clearDeviceEnrollment(userId)));
      }
    }
  }

  /// The API has already bound [deviceId] to this computer, so memory keeps
  /// the server's value for the next attempt. Fail closed: no tunnel starts
  /// while the protected store cannot persist that binding.
  Future<bool> _saveDeviceBinding(
    String deviceId, {
    required VpnProtocol protocol,
    int? operationId,
  }) async {
    _rememberDeviceOwner();
    try {
      await _persistBoundDeviceId(deviceId);
      return true;
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await DiagnosticLog.recordFailure(
        area: protocol.diagnosticArea,
        event: 'device_binding_failed',
        stage: 'device_binding_storage',
        error: error,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      // The tunnel observer cannot tell this local write from an engine
      // failure; the incident must name the protected store instead.
      final details = error.details;
      final native = details is Map ? details['win32_error'] : null;
      final windowsError = native is int && native >= 0 && native <= 0xffffffff
          ? native
          : null;
      // macOS reports a Keychain OSStatus (negative Int32), never a Win32
      // code; the report schema has no OSStatus domain, hence 'unknown'.
      final status = details is Map ? details['os_status'] : null;
      final osStatus =
          PlatformFeatures.isMacOS &&
              status is int &&
              status >= -0x80000000 &&
              status <= 0x7fffffff
          ? status
          : null;
      _diagnosticCandidate = DiagnosticError(
        code: 'storage_error',
        domain: 'storage',
        operation: _diagnosticOperation,
        stage: 'storage',
        // SHGetKnownFolderPath and DPAPI failures arrive as HRESULTs.
        nativeDomain: windowsError != null
            ? (windowsError >= 0x80000000 ? 'hresult' : 'win32')
            : osStatus != null
            ? 'unknown'
            : null,
        nativeCode: windowsError ?? osStatus,
      );
      _transitionConnection(operationId, VpnStatus.error);
      final message = protocol.nativeOwner == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage('storage_error')
          : _openVpnPlatformErrorMessage('storage_error');
      errorMessage = message;
      // A retained kill switch replaces errorMessage with its own notice. The
      // card keeps naming the store and offers a retry that keeps WFP armed.
      deviceEnrollmentIssue = DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.unknown,
        title: 'Connexion impossible',
        message: message,
      );
      return false;
    }
  }

  /// Profile reuse and renewal bypass the registration that normally
  /// persists this device. Both require the same durable binding.
  Future<bool> _ensureStoredBinding(
    String deviceId,
    VpnProtocol protocol,
    int? operationId,
  ) async {
    if (deviceId == _deviceRegistry.unsavedDeviceId &&
        !await _saveDeviceBinding(
          deviceId,
          protocol: protocol,
          operationId: operationId,
        )) {
      return false;
    }
    return currentDeviceId == deviceId &&
        _acceptConnectionOperation(operationId);
  }

  Future<({String deviceId, List<IpFamily>? profileIpFamilies})?>
  _ensureLogicalDevice(String token, {int? operationId}) async {
    final existingId = currentDeviceId;
    if (existingId != null && existingId.isNotEmpty) {
      if (!await _ensureStoredBinding(
        existingId,
        VpnProtocol.openVpn,
        operationId,
      )) {
        return null;
      }
      return (deviceId: existingId, profileIpFamilies: null);
    }

    // The existing WireGuard registration creates the one logical device.
    // It is deliberately not connected here: OpenVPN will use its profile on
    // this exact device, preserving the global two-device limit.
    _deviceRegistry.invalidateSnapshots();
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      operationId: operationId,
    );
    if (registration == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    final configuration = registration.configuration;
    currentDeviceId = configuration.deviceId;
    if (!await _saveDeviceBinding(
      configuration.deviceId,
      protocol: VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return null;
    }
    if (!_acceptConnectionOperation(operationId)) return null;
    _confirmDeviceServer(_requestedLocation!);
    if (_stealth.version != null) {
      await _rememberActivation(publicKey, configuration);
      if (!_acceptConnectionOperation(operationId)) return null;
    }
    return (
      deviceId: configuration.deviceId,
      profileIpFamilies: registration.requestedDualStack
          ? dualStackIpFamilies
          : null,
    );
  }

  Future<void> _enrollAndConnectOpenVpn(
    String token, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _nativeConnectionFailure = null;
    // A manual switch to OpenVPN changes the WFP owner before any OpenVPN
    // control-plane request. The native swap keeps all non-FuzeVPN traffic
    // blocked while this process obtains the replacement activation profile.
    if (_preparesConnectionNetworkProtection &&
        _retainedProtectionProtocol != VpnProtocol.openVpn &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return;
    }
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'profile_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      final logicalDevice = await _ensureLogicalDevice(
        token,
        operationId: operationId,
      );
      if (logicalDevice == null) return;
      final deviceId = logicalDevice.deviceId;
      if (!_acceptConnectionOperation(operationId)) return;
      final prepared = await _openVpnActivationForConnection(
        token: token,
        deviceId: deviceId,
        ipFamilies: logicalDevice.profileIpFamilies,
        operationId: operationId,
      );
      if (prepared == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      final activation = prepared.activation;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'api_activation_received',
      );
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      notifyListeners();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_started',
      );
      if (!_acceptConnectionOperation(operationId)) return;
      _knownTunnelLocationIds.remove(VpnProtocol.openVpn);
      await _changingApiPath(_openVpn.importAndConnect(activation));
      if (!_acceptConnectionOperation(operationId)) return;
      // importAndConnect succeeds only after OpenVPN Core emitted CONNECTED,
      // installed network protection and imported the identity atomically.
      // Do not turn that confirmation into a false GUI error with an immediate
      // second IPC query while the broker is rotating its pipe instance.
      await _acceptNativeTunnel(VpnProtocol.openVpn, operationId);
      if (!_acceptConnectionOperation(operationId)) return;
      // A renewed certificate connected: its pending key is the active one.
      // A tunnel started with the current certificate after a failed renewal
      // keeps the pending CSR for the next attempt.
      if (prepared.renewed) await _forgetOpenVpnRenewalRequest();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_acknowledged',
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          !identityWasReset &&
          await _mayReplaceIdentity()) {
        if (await _recreateWireGuardIdentityForRecovery(
          operationId: operationId,
        )) {
          // A remote device removal invalidates the shared logical-device
          // identity. Remove the old OpenVPN material before creating the new
          // device and CSR, then retry the same protocol once.
          await _safe<void>(_openVpn.deleteProfile());
          await _forgetOpenVpnRenewalRequest();
          await _enrollAndConnectOpenVpn(
            token,
            identityWasReset: true,
            operationId: operationId,
          );
          return;
        }
        if (operationId != null && _connectCancelled(operationId)) return;
      }
      await _handleOpenVpnError(
        error,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'openvpn',
          error: error,
        );
        return;
      }
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'native_state_recovered',
          code: error.code,
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _rememberOpenVpnCertificateRefusal(error.code);
      _recordNativeConnectionFailure(operationId, error.code);
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'native_connect_failed',
        error: error,
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = _openVpnPlatformErrorMessage(error.code);
    } catch (error) {
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        await DiagnosticLog.record(
          area: 'openvpn',
          event: 'native_state_recovered',
          code: 'unexpected_error',
        );
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_failed',
        code: 'unexpected_error',
      );
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          (nativeConnectAttempted ? null : _serviceUnreachableNotice(error)) ??
          'Le tunnel OpenVPN n’a pas pu être démarré.';
    }
  }

  /// Returns the activation this connection imports, and whether it is a
  /// renewed one. A certificate that expires within [_openVpnRenewalWindow],
  /// has expired, was refused by the server or still has a renewal pending is
  /// renewed first, and the tunnel starts with the renewed one. Otherwise
  /// creating the profile with the active key replays the stored certificate
  /// for free, and its date decides. When a renewal that was only due fails
  /// without saying anything against the current certificate (no answer, a
  /// server error, the hourly limit, a node still applying), the tunnel
  /// starts with that certificate while it is still valid; the pending CSR
  /// stays for the next attempt.
  Future<({OpenVpnActivation activation, bool renewed})?>
  _openVpnActivationForConnection({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    String? pendingCsr;
    if (_openVpnRenewalRequestedDeviceId == deviceId) {
      pendingCsr = await _openVpn.renewCsr(
        accountId: profile!.userId,
        deviceId: deviceId,
      );
      if (!_acceptConnectionOperation(operationId)) return null;
      final marked = _openVpnRenewalCsrSha256;
      if (marked != null && marked != _csrSha256(pendingCsr)) {
        // The marked key is gone: a connection this window did not see
        // promoted it, or it was lost. Nothing is left to replay.
        await _forgetOpenVpnRenewalRequest();
        if (!_acceptConnectionOperation(operationId)) return null;
      }
    }
    var trigger = _openVpnRenewalTrigger(deviceId);
    OpenVpnActivation? current;
    // False once the server refused the active key's creation: its
    // certificate is no longer one to fall back on.
    var currentUsable = true;
    if (trigger == null) {
      try {
        current = await _currentOpenVpnActivation(
          token: token,
          deviceId: deviceId,
          ipFamilies: ipFamilies,
          operationId: operationId,
        );
        if (current == null || !_acceptConnectionOperation(operationId)) {
          return null;
        }
        trigger = _openVpnRenewalTrigger(deviceId);
        if (trigger == null) return (activation: current, renewed: false);
      } on ApiException catch (error) {
        // The server no longer recovers an expired certificate for its own
        // CSR, or keeps the profile for a key this device lost, and refuses
        // the creation: only a renewal replaces that certificate.
        if (error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'openvpn_profile_exists' ||
            !_acceptConnectionOperation(operationId)) {
          rethrow;
        }
        trigger = 'automatic';
        currentUsable = false;
      }
    }
    final operationBefore = _diagnosticOperation;
    try {
      final renewed = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        trigger: trigger,
        csrPem: pendingCsr,
        operationId: operationId,
      );
      return renewed == null ? null : (activation: renewed, renewed: true);
    } catch (error) {
      // Only a renewal that was due, not one of an expired or refused
      // certificate, and only a failure that leaves the current certificate
      // as it was.
      if (trigger != 'automatic' ||
          !currentUsable ||
          !_openVpnRenewalFailureTransient(error) ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      // Only the readiness wait answers a pending renewal with Retry-After,
      // once the server has stored the pending CSR and revoked the current
      // certificate: nothing is left to fall back on.
      final pendingStored =
          error is ApiException &&
          error.errorCode == 'openvpn_operation_pending' &&
          error.retryAfterSeconds != null;
      // Known only while the active key is the one whose certificate was
      // read in this process: a renewal that replaced the local identity
      // forgot it.
      if (pendingStored || !_openVpnCertificateKnownValid(deviceId)) rethrow;
      OpenVpnActivation? fallback = current;
      if (fallback == null) {
        // A renewal left pending by an earlier attempt was tried first:
        // creating the profile with the active key replays its certificate
        // for free while the server still holds it. If the server stored the
        // renewal meanwhile, it refuses, and the renewal's failure stands.
        try {
          fallback = await _currentOpenVpnActivation(
            token: token,
            deviceId: deviceId,
            ipFamilies: ipFamilies,
            operationId: operationId,
          );
        } catch (_) {
          fallback = null;
        }
        if (!_acceptConnectionOperation(operationId)) return null;
      }
      if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;
      // The renewal's failure is not this connection's outcome: a native
      // failure of the tunnel that follows is reported as itself.
      _diagnosticCandidate = null;
      _diagnosticOperation = operationBefore;
      return (activation: fallback, renewed: false);
    }
  }

  /// Creates the profile with the active key, which replays its stored
  /// certificate for free, and records that certificate's date.
  Future<OpenVpnActivation?> _currentOpenVpnActivation({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    final csrPem = await _openVpn.getOrCreateCsr(
      accountId: profile!.userId,
      deviceId: deviceId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(area: 'openvpn', event: 'local_identity_ready');
    final OpenVpnActivation? created;
    try {
      created = await _createReadyOpenVpnProfile(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      // The server keeps the profile for another key, for example one whose
      // renewal lost its answer: this certificate is no longer in use.
      if (error.errorCode == 'openvpn_profile_exists' &&
          _openVpnCertificate?.deviceId == deviceId) {
        _openVpnCertificate = null;
      }
      rethrow;
    }
    if (created == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    _openVpnCertificate = (deviceId: deviceId, notAfter: created.notAfter);
    return created;
  }

  /// A renewal failure that says nothing against the current certificate:
  /// no answer, a server error, the hourly limit (from the server or still
  /// running here) or a node still applying an earlier change.
  static bool _openVpnRenewalFailureTransient(Object error) {
    if (error is IOException || error is TimeoutException) return true;
    if (error is! ApiException) return false;
    final status = error.statusCode;
    return error.observedHttpStatus == null ||
        status >= HttpStatus.internalServerError ||
        status == HttpStatus.tooManyRequests ||
        (status == HttpStatus.conflict &&
            error.errorCode == 'openvpn_operation_pending');
  }

  /// Why [deviceId]'s certificate is renewed before a tunnel uses it, in the
  /// support report's vocabulary, or null when it need not be.
  String? _openVpnRenewalTrigger(String deviceId) {
    final refusal = _openVpnCertificateRefusal;
    if (refusal != null && refusal.deviceId == deviceId) {
      return refusal.trigger;
    }
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    if (notAfter != null && !notAfter.isAfter(_now())) {
      return 'certificate_expired';
    }
    if ((notAfter != null &&
            !notAfter.isAfter(_now().add(_openVpnRenewalWindow))) ||
        _openVpnRenewalRequestedDeviceId == deviceId) {
      return 'automatic';
    }
    return null;
  }

  /// The certificate the broker would replay must be renewed first, which
  /// only the control plane can do.
  bool get _openVpnRenewalDueForReconnect {
    final deviceId = currentDeviceId;
    return profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) != null;
  }

  /// The automatic attempt [operationId] put a renewal first, and it failed
  /// without a native refusal nor an answer that only the user can settle,
  /// for example because the API is unreachable. The renewal was only due:
  /// the certificate the native layer keeps is still valid.
  bool _openVpnCertificateStillResumes(int operationId) {
    final deviceId = currentDeviceId;
    final issue = deviceEnrollmentIssue?.kind;
    return _acceptConnectionOperation(operationId) &&
        vpnStatus != VpnStatus.connected &&
        _automaticReconnectIntent == VpnProtocol.openVpn &&
        _nativeConnectionFailure == null &&
        !isLocationMigrationActive &&
        _migration.reconnectProtocol == null &&
        // The server stored the renewal: it revoked this certificate.
        issue != DeviceEnrollmentIssueKind.openVpnOperationPending &&
        !_reconnectNeedsUser.contains(issue) &&
        profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) == 'automatic' &&
        _openVpnCertificateKnownValid(deviceId);
  }

  /// Resumes the tunnel with the certificate the native layer keeps. The
  /// renewal stays due: the next connection or attempt puts it first again.
  Future<void> _resumeOpenVpnBeforeRenewal(int operationId) async {
    if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
    final failure = errorMessage;
    final issue = deviceEnrollmentIssue;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    if (!await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        ) ||
        !_transitionConnection(operationId, VpnStatus.connecting)) {
      return;
    }
    notifyListeners();
    final resumed = await _changingApiPath(_openVpn.reconnect());
    if (!_acceptConnectionOperation(operationId)) return;
    if (resumed) {
      await _acceptNativeTunnel(VpnProtocol.openVpn, operationId, replay: true);
    } else {
      // Nothing to resume from: the renewal's failure stands.
      errorMessage = failure;
      deviceEnrollmentIssue = issue;
    }
  }

  DateTime? _knownOpenVpnNotAfter(String? deviceId) {
    final certificate = _openVpnCertificate;
    return certificate != null && certificate.deviceId == deviceId
        ? certificate.notAfter
        : null;
  }

  bool _openVpnCertificateKnownValid(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;

  // Whole days of validity left: the only certificate detail ever traced.
  int? _validityDays(DateTime? notAfter) {
    if (notAfter == null) return null;
    final remaining = notAfter.difference(_now());
    return remaining.isNegative ? 0 : remaining.inDays;
  }

  static String _csrSha256(String csrPem) =>
      sha256.convert(utf8.encode(csrPem)).toString();

  /// A server that refused this device's certificate makes the next attempt
  /// renew it instead of using it again.
  void _rememberOpenVpnCertificateRefusal(String code) {
    final trigger = _openVpnCertificateRefusals[code];
    final deviceId = currentDeviceId;
    if (trigger != null && deviceId != null) {
      _openVpnCertificateRefusal = (deviceId: deviceId, trigger: trigger);
    }
  }

  /// The local identity is gone: nothing known of its certificate applies.
  void _forgetOpenVpnCertificate() {
    _openVpnCertificate = null;
    _openVpnCertificateRefusal = null;
    _openVpnProfileRefusal = null;
  }

  Future<void> _loadOpenVpnRenewalRequest() async {
    final stored = await _safe(_store.openVpnRenewalDeviceId());
    if (_disposed || stored == null) return;
    final deviceId = currentDeviceId;
    if (deviceId != null && deviceId != stored) {
      unawaited(_safe<void>(_store.clearOpenVpnRenewalDeviceId()));
      return;
    }
    final csrSha256 = await _safe(_store.openVpnRenewalCsrSha256());
    if (_disposed ||
        _openVpnRenewalRequestedDeviceId != null ||
        (currentDeviceId != null && currentDeviceId != stored)) {
      return;
    }
    _openVpnRenewalRequestedDeviceId = stored;
    _openVpnRenewalCsrSha256 = csrSha256;
  }

  // A failed write keeps the marker in memory, which still covers this run.
  Future<void> _rememberOpenVpnRenewalRequest(
    String deviceId,
    String csrSha256,
  ) async {
    _openVpnRenewalRequestedDeviceId = deviceId;
    _openVpnRenewalCsrSha256 = csrSha256;
    await _safe<void>(
      _store.saveOpenVpnRenewalDeviceId(deviceId, csrSha256: csrSha256),
    );
  }

  Future<void> _forgetOpenVpnRenewalRequest() async {
    if (_openVpnRenewalRequestedDeviceId == null) return;
    _openVpnRenewalRequestedDeviceId = null;
    _openVpnRenewalCsrSha256 = null;
    await _safe<void>(_store.clearOpenVpnRenewalDeviceId());
  }

  /// Requests a certificate for the pending key ([csrPem] when already read).
  /// The native layer promotes that key only once a tunnel using the
  /// certificate reports CONNECTED; until then a repeated request sends the
  /// same pending CSR, which the server answers for free. The marker is
  /// persisted before the request. When the server answers that the
  /// certificate it issued for that key has expired, the local identity is
  /// replaced and a single renewal with a new key follows. [trigger] is set
  /// for automatic renewals only. Failures are rethrown, with the marker and
  /// the active identity kept for the next attempt.
  Future<OpenVpnActivation?> _requestOpenVpnRenewal({
    required String token,
    required String deviceId,
    String? trigger,
    String? csrPem,
    int? operationId,
  }) async {
    final previousOperation = _diagnosticOperation;
    _diagnosticOperation = 'renew';
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'started',
      code: trigger,
      stage: 'certificate_renewal',
      count: _validityDays(notAfter),
    );
    try {
      for (var attempt = 1; ; attempt++) {
        final pendingCsr =
            csrPem ??
            await _openVpn.renewCsr(
              accountId: profile!.userId,
              deviceId: deviceId,
            );
        csrPem = null;
        if (!_acceptConnectionOperation(operationId)) return null;
        // Recorded before the request: the server may issue the certificate,
        // and revoke the previous one, without its answer ever arriving.
        await _rememberOpenVpnRenewalRequest(deviceId, _csrSha256(pendingCsr));
        if (!_acceptConnectionOperation(operationId)) return null;
        try {
          final renewed = await _openVpnProfileWithPendingRetries(
            token: token,
            deviceId: deviceId,
            csrPem: pendingCsr,
            renew: true,
            operationId: operationId,
          );
          if (renewed == null || !_acceptConnectionOperation(operationId)) {
            return null;
          }
          _openVpnCertificate = (
            deviceId: deviceId,
            notAfter: renewed.notAfter,
          );
          _openVpnCertificateRefusal = null;
          _diagnosticOperation = previousOperation;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'completed',
            code: trigger,
            stage: 'certificate_renewal',
            count: _validityDays(renewed.notAfter),
          );
          return renewed;
        } on ApiException catch (error) {
          if (attempt > 1 ||
              error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_renewal_expired' ||
              !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          await DiagnosticLog.recordFailure(
            area: 'openvpn',
            event: 'attempt_failed',
            error: error,
            stage: 'certificate_renewal',
            attempt: attempt,
          );
          // The certificate issued for this pending key expired before any
          // tunnel used it, and the server only signs it again: both local
          // keys are discarded so that a new one obtains a certificate.
          await _openVpn.deleteProfile();
          _forgetOpenVpnCertificate();
          await _forgetOpenVpnRenewalRequest();
          if (!_acceptConnectionOperation(operationId)) return null;
        }
      }
    } on ApiException catch (error) {
      if (_acceptConnectionOperation(operationId)) {
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'certificate_renewal_failed',
          error: error,
          stage: 'certificate_renewal',
          count: _validityDays(notAfter),
        );
        _diagnosticCandidate = _apiFailureDiagnostic(
          error,
          operation: 'renew',
          stage: 'certificate_renewal',
        );
        if (error.observedHttpStatus == HttpStatus.notFound) {
          // No profile is left to renew: the next attempt creates one.
          await _forgetOpenVpnRenewalRequest();
          _forgetOpenVpnCertificate();
        }
      }
      rethrow;
    }
  }

  /// The target OpenVPN agent polls periodically. If the API has committed the
  /// profile but has not received the target acknowledgement yet, retry the
  /// exact same CSR a bounded number of times. This is idempotent and never
  /// regenerates or exposes the native private key.
  Future<OpenVpnActivation?> _createReadyOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    try {
      return await _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      if (ipFamilies == null ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable') {
        rethrow;
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'ipv6_profile_fallback',
        code: 'ipv6_unavailable',
      );
      return _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        operationId: operationId,
      );
    }
  }

  /// Creates the profile, or with [renew] renews its certificate. A server
  /// that answered 429 with Retry-After is sent neither before that instant:
  /// the attempt fails at once with the same answer.
  Future<OpenVpnActivation?> _openVpnProfileWithPendingRetries({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    bool renew = false,
    int? operationId,
  }) async {
    // The server holds each request for several seconds while it waits for
    // the agent, so the bound is elapsed time rather than an attempt count.
    // The attempt cap still ends the wait if the injected clock stands still.
    const pendingBudget = Duration(seconds: 45);
    const maxAttempts = 6;
    final started = _retryElapsed();
    var progressShown = false;
    try {
      for (var attempt = 1; ; attempt++) {
        if (!_acceptConnectionOperation(operationId)) return null;
        final elapsed = _retryElapsed();
        _openVpnRequestsBlocked.removeWhere((_, until) => until <= elapsed);
        _openVpnPendingUntil.removeWhere((_, until) => until <= elapsed);
        final blocked = _openVpnRequestsBlocked[deviceId];
        final pending = _openVpnPendingUntil[deviceId];
        // Creating the profile of a certificate known to be valid replays it,
        // which the server never counts or limits. Such a replay can itself
        // receive a pending response, independent of the renewal quota.
        final limited = blocked != null &&
            (renew || !_openVpnCertificateKnownValid(deviceId));
        if (limited || pending != null) {
          final until = limited ? blocked : pending!;
          throw ApiException(
            statusCode: limited
                ? HttpStatus.tooManyRequests
                : HttpStatus.conflict,
            errorCode: limited ? 'rate_limited' : 'openvpn_operation_pending',
            retryAfterSeconds:
                ((until - elapsed).inMicroseconds / 1000000).ceil(),
          );
        }
        try {
          return await (renew
              ? _api.renewOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                )
              : _api.createOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                  ipFamilies: ipFamilies,
                ));
        } on ApiException catch (error) {
          final retryAfter = error.retryAfterSeconds;
          if (error.statusCode == HttpStatus.tooManyRequests &&
              retryAfter != null) {
            _openVpnRequestsBlocked[deviceId] =
                _retryElapsed() + Duration(seconds: retryAfter);
          }
          if (error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_operation_pending' ||
              // A request is pending for free only in the readiness wait,
              // which always sends Retry-After, or (a creation with
              // ip_families) in the IPv6 configuration before the server
              // counts it. Otherwise another operation of this device refused
              // it after the server counted it, and would count it again.
              (retryAfter == null && (renew || ipFamilies == null))) {
            rethrow;
          }
          final cap = PlatformFeatures.openVpnPendingRetryCapSeconds;
          final requested = retryAfter ?? 3;
          final delay = Duration(
            seconds: cap == null ? requested : requested.clamp(0, cap),
          );
          final now = _retryElapsed();
          if (cap == null && retryAfter != null && retryAfter > 0) {
            _openVpnPendingUntil[deviceId] = now + delay;
          }
          if (!_acceptConnectionOperation(operationId)) return null;
          final spent = now - started;
          final elapsedMs = spent.inMilliseconds;
          if (attempt >= maxAttempts || spent + delay > pendingBudget) {
            await DiagnosticLog.record(
              area: 'openvpn',
              event: 'profile_pending_exhausted',
              attempt: attempt,
              durationMs: elapsedMs,
            );
            rethrow;
          }
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'profile_pending_wait',
            attempt: attempt,
            // The server's hint itself, absent without Retry-After. The
            // applied delay follows from consecutive wait timestamps.
            count: error.retryAfterSeconds,
            durationMs: elapsedMs,
          );
          if (killSwitchEnabled &&
              _retainedProtectionProtocol == VpnProtocol.openVpn) {
            // A long wait may outlive this generation's standby. Confirm it
            // on each pending reply before telling the user traffic is blocked.
            if (PlatformFeatures.sharedVpnConfiguration) {
              await _nativeProtectionActive(VpnProtocol.openVpn);
              if (!_acceptConnectionOperation(operationId)) return null;
            }
            final blocked =
                !PlatformFeatures.sharedVpnConfiguration ||
                (_retainedProtectionBlocksTraffic &&
                    _nativeProtectionStates[VpnProtocol.openVpn]?.phase ==
                        'prepared');
            if (blocked != progressShown) {
              progressShown = blocked;
              if (blocked) {
                errorMessage = _openVpnPreparationProgressMessage;
              } else if (errorMessage == _openVpnPreparationProgressMessage) {
                errorMessage = null;
              }
              notifyListeners();
            }
          }
          await _pauseWhile(
            () => _acceptConnectionOperation(operationId),
            delay,
          );
        }
      }
    } finally {
      // The activation, the failure or the restored kill switch states the
      // outcome. No other command can own this notice while this one runs,
      // and an interruption (an explicit stop, a sign-out, an expiry) must
      // not leave it behind.
      if (progressShown && errorMessage == _openVpnPreparationProgressMessage) {
        errorMessage = null;
      }
    }
  }

  Future<void> renewOpenVpnProfile() {
    final wasConnected = vpnStatus == VpnStatus.connected;
    return _runConnectionCommand(
      _renewOpenVpnProfile,
      initialState: wasConnected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _renewOpenVpnProfile(int operationId) async {
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId)) return;
    _diagnosticOperation = 'renew';
    final deviceId = currentDeviceId;
    if (token == null || profile == null || deviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    if (!await _ensureStoredBinding(
      deviceId,
      VpnProtocol.openVpn,
      operationId,
    )) {
      return;
    }
    var nativeConnectAttempted = false;
    try {
      if (!await _suspendForOpenVpnRenewal(operationId)) return;
      final activation = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        operationId: operationId,
      );
      if (activation == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _knownTunnelLocationIds.remove(VpnProtocol.openVpn);
      await _changingApiPath(_openVpn.importAndConnect(activation));
      if (!_acceptConnectionOperation(operationId)) return;
      await _acceptNativeTunnel(VpnProtocol.openVpn, operationId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _forgetOpenVpnRenewalRequest();
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleOpenVpnError(error, operationId: operationId);
    } on PlatformException catch (error) {
      if (error.code == connectionCancelledCode) {
        // The finally block below shows a retained kill switch calmly.
        await _settleCancelledConnect(
          operationId,
          area: 'openvpn',
          error: error,
        );
        return;
      }
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
      );
      if (nativeConnectAttempted) {
        // The certificate is renewed: only its connection failed.
        _rememberOpenVpnCertificateRefusal(error.code);
        _recordNativeConnectionFailure(operationId, error.code);
        errorMessage = _openVpnPlatformErrorMessage(error.code);
      } else {
        errorMessage = _openVpnRenewalFailureMessage(error.code);
      }
    } catch (_) {
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        code: 'unexpected_error',
      );
      errorMessage = nativeConnectAttempted
          ? 'Le tunnel OpenVPN n’a pas pu être démarré.'
          : _openVpnRenewalFailureMessage(null);
    } finally {
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: nativeConnectAttempted
              ? null
              : _openVpnRenewalKillSwitchMessage,
        );
      }
      notifyListeners();
    }
  }

  static const _openVpnRenewalKillSwitchMessage =
      'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.';

  String _openVpnRenewalFailureMessage(String? code) => switch (code) {
    'runtime_owned_by_another_user' => runtimeOwnedByAnotherUserMessage,
    'openvpn_signer_unavailable' =>
      'Le composant OpenVPN sécurisé n’est pas disponible.',
    _ => 'Le profil OpenVPN n’a pas pu être renouvelé.',
  };

  /// A renewal is another connection attempt: arm the OpenVPN-owned policy
  /// before stopping an existing tunnel or contacting the control plane.
  /// When OpenVPN already owns WFP, suspend its runtime without releasing
  /// the freshly prepared filters. A WireGuard stop cannot release them
  /// after the atomic owner transfer to OpenVPN.
  Future<bool> _suspendForOpenVpnRenewal(int operationId) async {
    final active = activeProtocol;
    if (PlatformFeatures.protocolsShareSession &&
        active != null &&
        active != VpnProtocol.openVpn) {
      if (!await _suspendForLocationChange(active, operationId: operationId)) {
        if (_acceptConnectionOperation(operationId) &&
            vpnStatus == VpnStatus.connected) {
          errorMessage = _openVpnRenewalFailureMessage(null);
        }
        return false;
      }
      if (!_transitionConnection(operationId, VpnStatus.preparing)) {
        return false;
      }
    }
    final protocolToStop = activeProtocol ?? _retainedProtectionProtocol;
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.openVpn,
      operationId: operationId,
    )) {
      return false;
    }
    if (_preparesConnectionNetworkProtection) {
      if (protocolToStop?.nativeOwner == VpnProtocol.wireGuard) {
        // Where both share a session, its standby has just changed owner.
        if (!PlatformFeatures.protocolsShareSession) {
          await _disconnectProtocol(protocolToStop!);
        }
      } else if (protocolToStop == VpnProtocol.openVpn) {
        await _changingApiPath(_openVpn.suspendForMigration());
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return _transitionConnection(operationId, VpnStatus.preparing);
  }

  /// Renewal is offered under the same conditions as a retry, except that a
  /// connected tunnel is acceptable: the renewal suspends it under its kill
  /// switch before connecting with the new certificate.
  bool get canRenewOpenVpnProfile =>
      profile != null &&
      currentDeviceId != null &&
      !isConnectionBusy &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      !runtimeOwnedByAnotherUser &&
      !isLocationMigrationActive &&
      (_retainedProtectionProtocol == null || _retainedKillSwitchVerified);

  /// Answers a revoked OpenVPN profile, which the server refuses to renew:
  /// the local identity (active and pending keys) is deleted and a new one
  /// enrolls through a normal connection, as after a device identity
  /// revocation.
  Future<void> replaceRevokedOpenVpnProfile() {
    if (!canRenewOpenVpnProfile) return Future<void>.value();
    return _runConnectionCommand(
      _replaceRevokedOpenVpnProfile,
      initialState: vpnStatus == VpnStatus.connected
          ? VpnStatus.disconnecting
          : VpnStatus.preparing,
      userConnect: true,
    );
  }

  Future<void> _replaceRevokedOpenVpnProfile(int operationId) async {
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null || currentDeviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      notifyListeners();
      return;
    }
    try {
      if (activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _openVpn.deleteProfile();
    } catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
        stage: 'certificate_renewal',
      );
      errorMessage = _openVpnRenewalFailureMessage(
        error is PlatformException ? error.code : null,
      );
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _openVpnRenewalKillSwitchMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _forgetOpenVpnRenewalRequest();
    _forgetOpenVpnCertificate();
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // As after a retry: never leave an idle state over blocked traffic.
    if (_acceptConnectionOperation(operationId) &&
        activeProtocol == null &&
        (vpnStatus == VpnStatus.disconnected ||
            vpnStatus == VpnStatus.preparing) &&
        _retainedProtectionProtocol != null) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }

  bool _markNativeConnected(
    VpnProtocol protocol, {
    int? operationId,
    bool cached = false,
    bool localReplay = false,
  }) {
    if (!_transitionConnection(operationId, VpnStatus.connected)) return false;
    _openVpnProfileRefusal = null;
    _runtimeInteractionStarted = true;
    _clearRuntimeVerification();
    _disconnectUnconfirmed = false;
    // A tunnel is up: a runtime holds it.
    _runtimeAbsentObserved = false;
    activeProtocol = protocol;
    _retainedProtectionProtocol = null;
    // A replay we requested resumes the saved destination. A tunnel found
    // already up during that attempt must prove it is still the known one.
    final shared = PlatformFeatures.sharedVpnConfiguration;
    final replaced =
        shared &&
        cached &&
        !localReplay &&
        _replacesKnownTunnel(_observedPlanGeneration);
    if (replaced) _forgetTunnelDetails();
    if (!cached) {
      if (_requestedLocation != null) {
        _knownTunnelLocationIds[protocol] = _requestedLocation!.id;
      }
      _forgetAnotherAccountsVpn();
    }
    // Its next stop saves the kill switch off again.
    _killSwitchReleaseRefused = false;
    tunnelLocationId = _knownLocationOf(protocol);
    if (shared && !usesAnotherAccountsVpn) {
      if (!cached || localReplay) {
        _knownTunnel = _displayedTunnel;
      } else {
        _knownTunnel ??= _displayedTunnel;
      }
    }
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    _tunnelHealthUnconfirmed = false;
    _nativeResumeUnanswered = false;
    _connectivityCycleRestarts = 0;
    connectedAt = usesAnotherAccountsVpn || replaced ? null : _now();
    _tunnelUsedAt = connectedAt;
    _preferences.recordRecent(tunnelLocationId);
    _restoreSplitTunnelNotice(protocol, fresh: !cached);
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _dismissEndedLocationChange();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    return true;
  }

  String _wireGuardPlatformErrorMessage(String code) =>
      wireGuardPlatformErrorMessage(code);

  /// macOS can replace the tunnel without updating this window's last
  /// connect reply. Use the reply only for the fresh connect itself when
  /// its first status is missing. Later observations need their own proof.
  /// On Windows a resume repeats the configuration held by the bridge.
  void _restoreSplitTunnelNotice(VpnProtocol protocol, {bool fresh = false}) {
    final status = _nativeProtectionStates[protocol.nativeOwner];
    final useSnapshot =
        PlatformFeatures.networkExtension && (status != null || !fresh);
    final unrouted = useSnapshot
        ? status?.phase == 'tunnel' && status!.splitTunnelRangesUnrouted
        : switch (protocol) {
            VpnProtocol.amneziaWg => false,
            VpnProtocol.openVpn =>
              _openVpn.unroutedSplitTunnelRanges.isNotEmpty,
            _ => _wireguard.unroutedSplitTunnelRanges.isNotEmpty,
          };
    _splitTunnelNotice = unrouted ? splitTunnelRangesUnroutedMessage : null;
  }

  bool _differentWireGuardBackend(VpnProtocol protocol) {
    if (protocol.nativeOwner != VpnProtocol.wireGuard) return false;
    final observed = _observedWireGuardBackend();
    return observed != null && observed != protocol;
  }

  String _openVpnPlatformErrorMessage(String code) =>
      openVpnPlatformErrorMessage(code);

  bool _markNativeDisconnected({int? operationId}) {
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    _clearRuntimeVerification();
    _stoppedTunnel = null;
    _runtimeInteractionStarted = false;
    activeProtocol = null;
    _retainedProtectionProtocol = null;
    // Nothing is retained: whether a runtime exists no longer matters, and
    // the next protection status says it again.
    _runtimeAbsentObserved = false;
    _disconnectUnconfirmed = false;
    _tunnelHealthUnconfirmed = false;
    _consecutiveDisconnectedChecks = 0;
    _consecutiveHealthFailures = 0;
    tunnelLocationId = null;
    connectedAt = null;
    _splitTunnelNotice = null;
    errorMessage = null;
    deviceEnrollmentIssue = null;
    _forgetAnotherAccountsVpn();
    return true;
  }

  /// macOS: the session read before was replaced by this window's own
  /// connection, or ended.
  void _forgetAnotherAccountsVpn() {
    if (!PlatformFeatures.sharedVpnConfiguration) return;
    _nativeProtectionStates.removeWhere(
      (_, status) => status?.ownedByAnotherUser ?? false,
    );
  }

  /// A privileged tunnel command may complete after its IPC response is lost.
  /// The native broker publishes one non-sensitive status bit per protocol, so
  /// recover that confirmed state instead of displaying a false failure.
  Future<bool> _recoverNativeConnection(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      if (!_acceptConnectionOperation(operationId)) return false;
      try {
        final connected = await _isTunnelStillConnected(protocol);
        if (connected) {
          final recovered = await _acceptNativeTunnel(
            protocol,
            operationId,
            observedHealthy: true,
          );
          // A replacement in the other family was already adopted while
          // checking the old engine. Do not overwrite it with its error.
          return recovered != null ||
              (_acceptConnectionOperation(operationId) &&
                  vpnStatus == VpnStatus.connected);
        }
      } catch (_) {
        // The broker can be rotating its pipe/status handles. Retry briefly.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<bool> _recoverNativeDisconnection(VpnProtocol protocol) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      try {
        final connected = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isConnected()
            : await _openVpn.isConnected();
        final protectionActive = protocol.nativeOwner == VpnProtocol.wireGuard
            ? await _wireguard.isNetworkProtectionActive()
            : await _openVpn.isNetworkProtectionActive();
        if (!connected && !protectionActive) {
          if (_retainedProtectionProtocol?.nativeOwner ==
              protocol.nativeOwner) {
            _retainedProtectionProtocol = null;
          }
          return true;
        }
      } catch (_) {
        // The status event can be recreated while the broker is stopping.
      }
      if (attempt < 7) {
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
    }
    return false;
  }

  Future<void> _handleOpenVpnError(
    ApiException error, {
    bool identityWasReset = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    errorMessage = null;
    switch (error.errorCode) {
      case 'openvpn_profile_exists':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileExists,
          'Un profil OpenVPN existe déjà pour cet appareil.',
        );
        return;
      case 'openvpn_profile_revoked':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnProfileRevoked,
          'Le profil OpenVPN a été révoqué. Renouvelez-le pour continuer.',
        );
        return;
      case 'openvpn_operation_pending':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnOperationPending,
          'La création du profil OpenVPN est en cours. Réessayez dans quelques instants.',
        );
        return;
      case 'openvpn_signer_unavailable':
        _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          'Le service OpenVPN est momentanément indisponible. Réessayez plus tard.',
        );
        return;
      case 'node_unavailable':
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
        return;
      default:
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: identityWasReset,
          operationId: operationId,
        );
        return;
    }
  }

  void _setOpenVpnIssue(DeviceEnrollmentIssueKind kind, String message) {
    deviceEnrollmentIssue = DeviceEnrollmentIssue(
      kind: kind,
      title: 'OpenVPN indisponible',
      message: message,
    );
  }

  void _setSubscriptionRequiredIssue() {
    deviceEnrollmentIssue = const DeviceEnrollmentIssue(
      kind: DeviceEnrollmentIssueKind.subscriptionRequired,
      title: 'Abonnement requis',
      message: 'Le service demande un abonnement pour autoriser cette connexion VPN. Consultez « Mon compte » pour vérifier l’état de votre abonnement.',
    );
  }

  /// Shows why the service refuses this account a VPN, when [error] says so:
  /// only the user can settle it.
  bool _showAccountRefusal(ApiException error) {
    switch (error.errorCode) {
      case 'subscription_required' when _isSubscriptionRefusal(error):
        // This refusal supersedes any earlier panel read, including a
        // preflight shared with the panel. Keep cached billing for this
        // account, but only a new read may confirm access again.
        _invalidateSubscriptionRequest();
        subscriptionErrorMessage = 'Abonnement requis';
        _setSubscriptionRequiredIssue();
        return true;
      case 'email_verification_required':
        verificationEmailNotice = null;
        verificationEmailRetryAfterSeconds = null;
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
          title: 'Adresse e-mail à confirmer',
          message: 'Confirmez votre adresse e-mail avant d’ajouter cet appareil VPN.',
        );
        return true;
    }
    return false;
  }

  void _clearResolvedSubscriptionIssue(Subscription loaded) {
    if (loaded.status == SubscriptionStatus.unknown ||
        !loaded.hasAccess ||
        deviceEnrollmentIssue?.kind !=
            DeviceEnrollmentIssueKind.subscriptionRequired) {
      return;
    }
    deviceEnrollmentIssue = null;
    if (_diagnosticCandidate?.code == 'subscription_required') {
      _diagnosticCandidate = null;
    }
    if (vpnStatus == VpnStatus.error &&
        errorMessage == null &&
        !requiresExplicitDisconnect &&
        !isConnectionBusy) {
      _transitionConnection(null, VpnStatus.disconnected);
    }
  }

  Future<void> _handleDeviceEnrollmentError(
    ApiException error, {
    required bool identityWasReset,
    bool attachingWireGuardProfile = false,
    int? operationId,
  }) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _diagnosticCandidate = _apiFailureDiagnostic(
      error,
      operation: _diagnosticOperation,
      stage: _diagnosticOperation == 'renew'
          ? 'certificate_renewal'
          : 'enrollment',
    );
    errorMessage = null;
    final localMessage = _localApiFailureMessage(error);
    if (localMessage != null) {
      deviceEnrollmentIssue = null;
      errorMessage = localMessage;
      return;
    }
    if (!_mayEnrollDevice &&
        (error.errorCode == 'device_identity_revoked' ||
            error.observedHttpStatus == HttpStatus.notFound)) {
      // Its removal was noticed during this automatic attempt.
      _cancelAutomaticReconnect();
      deviceEnrollmentIssue = _deviceRemovedIssue;
      return;
    }
    if (attachingWireGuardProfile) {
      final message = switch (error.errorCode) {
        'wireguard_profile_exists' => 'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
        'device_location_locked' || 'location_migration_pending' => 'Le changement de serveur est en cours. Réessayez dans quelques instants.',
        'manual_configuration_managed' =>
          'Cet appareil est géré par une configuration manuelle.',
        'device_identity_revoked' => _wireGuardPlatformErrorMessage(
          'key_unavailable',
        ),
        'not_found' || 'device_limit' =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ when error.observedHttpStatus == HttpStatus.notFound =>
          'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
        _ => null,
      };
      if (message != null) {
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: message,
        );
        return;
      }
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      deviceEnrollmentIssue = capacityIssue;
      // Renewal addresses the existing device, not a newly selected destination.
      final rejectedLocation = _diagnosticOperation == 'renew'
          ? realDeviceLocation ?? _deviceRegistry.current?.location
          : _requestedLocation;
      await _refreshAfterCapacityRejection(capacityIssue, rejectedLocation);
      return;
    }
    if (error.isUnauthorized) {
      await _expireLocalSession(resumeConnection: _connectionRequestedByUser);
      deviceEnrollmentIssue = const DeviceEnrollmentIssue(
        kind: DeviceEnrollmentIssueKind.sessionExpired,
        title: 'Session expirée',
        message: 'Votre session a expiré. Connectez-vous de nouveau.',
      );
      return;
    }
    if (_showAccountRefusal(error)) return;
    switch (error.errorCode) {
      case 'device_limit':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceLimit,
          title: 'Retirez un appareil existant',
          message: 'Retirez un appareil existant, puis réessayez la connexion VPN.',
        );
        // A refresh can already confirm a place freed by another client.
        await refreshDevices();
        return;
      case 'device_exists':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.deviceExists,
          title: 'Identité VPN déjà utilisée',
          message: 'L’identité VPN de ce PC est déjà liée à un autre compte.',
        );
        return;
      case 'device_identity_revoked':
        // Every automatic attempt would get the same answer.
        if (!_connectionRequestedByUser) _cancelAutomaticReconnect();
        deviceEnrollmentIssue = identityWasReset
            ? const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.unknown,
                title: 'Connexion impossible',
                message: 'La nouvelle identité VPN n’a pas pu être inscrite. Réessayez plus tard.',
              )
            : const DeviceEnrollmentIssue(
                kind: DeviceEnrollmentIssueKind.deviceIdentityRevoked,
                title: 'Identité VPN à renouveler',
                message: 'Cette identité VPN a été retirée. Créez-en une nouvelle pour continuer.',
              );
        return;
      case 'device_location_locked':
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.unknown,
          title: 'Connexion impossible',
          message: 'Cet appareil est encore lié à son serveur précédent. Connectez-vous une fois à ce serveur, ou retirez cet appareil dans « Appareils », puis réessayez.',
        );
        return;
      case 'node_unavailable':
        _refreshLocationsInBackground();
        deviceEnrollmentIssue = const DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.nodeUnavailable,
          title: 'Emplacement indisponible',
          message: 'Cet emplacement est momentanément indisponible. Choisissez un autre emplacement ou réessayez plus tard.',
        );
        return;
      case 'rate_limited':
        final retryMessage = error.retryAfterSeconds == null
            ? 'Réessayez dans quelques instants.'
            : 'Réessayez dans ${error.retryAfterSeconds} secondes.';
        deviceEnrollmentIssue = DeviceEnrollmentIssue(
          kind: DeviceEnrollmentIssueKind.rateLimited,
          title: 'Trop de tentatives',
          message: retryMessage,
          retryAfterSeconds: error.retryAfterSeconds,
        );
        return;
      default:
        if (_locationMayBeGone.contains(error.statusCode)) {
          _refreshLocationsInBackground();
        }
        deviceEnrollmentIssue = _connectionFailedIssue;
        return;
    }
  }

  bool isCurrentDevice(VpnDevice device) => device.deviceId == currentDeviceId;

  /// Removes [device] from the account. Requests are single-flight per
  /// device: a second request for the device being removed joins the first,
  /// and a request for another device runs once the first has ended, with
  /// its own result. A result is never the one of another device.
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) =>
      _revokeDeviceById(device.deviceId);

  static const _deviceStorageError =
      'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
  static const _localCleanupWarningMessage =
      'L’accès VPN a été retiré, mais le nettoyage local n’a pas pu être terminé.';

  /// "Sign out and forget this device": removes this PC from the account on
  /// the server, erases its local VPN identity, then closes the session.
  /// Account sign-out alone keeps both, so that the same account finds the
  /// same device again. On macOS, the identities that other accounts left
  /// here ([PlatformFeatures.identityPerAccount]) stay.
  ///
  /// A refusal or an unreachable service leaves the device in place and
  /// returns [DeviceForgetResult.failed]. A session refused by the service
  /// also ends, so signing in again is necessary before retrying. Without
  /// a known server binding, only the local identity can be erased
  /// ([DeviceForgetResult.forgottenLocallyOnly]); the device then stays
  /// listed on the account until it is removed from another device.
  Future<DeviceForgetResult> signOutAndForgetDevice() {
    final running = _forgetDeviceCommand;
    if (running != null) return running;
    if (_disposed) return Future.value(DeviceForgetResult.failed);
    final completion = Completer<DeviceForgetResult>();
    _joinSharedStop(_StopReason.forget);
    _forgetDeviceCommand = completion.future;
    notifyListeners();
    completion.complete(
      _signOutAndForgetDevice().whenComplete(() {
        _forgetDeviceCommand = null;
        _leaveSharedStop();
        if (!_disposed) notifyListeners();
      }),
    );
    return completion.future;
  }

  // Forget owns the decision to sign out after the removal has completed.
  // A second command must not invalidate that removal's session mid-request.
  Future<void> signOut() =>
      _forgetDeviceCommand?.then<void>((_) {}) ?? _signOut();

  /// A replacement can still have a silent peer. Discard the cached server
  /// before any later health check can attach it to the new tunnel.
  void _forgetReplacedTunnelDetails(TrafficSampleKey? beforeStop) {
    if (beforeStop == null || !PlatformFeatures.sharedVpnConfiguration) return;
    final owner = beforeStop.protocol?.nativeOwner;
    final status = _nativeProtectionStates[owner];
    final before = beforeStop.generation ?? _stoppedTunnel?.generation;
    final after = status?.sessionGeneration;
    // A presence-only reply withdraws routing confirmation. Keep enough
    // history to compare the next detailed read with the click.
    if (before != null &&
        _nativeProtectionPresence[owner] == true &&
        (after == null || _sameActivation(before, after))) {
      return;
    }
    _forgetTunnelDetails();
  }

  void _forgetTunnelDetails() {
    _knownTunnel = null;
    _knownTunnelLocationIds.clear();
    tunnelLocationId = null;
    connectedAt = null;
  }

  Future<void> _restoreNetworkStateAfterFailedDisconnect(
    VpnProtocol? assumedProtocol, {
    int? operationId,
    int? expectedSessionEpoch,
    int? expectedGeneration,
    TrafficSampleKey? beforeStop,
    bool restoringStartupState = false,
  }) async {
    final generation = expectedGeneration ?? _connectionStateMachine.generation;
    bool superseded() =>
        !_isCurrentConnectionGeneration(generation) ||
        !_acceptConnectionOperation(operationId) ||
        (expectedSessionEpoch != null && expectedSessionEpoch != _session.epoch);
    if (superseded()) return;
    final states = await Future.wait([
      _readNativeState<bool>(
        _wireguard.isConnected(),
        traceStage: 'recovery_wireguard_connected',
      ),
      _readNativeState<bool>(
        _openVpn.isConnected(),
        traceStage: 'recovery_openvpn_connected',
      ),
      _nativeProtectionActive(
        VpnProtocol.wireGuard,
        tracePrefix: 'recovery_wireguard_protection',
      ),
      _nativeProtectionActive(
        VpnProtocol.openVpn,
        tracePrefix: 'recovery_openvpn_protection',
      ),
    ]);
    if (superseded()) return;
    final duplicate = states[0] == true && states[1] == true;
    final sharedSwitch =
        PlatformFeatures.protocolsShareSession &&
        (duplicate || (states[2] == true && states[3] == true));
    final wireGuardBackend = states[0] == true || states[2] == true
        ? _observedWireGuardBackend() ?? await _wireGuardBackend()
        : null;
    if (superseded()) return;
    // The parallel protection reads can straddle the same switch. Resolve
    // the owner after both engine observations before publishing a tunnel.
    final protectionOwner = sharedSwitch
        ? await _networkProtectionOwner()
        : states[2] == true
        ? wireGuardBackend
        : states[3] == true
        ? VpnProtocol.openVpn
        : null;
    if (superseded()) return;
    final observed = states[0] == true
        ? wireGuardBackend
        : states[1] == true
        ? VpnProtocol.openVpn
        : null;
    // These engine checks ran in parallel with the snapshots. A replacement
    // on the same channel may already own the new routes but still be silent.
    final connected = PlatformFeatures.protocolsShareSession
        ? await _resolveSharedObservation(
            observed,
            protectionOwner,
            recheckOwner: duplicate || _sharedTunnel(protectionOwner) != null,
          )
        : observed;
    if (superseded()) return;
    if (connected != null || protectionOwner != null) {
      _runtimeInteractionStarted = true;
    }
    _forgetReplacedTunnelDetails(beforeStop);
    if (states.every((value) => value == false)) {
      _markNativeDisconnected(operationId: operationId);
      return;
    }
    final previousProtocol = activeProtocol;
    _retainedProtectionProtocol =
        connected != null && PlatformFeatures.sharedVpnConfiguration
        ? null
        : protectionOwner;
    _runtimeVerificationPending =
        restoringStartupState &&
        !_runtimeInteractionStarted &&
        connected == null &&
        protectionOwner == null;
    if (!_runtimeVerificationPending) _clearRuntimeVerification();
    _disconnectUnconfirmed =
        (duplicate && !PlatformFeatures.protocolsShareSession) ||
        (connected == null &&
            protectionOwner == null &&
            !_runtimeVerificationPending);
    activeProtocol =
        connected ?? (_disconnectUnconfirmed ? assumedProtocol : null);
    // These reads settled the doubt of the health monitor, or left it no
    // tunnel to follow: the state is then read again by the idle observer.
    if (connected != null || activeProtocol == null) {
      _tunnelHealthUnconfirmed = false;
    }
    vpnStatus = connected != null
        ? VpnStatus.connected
        : protectionOwner != null && _retainedProtectionBlocksTraffic
        ? VpnStatus.blocked
        : VpnStatus.error;
    if (connected == null) {
      tunnelLocationId = null;
      connectedAt = null;
    } else if (PlatformFeatures.sharedVpnConfiguration) {
      if (_stopWasReplaced) _acceptRestoredTunnel();
      if (!usesAnotherAccountsVpn) {
        _knownTunnel = _displayedTunnel ?? _knownTunnel;
      }
      if (previousProtocol != connected) {
        tunnelLocationId = null;
        connectedAt = null;
        _knownTunnelLocationIds.remove(connected);
      }
      _restoreSplitTunnelNotice(connected);
    }
    if (restoringStartupState) {
      errorMessage = _runtimeVerificationPending
          ? _runtimeVerificationFailureMessage
          : connected != null
          ? null
          : protectionOwner != null
          ? _retainedProtectionBlocksTraffic
                ? 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.'
                : _partialProtectionMessage
          : 'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
    } else {
      errorMessage = connected != null
          ? _tunnelStillActiveMessage
          : protectionOwner != null
          ? _retainedProtectionBlocksTraffic
                ? _killSwitchStillBlocksMessage
                : _partialProtectionMessage
          : 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    }
    if (runtimeOwnedByAnotherUser) errorMessage = _otherSessionMessage;
  }

  @override
  void dispose() {
    _stealth.timer?.cancel();
    _disposed = true;
    cancelBrowserSignIn();
    _cancelSavedSessionVerificationRetry();
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _diagnosticGeneration++;
    _diagnosticTraceSession.close();
    _stopDiagnosticObserver();
    diagnostics.removeListener(_onDiagnosticsChanged);
    diagnostics.dispose();
    updates.removeListener(_onUpdateChanged);
    updates.dispose();
    _sessions.close();
    _api.close();
    unawaited(_invalidateConnectionOperation(state: VpnStatus.disconnected));
    _tunnelHealthTimer?.cancel();
    _tunnelHealthTimer = null;
    _migration.cancelPolling();
    _cancelAutomaticReconnect();
    if (_windowListenerStarted) {
      _window.stopConnectivityListener();
      _windowListenerStarted = false;
    }
    super.dispose();
  }
}

extension FirstOrNull<T> on Iterable<T> {
  T? get firstOrNull => isEmpty ? null : first;
}
