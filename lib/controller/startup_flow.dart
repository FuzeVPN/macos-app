// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

/// Restore the local choices, then observe and, if necessary, resume the
/// native session before requesting account or catalogue data. A change of
/// account invalidates its reads. Only disposal abandons startup altogether.
extension _StartupFlow on AppController {
  Future<void> _initialize() async {
    await _preferences.load();
    // The connectivity callback is shared. Never reinstall it after dispose.
    if (_disposed) return;
    _configureStartupPreferences();
    await _preferences.loadLanguage();
    if (_disposed) return;
    final savedLocation = await _readLaunchLocation();
    if (_disposed) return;
    if (savedLocation != null) {
      _restoreStoredChoice(savedLocation);
    }
    final binding = await _traceOptionalLoad<String?>(
      _readDeviceBinding(),
      stage: 'stored_device_binding',
    );
    if (_disposed) return;
    currentDeviceId = binding;
    await _loadDeviceRemovals();
    if (_disposed) return;
    await _loadOpenVpnRenewalRequest();
    if (_disposed) return;

    final startupSessionEpoch = _session.epoch;
    bool currentStartupSession() =>
        _isCurrentSessionEpoch(startupSessionEpoch);
    final token = await _readSavedSessionToken();
    if (_disposed) return;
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
    // service, or on macOS by a VPN configuration that could not be read. A
    // later preference change or an explicit retry is not a request to connect
    // automatically.
    // A connectivity hint received during this startup deferred it too (see
    // [_handleWindowsConnectivityEvent]).
    if (currentStartupSession()) {
      if (token == null) _cancelStartupAutoConnect();
      _deferredStartupAutoConnect =
          _canAutoConnectOnLaunch &&
          (_deferredStartupAutoConnect ||
              (_runtimeVerificationPending &&
                  (PlatformFeatures.sharedVpnConfiguration ||
                      _runtimeVerificationFailureCode ==
                          'broker_unavailable')));
    }
    _traceControllerPhase(
      'startup',
      'runtime_observation',
      'completed',
      code: _runtimeVerificationPending ? 'verification_pending' : 'observed',
      durationMs: runtimeClock.elapsedMilliseconds,
    );
    if (_disposed) return;
    final retainedProtocol = _startupResumeProtocol;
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
        retainedProtocol != null &&
        (token != null || _resumesWithoutAccount(retainedProtocol)) &&
        automaticReconnectEnabled &&
        !usesAnotherAccountsVpn &&
        (vpnStatus == VpnStatus.blocked || deadTunnel)) {
      _automaticReconnectIntent = retainedProtocol;
      if (_openVpnStillRetries(retainedProtocol)) {
        _scheduleAutomaticReconnect(delay: AppController._openVpnRetryCheck);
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
    if (_disposed) return;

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
        if (currentStartupSession() && profile != null) {
          await _resumeStoredLocationMigration();
        }
      }
    } else {
      _deferStartupRequests();
    }
    if (_disposed) return;
    _publishStartupState();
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
  /// extension that does not answer proves nothing: it is asked once more,
  /// then left alone.
  Future<bool> _retainsDeadTunnel(VpnProtocol protocol) async =>
      PlatformFeatures.silentTunnelKeepsRoutes &&
      vpnStatus == VpnStatus.error &&
      !_disconnectUnconfirmed &&
      !_runtimeVerificationPending &&
      (await _safe<bool>(_isTunnelStillConnected(protocol)) ??
              await _safe<bool>(_isTunnelStillConnected(protocol))) ==
          false;

  void _configureStartupPreferences() {
    _startupAutoConnectRequested = _preferences.savedAutoConnectOnLaunch;
    _traceControllerPhase('startup', 'native_preferences', 'begin');
    _preferences.configureNative(_wireguard, _openVpn);
    _traceControllerPhase('startup', 'native_preferences', 'completed');
    _traceControllerPhase('startup', 'connectivity_listener', 'begin');
    _window.startConnectivityListener(_handleWindowsConnectivityEvent);
    _windowListenerStarted = true;
    _traceControllerPhase('startup', 'connectivity_listener', 'completed');
  }

  VpnProtocol? get _startupResumeProtocol =>
    switch (_retainedProtectionProtocol) {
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

  void _deferStartupRequests() {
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

  void _publishStartupState() {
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
    _notify();
    if (_disposed) return;
    // An unavailable update endpoint never blocks account or VPN startup.
    if (PlatformFeatures.inAppUpdates) {
      unawaited(updates.checkForUpdates());
    } else {
      // No update check loads the installation mode: read it now, so that
      // the Quit dialog and the menu bar know the VPN outlives the window.
      unawaited(updates.ensureInstallationMode());
    }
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
    if (!_disposed) _notify();
  }
}
