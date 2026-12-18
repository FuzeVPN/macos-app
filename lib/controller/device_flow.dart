// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The device steps: refreshing the account's devices, removing a device
// (this one included, which stops the VPN and erases the local identity),
// signing out, and forgetting a binding the server no longer knows. They
// stop the VPN and end sessions, so they extend [AppController]; the device
// list and this PC's binding live in [DeviceRegistry].
extension DeviceFlow on AppController {
  /// The account no longer lists this PC. The background preparation must
  /// not enroll it again on its own: a removal holds until the user asks for
  /// a connection, across restarts.
  Future<void> _rememberDeviceRemoval() async {
    final userId = profile?.userId;
    if (userId == null) return;
    _profiles.removedDeviceFor = userId;
    await _safe<void>(_store.saveRemovedDeviceAccount(userId));
  }

  Future<void> _forgetCurrentDeviceBinding() async {
    currentDeviceId = null;
    _amneziaWgProfile = null;
    realDeviceLocation = null;
    await _safe<void>(_store.clearCurrentDeviceId());
  }

  /// Best effort: if the server cannot retire the old device now, the new
  /// enrollment still runs and reports the device limit when it is reached.
  Future<void> _retireUnreadableDevice(String token) async {
    final deviceId = currentDeviceId;
    if (deviceId == null) return;
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeDevice(token: token, deviceId: deviceId);
      _deviceRegistry.removeLocally(deviceId);
    } catch (_) {
      // The old device then stays listed in Devices, where it can be removed.
    }
  }

  // Enrollment records the binding before connecting. Fetch the authoritative
  // name, profiles and quota when Devices is opened, or when the command
  // finishes if that page is already open. Never race an unfinished enrollment.
  void _refreshMissingDeviceOnDisplay() {
    if (!_disposed &&
        section == AppSection.devices &&
        profile != null &&
        currentDeviceId != null &&
        _deviceRegistry.current == null &&
        _connectionCommand == null &&
        !_isRevokingCurrentDevice &&
        !isLoadingDevices &&
        !_subscriptionApiBlocked) {
      unawaited(refreshDevices());
    }
  }

  Future<void> _refreshDevices() async {
    if (_disposed || _session.isSigningOut) return;
    final clock = Stopwatch()..start();
    _traceControllerPhase('devices', 'device_catalogue_refresh', 'begin');
    final refreshEpoch = ++_deviceRegistry.refreshEpoch;
    var mutationEpoch = _deviceRegistry.mutationEpoch;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        refreshEpoch == _deviceRegistry.refreshEpoch &&
        mutationEpoch == _deviceRegistry.mutationEpoch;
    void finishLoading() {
      if (_isCurrentSession(sessionEpoch, userId) &&
          refreshEpoch == _deviceRegistry.refreshEpoch) {
        isLoadingDevices = false;
        if (mutationEpoch != _deviceRegistry.mutationEpoch) {
          // A fetch begun before enrollment may finish after the command.
          _refreshMissingDeviceOnDisplay();
        }
        _notify();
      }
    }

    isLoadingDevices = true;
    deviceErrorMessage = null;
    _notify();
    final token = await _traceOptionalLoad(
      _accessToken(),
      stage: 'device_catalogue_session_storage',
      area: 'storage',
    );
    if (!current()) {
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'discarded',
        code: 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      finishLoading();
      return;
    }
    if (token == null || token.isEmpty || profile == null) {
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'skipped',
        code: 'session_unavailable',
        durationMs: clock.elapsedMilliseconds,
      );
      if (profile == null) {
        devices = const [];
      } else {
        // A failed local read says nothing about the last server snapshot.
        // Keep it for this account, but don't present its quota as current.
        devicesReachable = false;
        deviceErrorMessage = 'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';
      }
      finishLoading();
      return;
    }

    try {
      final deviceList = await _api.devices(token);
      if (!current()) return;
      deviceLimit = deviceList.limit;
      devices = deviceList.devices;
      if (currentDeviceId != null && _deviceRegistry.current == null) {
        // The device may have been removed from another client while this
        // application was still open. Do not keep using its revoked logical
        // id for OpenVPN enrollment or location checks.
        final forgettingBinding = _forgetCurrentDeviceBinding();
        // This accepted snapshot owns its own removal. Later mutations still
        // invalidate it while protected storage is being cleared.
        mutationEpoch = _deviceRegistry.mutationEpoch;
        await forgettingBinding;
        await _rememberDeviceRemoval();
        if (!current()) return;
        _migration.clear();
        await _safe<void>(_store.clearLocationMigration());
        if (!current()) return;
      }
      final currentLocation = _deviceRegistry.current?.location;
      if (_deviceRegistry.current?.hasWireGuardProfile == false) {
        // A missing profile invalidates the grant that depended on it.
        // Preparation will attach WireGuard again to this same device.
        _forgetStealthActivation();
      }
      if (currentLocation != null) {
        realDeviceLocation = currentLocation;
        if (_stealth.cache != null &&
            _stealth.cache!.location.id != currentLocation.id) {
          _forgetStealthActivation();
        }
      }
      await _refreshCurrentAmneziaWgProfile(
        token,
        expectedRefreshEpoch: refreshEpoch,
      );
      if (!current()) return;
      devicesReachable = true;
      _traceControllerPhase(
        'devices',
        'device_catalogue_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      _traceControllerFailure(
        'devices',
        'device_catalogue_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (error is ApiException &&
          error.isUnauthorized &&
          !_hasLocalApiCause(error)) {
        await _expireLocalSession();
        return;
      }
      devicesReachable = false;
      deviceErrorMessage =
          'La liste de vos appareils ne peut pas être chargée pour le moment.';
    } finally {
      finishLoading();
    }
  }

  Future<DeviceRevocationResult> _revokeDeviceById(String deviceId) {
    final running = _deviceRevocationCommand;
    if (running != null) {
      if (revokingDeviceId == deviceId) return running;
      return running
          .then<void>((_) {}, onError: (Object _) {})
          .then((_) => _revokeDeviceById(deviceId));
    }
    if (_disposed || _session.isSigningOut || _isInstallingUpdate) {
      return Future.value(DeviceRevocationResult.failed);
    }
    // Reserve the native lifecycle before reading the token or issuing DELETE.
    final revokingCurrentDevice = deviceId == currentDeviceId;
    _isRevokingCurrentDevice = revokingCurrentDevice;
    revokingDeviceId = deviceId;
    final completion = Completer<DeviceRevocationResult>();
    _deviceRevocationCommand = completion.future;
    _notify();
    unawaited(() async {
      try {
        completion.complete(
          await _revokeDevice(
            deviceId,
            revokingCurrentDevice: revokingCurrentDevice,
          ),
        );
      } catch (error, stackTrace) {
        completion.completeError(error, stackTrace);
      } finally {
        _isRevokingCurrentDevice = false;
        _deviceRevocationCommand = null;
        revokingDeviceId = null;
        if (!_disposed) _notify();
      }
    }());
    return completion.future;
  }

  Future<DeviceRevocationResult> _revokeDevice(
    String deviceId, {
    required bool revokingCurrentDevice,
  }) async {
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final token = await _safe(_accessToken());
    if (!_isCurrentSession(sessionEpoch, userId)) {
      return DeviceRevocationResult.failed;
    }
    if (profile == null || token == null) {
      deviceErrorMessage =
          'Connectez-vous à votre compte pour gérer vos appareils.';
      _notify();
      return DeviceRevocationResult.failed;
    }

    deviceErrorMessage = null;
    deviceEnrollmentIssue = null;
    _pendingSignIn = null;
    _notify();
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeDevice(token: token, deviceId: deviceId);
    } catch (error) {
      if (_isCurrentSession(sessionEpoch, userId)) {
        if (error is ApiException &&
            error.isUnauthorized &&
            !_hasLocalApiCause(error)) {
          await _expireLocalSession();
        } else {
          deviceErrorMessage = 'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.';
          _notify();
        }
      }
      return DeviceRevocationResult.failed;
    }
    if (_isCurrentSession(sessionEpoch, userId)) {
      _deviceRegistry.invalidateSnapshots();
      // The server's confirmed outcome cannot be undone by a disk or native
      // cleanup failure. Update the visible account list immediately.
      _deviceRegistry.removeLocally(deviceId);
      _notify();
    }
    if (!revokingCurrentDevice) return DeviceRevocationResult.revoked;
    // The server no longer accepts this PC's identity, whatever happened to
    // the session while the request was in flight: its tunnel, identity and
    // binding are cleaned up, and the state settled, in every case.
    final cleanedUp = await _forgetRevokedLocalDevice(deviceId);
    if (cleanedUp) return DeviceRevocationResult.revoked;
    if (_isCurrentSession(sessionEpoch, userId)) {
      deviceErrorMessage = AppController._localCleanupWarningMessage;
      _notify();
    }
    return DeviceRevocationResult.revokedWithLocalCleanupWarning;
  }

  /// Stops both tunnels, erases this PC's WireGuard identity and OpenVPN
  /// profile, then forgets the binding of the revoked [deviceId]. The final
  /// VPN state is the native one, read again: never a leftover
  /// `disconnecting`. Returns whether every local step succeeded.
  Future<bool> _forgetRevokedLocalDevice(String deviceId) async {
    var cleanupFailed = false;
    Future<void> cleanup(Future<void> Function() action) async {
      try {
        await action();
      } catch (_) {
        cleanupFailed = true;
      }
    }

    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    final running = _invalidateConnectionOperation(
      state: VpnStatus.disconnecting,
    );
    if (running != null) await _safe<void>(running);
    if (_disposed) return false;
    await cleanup(_disconnectActiveTunnel);
    await cleanup(_wireguard.resetIdentity);
    if (currentDeviceHasAmneziaWgProfile || _amneziaWgRuntimeAvailable) {
      await cleanup(_wireguard.resetAmneziaWgIdentity);
    }
    await cleanup(_openVpn.deleteProfile);
    // No command can begin while this device is being removed, so this
    // read settles the state the invalidation above left in `disconnecting`.
    await _restoreNetworkStateAfterFailedDisconnect(activeProtocol);
    if (_disposed) return false;
    if (currentDeviceId == null || currentDeviceId == deviceId) {
      currentDeviceId = null;
      _amneziaWgProfile = null;
      realDeviceLocation = null;
      await cleanup(_store.clearCurrentDeviceId);
      await _rememberDeviceRemoval();
    }
    _migration.clear();
    await cleanup(_store.clearLocationMigration);
    if (!_disposed) _notify();
    return !cleanupFailed;
  }

  Future<DeviceForgetResult> _signOutAndForgetDevice() async {
    final activeProfile = profile;
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        _isInstallingUpdate ||
        activeProfile == null ||
        runtimeOwnedByAnotherUser) {
      return DeviceForgetResult.failed;
    }
    final deviceId = currentDeviceId;
    var localCleanupFailed = false;
    if (deviceId != null) {
      final revocation = await _revokeDeviceById(deviceId);
      if (revocation == DeviceRevocationResult.failed) {
        return DeviceForgetResult.failed;
      }
      localCleanupFailed =
          revocation == DeviceRevocationResult.revokedWithLocalCleanupWarning;
    } else {
      var ran = false;
      await _safe<void>(
        _runConnectionCommand(
          (operationId) async {
            ran = true;
            _cancelAutomaticReconnect();
            _migration.reconnectProtocol = null;
            var cleanupFailed = false;
            try {
              await _disconnectActiveTunnel();
            } catch (_) {
              cleanupFailed = true;
            }
            await _restoreNetworkStateAfterFailedDisconnect(
              activeProtocol ?? _retainedProtectionProtocol,
              operationId: operationId,
            );
            // An identity is erased only once its tunnel is confirmed down.
            if (!cleanupFailed && vpnStatus == VpnStatus.disconnected) {
              for (final erase in [
                _wireguard.resetIdentity,
                if (_amneziaWgRuntimeAvailable)
                  _wireguard.resetAmneziaWgIdentity,
                _openVpn.deleteProfile,
              ]) {
                try {
                  await erase();
                } catch (_) {
                  cleanupFailed = true;
                }
              }
            } else {
              cleanupFailed = true;
            }
            localCleanupFailed = cleanupFailed;
          },
          initialState: VpnStatus.disconnecting,
          // Like the revocation of this device, this stop is not cancellable.
          cancellable: false,
        ),
      );
      if (!ran) return DeviceForgetResult.failed;
    }
    if (_disposed) return DeviceForgetResult.failed;
    if (profile?.userId == activeProfile.userId) await signOut();
    if (_disposed) return DeviceForgetResult.failed;
    final signedOut = profile == null;
    if (localCleanupFailed && errorMessage == null) {
      errorMessage = AppController._localCleanupWarningMessage;
      _notify();
    }
    if (!signedOut || localCleanupFailed) {
      return DeviceForgetResult.forgottenWithLocalCleanupWarning;
    }
    return deviceId == null
        ? DeviceForgetResult.forgottenLocallyOnly
        : DeviceForgetResult.forgotten;
  }

  Future<void> _signOut() async {
    if (_session.isSigningOut || _disposed || _isInstallingUpdate) return;
    final clock = Stopwatch()..start();
    _session.isSigningOut = true;
    _cancelStartupAutoConnect();
    cancelBrowserSignIn();
    _suspendDiagnostics(purge: true);
    _session.epoch++;
    // The superseded refresh can no longer clear its spinner, even if
    // deleting the local session subsequently fails and the user stays in.
    isLoadingDevices = false;
    _runtimeVerificationTimer?.cancel();
    _runtimeVerificationTimer = null;
    _clearSubscriptionState();
    _clearDnsFilterState();
    _session.validationPending = false;
    _session.storageUnavailable = false;
    _session.verificationErrorMessage = null;
    _cancelSavedSessionVerificationRetry();
    _cancelAutomaticReconnect();
    _migration.clear();
    try {
      final mayNeedDisconnect =
          requiresExplicitDisconnect ||
          activeProtocol != null ||
          _retainedProtectionProtocol != null ||
          _connectionCommand != null;
      final running = _invalidateConnectionOperation(
        state: _runtimeVerificationPending
            ? VpnStatus.error
            : mayNeedDisconnect
            ? VpnStatus.disconnecting
            : VpnStatus.disconnected,
      );
      if (running != null) await _safe<void>(running);
      final revocation = _deviceRevocationCommand;
      if (revocation != null) await _safe<DeviceRevocationResult>(revocation);
      final protocolToDisconnect = _runtimeVerificationPending
          ? null
          : await _protocolRequiringDisconnect();
      if (protocolToDisconnect != null) {
        try {
          if (_disconnectUnconfirmed) {
            await _disconnectActiveTunnel();
          } else {
            await _disconnectProtocol(protocolToDisconnect);
          }
          _markNativeDisconnected();
        } catch (_) {
          await _restoreNetworkStateAfterFailedDisconnect(protocolToDisconnect);
        }
      } else if (!_runtimeVerificationPending) {
        await _restoreNetworkStateAfterFailedDisconnect(null);
      }
      try {
        // A local sign-in write already in progress must finish before the
        // sign-out clear. Otherwise its late completion could restore a token.
        final writing = _session.tokenWrite;
        if (writing != null) await _safe<void>(writing);
        // A renewable session is also ended on the server, best effort.
        await _sessions.signOut(elapsed: clock.elapsed);
      } catch (_) {
        errorMessage = 'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
        return;
      }
      currentDeviceId = null;
      _amneziaWgProfile = null;
      await _safe<void>(_store.clearCurrentDeviceId());
      profile = null;
      devices = const [];
      revokingDeviceId = null;
      deviceErrorMessage = null;
      deviceEnrollmentIssue = null;
      _pendingSignIn = null;
      realDeviceLocation = null;
    } finally {
      _session.isSigningOut = false;
      if (!_disposed) _notify();
    }
  }
}
