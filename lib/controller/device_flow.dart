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

  /// Called once this PC's device is known to be the account's.
  void _rememberDeviceOwner() {
    final accountId = profile?.userId;
    final deviceId = currentDeviceId;
    if (accountId == null || deviceId == null) return;
    final owner = (accountId: accountId, deviceId: deviceId);
    if (_deviceRegistry.owner == owner) return;
    _deviceRegistry.owner = owner;
    unawaited(
      _safe<void>(
        _store.saveDeviceOwner(accountId: accountId, deviceId: deviceId),
      ),
    );
  }

  /// The device is gone, or its identity: signing in again finds nothing.
  void _forgetDeviceOwner() {
    _deviceRegistry.owner = null;
    unawaited(_safe<void>(_store.clearDeviceOwner()));
  }

  /// The last account that enrolled this computer, with its device there.
  Future<({String accountId, String deviceId})?> _enrolledDevice() async =>
      _deviceRegistry.owner ??
      await _safe<({String accountId, String deviceId})?>(_store.deviceOwner());

  /// [userId] has just signed in. Its own device is found again. The device
  /// of another account goes out of use with the identity of that account:
  /// nobody removed this PC from the account that signs in.
  Future<void> _recallDevice(String userId) async {
    final owner = await _enrolledDevice();
    if (profile?.userId != userId) return;
    var deviceId = owner?.deviceId;
    if (owner?.accountId != userId) {
      deviceId = await _safe<String?>(
        _store.changeDeviceOwner(
          userId,
          keepOthers: PlatformFeatures.identityPerAccount,
        ),
      );
      if (profile?.userId != userId) return;
      if (owner != null) await _forgetCurrentDeviceBinding();
    }
    if (deviceId == null || currentDeviceId != null) return;
    currentDeviceId = deviceId;
    _rememberDeviceOwner();
    await _safe<void>(_store.saveCurrentDeviceId(deviceId));
  }

  Future<void> _forgetCurrentDeviceBinding() async {
    _forgetDeviceOwner();
    currentDeviceId = null;
    _amneziaWgProfile = null;
    realDeviceLocation = null;
    // A server change belongs to its device: kept without it, it would
    // refuse every connection and nothing could end it.
    final abandoned = isLocationMigrationActive;
    _migration.clear();
    if (abandoned) _noteLocationMigrationEndedWithoutReconnect();
    await _safe<void>(_store.clearCurrentDeviceId());
    await _safe<void>(_store.clearLocationMigration());
  }

  /// Sends a request that enrolls this PC or can move its device to another
  /// server. The outcome stays open until the service answers: a command
  /// that was cancelled, a lost answer or a gateway error do not undo it.
  Future<T> _requestDeviceMove<T>(Future<T> Function() request) async {
    final deviceId = currentDeviceId;
    final evidence = _deviceRegistry.serverEvidence;
    final unanswered = _deviceRegistry.unansweredEnrollmentFor;
    if (deviceId == null) {
      _deviceRegistry.unansweredEnrollmentFor = profile?.userId;
    } else {
      _deviceRegistry.serverEvidence = DeviceServerEvidence.uncertain;
    }
    final answer = Future.sync(request);
    _deviceRegistry.moving = Future.wait([
      _deviceRegistry.moving,
      answer.then<void>((_) {}, onError: (Object _) {}),
    ]);
    try {
      return await answer;
    } on ApiException catch (error) {
      if (_refusedByService(error) && currentDeviceId == deviceId) {
        _deviceRegistry
          ..serverEvidence = evidence
          ..unansweredEnrollmentFor = unanswered;
      }
      rethrow;
    } finally {
      // A device list read meanwhile may predate the move.
      _deviceRegistry.invalidateSnapshots();
    }
  }

  /// A refusal the service itself sent: it changed nothing. A gateway can
  /// answer 5xx, and a request time out, after the change was made.
  bool _refusedByService(ApiException error) {
    final status = error.observedHttpStatus;
    return status != null &&
        status >= HttpStatus.badRequest &&
        status < HttpStatus.internalServerError &&
        status != HttpStatus.requestTimeout;
  }

  /// The service enrolled or moved this PC's device for a command that was
  /// cancelled meanwhile. Returns whether the device is still this PC's.
  Future<bool> _keepAnsweredDevice(String deviceId, Location location) async {
    if (_isRevokingCurrentDevice) return false;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    currentDeviceId = deviceId;
    _rememberDeviceOwner();
    _confirmDeviceServer(location);
    try {
      await _store.saveCurrentDeviceId(deviceId);
    } catch (_) {
      _deviceRegistry.unsavedDeviceId = deviceId;
    }
    return _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        !_isRevokingCurrentDevice;
  }

  /// Reads which server holds this PC's device before a connection relies on
  /// it. Bounded: an activation must also start while the service cannot be
  /// reached. Returns whether the service answered.
  Future<bool> _readDeviceServer() async {
    final deviceId = currentDeviceId;
    if (_deviceRegistry.serverEvidence == DeviceServerEvidence.confirmed) {
      _deviceRegistry.serverEvidence = DeviceServerEvidence.recorded;
    }
    try {
      await _refreshDevices().timeout(AppController._deviceServerReadLimit);
    } on TimeoutException {
      // A late answer must not change the device under this connection.
      _deviceRegistry.invalidateSnapshots();
    }
    // A device the list no longer holds has been forgotten.
    return _deviceRegistry.serverEvidence == DeviceServerEvidence.confirmed ||
        currentDeviceId != deviceId;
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
    _deviceRegistry.unreachableNotice = null;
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
      final missing = currentDeviceId;
      if (missing != null && _deviceRegistry.current == null) {
        if (_deviceRegistry.unansweredRemoval == missing &&
            _deviceRevocationCommand == null &&
            !isConnectionBusy &&
            !requiresExplicitDisconnect) {
          // The removal the user asked for here was carried out: sent again,
          // it ends with the local cleanup. A tunnel or a kill switch that
          // is still up stays until the user ends it.
          devicesReachable = true;
          unawaited(_revokeDeviceById(missing));
          return;
        }
        final owner = await _enrolledDevice();
        if (!current()) return;
        // The device may have been removed from another client while this
        // application was still open. Do not keep using its revoked logical
        // id for OpenVPN enrollment or location checks.
        final forgettingBinding = _forgetCurrentDeviceBinding();
        // This accepted snapshot owns its own removal. Later mutations still
        // invalidate it while protected storage is being cleared.
        mutationEpoch = _deviceRegistry.mutationEpoch;
        await forgettingBinding;
        if (_profiles.release?.deviceId == missing) {
          // It held only the AmneziaWG profile this PC gave back: nobody
          // removed this PC from the account.
          await _settleAmneziaWgRelease(missing);
        } else if (owner?.accountId == userId) {
          await _rememberDeviceRemoval();
        }
        if (!current()) return;
      }
      if (devices.isEmpty) {
        _deviceRegistry
          ..unansweredEnrollmentFor = null
          ..unansweredAmneziaWg = null;
      }
      if (currentDeviceId != null) {
        _rememberDeviceOwner();
        _deviceRegistry.serverEvidence = DeviceServerEvidence.confirmed;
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
      _deviceRegistry.unreachableNotice = _serviceUnreachableNotice(error);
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
    final interrupted =
        revokingCurrentDevice && await _endConnectionBeforeRemoval();
    if (!await _removeFromAccount(
      deviceId,
      sessionEpoch: sessionEpoch,
      userId: userId,
    )) {
      if (interrupted) await _settleInterruptedConnection();
      return DeviceRevocationResult.failed;
    }
    if (_isCurrentSession(sessionEpoch, userId)) {
      _deviceRegistry.invalidateSnapshots();
      // The server's confirmed outcome cannot be undone by a disk or native
      // cleanup failure. Update the visible account list immediately.
      _deviceRegistry.removeLocally(deviceId);
      // A place is free again. Until then, the card of a connection refused
      // at the device limit keeps saying why.
      deviceEnrollmentIssue = null;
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

  /// The service could carry out an enrollment after the removal of this
  /// PC's device and add it again, with a key about to be erased. The running
  /// connection therefore ends first. Returns whether there was one.
  Future<bool> _endConnectionBeforeRemoval() async {
    final interrupted = await _interruptConnection();
    await _deviceRegistry.moving;
    return interrupted;
  }

  /// Returns whether a connection ran.
  Future<bool> _interruptConnection() async {
    // A stop in progress has already cancelled its command. It waits for the
    // outcome of the removal, then settles the state itself.
    final interrupted = _stopRequest == null && _connectionCommandCancellable;
    if (interrupted) {
      final running = _invalidateConnectionOperation(
        state: VpnStatus.disconnecting,
      );
      _notify();
      await _endCancelledCommand(running);
    }
    return interrupted;
  }

  /// The removal that interrupted a connection failed: the window shows what
  /// the connection left. An automatic one is scheduled again by its own end.
  Future<void> _settleInterruptedConnection() async {
    if (_disposed || _session.isSigningOut) return;
    if (!await _restoreRetainedNetworkProtection() &&
        vpnStatus == VpnStatus.disconnecting) {
      _markNativeDisconnected();
    }
    _notify();
  }

  /// Returns whether the account no longer holds [deviceId].
  Future<bool> _removeFromAccount(
    String deviceId, {
    required int sessionEpoch,
    required String? userId,
  }) async {
    final token = await _safe(_accessToken());
    if (!_isCurrentSession(sessionEpoch, userId)) return false;
    if (profile == null || token == null) {
      deviceErrorMessage =
          'Connectez-vous à votre compte pour gérer vos appareils.';
      _notify();
      return false;
    }
    deviceErrorMessage = null;
    _pendingSignIn = null;
    _notify();
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeDevice(token: token, deviceId: deviceId);
      return true;
    } catch (error) {
      if (error is ApiException &&
          error.observedHttpStatus == HttpStatus.notFound &&
          error.errorCode == 'not_found') {
        // Removed already, by a request whose answer was lost or by another
        // client.
        return true;
      }
      if (!_isCurrentSession(sessionEpoch, userId)) return false;
      if (error is ApiException &&
          error.isUnauthorized &&
          !_hasLocalApiCause(error)) {
        await _expireLocalSession();
        return false;
      }
      if (deviceId == currentDeviceId &&
          (error is! ApiException || !_refusedByService(error))) {
        _deviceRegistry.unansweredRemoval = deviceId;
      }
      deviceErrorMessage = 'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.';
      _notify();
      return false;
    }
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

    _noteUserStop();
    _cancelStartupAutoConnect();
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    final running = _invalidateConnectionOperation(
      state: VpnStatus.disconnecting,
    );
    await _endCancelledCommand(running);
    if (_disposed) return false;
    _killSwitchReleaseRefused = false;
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
    errorMessage = killSwitchReleaseNotice ?? errorMessage;
    if (currentDeviceId == null || currentDeviceId == deviceId) {
      _forgetDeviceOwner();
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

  /// A connection, or the preparation in the background, may be adding this
  /// PC to the account: both end first, which tells its device. Meanwhile the
  /// window shows the stop that follows, and nothing connects. A cleanup that
  /// runs or a setting being saved would refuse that stop: they end first too.
  Future<void> _endFirstEnrollment() async {
    await _stopRequest;
    final notice = _connectionCommandCancellable ? null : errorMessage;
    await _interruptConnection();
    final cleanup = _connectionCommand;
    if (cleanup != null) await _safe<void>(cleanup);
    await _safe<void>(_preferences.securityWriteQueue);
    await _safe<void>(_preferences.experienceWriteQueue);
    Future<void> enrollment() async {
      await _deviceRegistry.moving;
      final preparing = _profiles.preparing;
      if (preparing != null) await _safe<void>(preparing);
    }

    await _safe<void>(
      _runConnectionCommand((operationId) async {
        await enrollment();
        if (!await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: notice,
        )) {
          _markNativeDisconnected(operationId: operationId);
        }
      }, initialState: VpnStatus.disconnecting),
    );
    // A Disconnect may have replaced this command, or it could not start.
    await _stopRequest;
    await enrollment();
    if (vpnStatus == VpnStatus.disconnecting) {
      await _settleInterruptedConnection();
    }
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
    if (currentDeviceId == null) await _endFirstEnrollment();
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
            _noteUserStop();
            _cancelAutomaticReconnect();
            _migration.reconnectProtocol = null;
            var cleanupFailed = false;
            _killSwitchReleaseRefused = false;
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
              _forgetDeviceOwner();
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
          restartsOnDemand ||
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
      await _endCancelledCommand(running);
      final revocation = _deviceRevocationCommand;
      if (revocation != null) await _safe<DeviceRevocationResult>(revocation);
      final protocolToDisconnect = _runtimeVerificationPending
          ? null
          : await _protocolRequiringDisconnect();
      if (protocolToDisconnect != null &&
          PlatformFeatures.sharedVpnConfiguration) {
        await _networkProtectionOwner();
      }
      if (!usesAnotherAccountsVpn) _noteUserStop();
      if (protocolToDisconnect != null && usesAnotherAccountsVpn) {
        // macOS: the VPN of another account of this Mac, which only an
        // explicit Disconnect stops from here.
        await _loadTunnelState(observationOnly: true);
      } else if (protocolToDisconnect != null) {
        _killSwitchReleaseRefused = false;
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
      _session.expired = false;
      _pendingSignIn = null;
      realDeviceLocation = null;
    } finally {
      _session.isSigningOut = false;
      errorMessage ??= killSwitchReleaseNotice;
      if (!_disposed) _notify();
    }
  }
}
