// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The device steps: refreshing the account's devices, removing a device
// (this one included, which stops the VPN and erases the local identity),
// signing out, and forgetting a binding the server no longer knows. They
// stop the VPN and end sessions, so they extend [AppController]; the device
// list and this PC's binding live in [DeviceRegistry].
extension DeviceFlow on AppController {
  Future<String?> _readDeviceBinding() async {
    try {
      return await _store.currentDeviceId();
    } catch (_) {
      _deviceRegistry.bindingUnknown = true;
      rethrow;
    }
  }

  Future<void> _loadDeviceRemovals() async {
    final removals = _deviceRegistry.removals;
    removals.deferredReadable = false;
    try {
      removals.deferred.addAll(await _store.deferredDeviceRemovals());
      removals.deferredReadable = true;
      if (removals.deferred.isNotEmpty) {
        removals.removed.addAll(removals.deferred);
        removals.needsWrite = true;
      }
      removals.load(await _store.removedDeviceAccount());
      removals.unreadable = false;
    } catch (_) {
      // Neither re-enroll nor overwrite another account's removal on a
      // transient read failure.
      removals.unreadable = true;
    }
  }

  Future<bool> _saveDeviceRemovals() async {
    final removals = _deviceRegistry.removals;
    if (removals.unreadable) {
      await _loadDeviceRemovals();
      if (removals.unreadable) {
        removals.needsWrite = true;
        return false;
      }
    }
    final encoded = removals.encode();
    final write = removals.writes.then((_) async {
      if (encoded == null) {
        await _store.clearRemovedDeviceAccount();
      } else {
        await _store.saveRemovedDeviceAccount(encoded);
      }
      if (removals.deferred.isNotEmpty) {
        await _store.saveDeferredDeviceRemovals({});
        removals.deferred.clear();
      }
    });
    removals.writes = write.catchError((_) {});
    try {
      await write;
      removals.needsWrite = false;
      return true;
    } catch (_) {
      removals.needsWrite = true;
      return false;
    }
  }

  /// The server may show a device to the Devices page before returning
  /// the enrollment answer. A concurrent DELETE then decides its fate.
  Future<bool> _acceptEnrolledDevice(
    String? userId,
    String deviceId,
    int started,
  ) async {
    if (revokingDeviceId == deviceId && !_isRevokingCurrentDevice) {
      final removal = _deviceRevocationCommand;
      if (removal != null) await _safe<DeviceRevocationResult>(removal);
    }
    if (userId == null ||
        _disposed ||
        _session.isSigningOut ||
        profile?.userId != userId) {
      return false;
    }
    final key = (userId, deviceId);
    final uncertain = _deviceRegistry.uncertainRevocations[key];
    if (uncertain != null && uncertain > started) {
      // A transport failure can follow a successful DELETE. The POST
      // response alone cannot authorize use of this device any more.
      await _refreshDevices();
      if (_deviceRegistry.uncertainRevocations.containsKey(key) ||
          profile?.userId != userId ||
          _disposed ||
          _session.isSigningOut) {
        return false;
      }
    }
    final revoked = _deviceRegistry.revokedAt[(userId, deviceId)];
    if (revoked == null || revoked <= started) return true;
    // The device the user removed as a remote one was being enrolled
    // here. Do not retry this request during background preparation.
    _deviceRegistry.removals.provisional.remove(userId);
    _deviceRegistry.removals.removed.add(userId);
    if (await _saveDeviceRemovals()) {
      await _safe<void>(_store.clearDeviceEnrollment(userId));
    }
    return false;
  }

  /// Called once this PC's device is known to be the account's.
  void _rememberDeviceOwner() {
    final accountId = profile?.userId;
    final deviceId = currentDeviceId;
    if (accountId == null ||
        deviceId == null ||
        _deviceRegistry.bindingUnknown) {
      return;
    }
    final removals = _deviceRegistry.removals;
    final provisional = removals.provisional.remove(accountId);
    if ((provisional || _connectionRequestedByUser) &&
        removals.removed.remove(accountId)) {
      removals.pending.remove(accountId);
      unawaited(_saveDeviceRemovals());
    }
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
  Future<void> _recallDevice(
    String userId, {
    String? cachedOwner,
    bool retry = false,
  }) async {
    final epoch = _session.epoch;
    bool current() => _isCurrentSession(epoch, userId);
    try {
      var owner = _deviceRegistry.owner ?? await _store.deviceOwner();
      if (!current()) return;
      _deviceRegistry.legacyBinding = null;
      final legacyId = retry && owner == null
          ? await _store.currentDeviceId()
          : currentDeviceId;
      if (!current()) return;
      if (owner == null && cachedOwner != null && legacyId != null) {
        owner = (accountId: cachedOwner, deviceId: legacyId);
        await _store.saveDeviceOwner(
          accountId: cachedOwner,
          deviceId: legacyId,
        );
        if (!current()) return;
      }
      var deviceId = owner?.deviceId;
      if (owner?.accountId != userId) {
        // Clear the previous binding BEFORE switching the durable owner.
        // A restart on either side can then repeat this reconciliation.
        if (owner != null) {
          _deviceRegistry.owner = null;
          await _forgetCurrentDeviceBinding(keepOwner: true);
          if (!current()) return;
        }
        deviceId = await _store.changeDeviceOwner(
          userId,
          keepOthers: PlatformFeatures.identityPerAccount,
        );
        if (!current()) return;
      }
      if (deviceId == null) {
        // A bare legacy identifier does not establish an account. Only a
        // successful GET under this session may adopt it.
        if (owner == null && legacyId != null) {
          _deviceRegistry.legacyBinding = (account: userId, device: legacyId);
          // Retain the last recorded identifier if the list is unavailable.
          // Do not enroll, move, use or delete it before confirmation.
          _deviceRegistry.bindingUnknown = true;
        }
        if (owner != null || (retry && legacyId == null)) {
          _deviceRegistry.bindingUnknown = false;
        }
        return;
      }
      _deviceRegistry.bindingUnknown = false;
      _deviceRegistry.owner = (accountId: userId, deviceId: deviceId);
      if (currentDeviceId == deviceId) return;
      currentDeviceId = deviceId;
      await _safe<void>(_persistBoundDeviceId(deviceId));
    } catch (_) {
      if (!current()) return;
      _deviceRegistry.bindingUnknown = true;
      currentDeviceId = null;
    }
  }

  Future<void> _forgetCurrentDeviceBinding({bool keepOwner = false}) async {
    if (!keepOwner) _forgetDeviceOwner();
    currentDeviceId = null;
    _amneziaWgProfile = null;
    realDeviceLocation = null;
    // A server change belongs to its device: kept without it, it would
    // refuse every connection and nothing could end it.
    final abandoned = isLocationMigrationActive;
    _migration.clear();
    if (abandoned) _noteLocationMigrationEndedWithoutReconnect();
    if (keepOwner) {
      await _store.clearCurrentDeviceId();
    } else {
      await _safe<void>(_store.clearCurrentDeviceId());
    }
    await _safe<void>(_store.clearLocationMigration());
  }

  /// The service only recognizes a device by the key of the enrolling
  /// protocol. Commit the first request before sending it. A timeout, a
  /// cancelled command or an interrupted write of the id must leave enough
  /// evidence to retry with that same key, even after restarting.
  Future<T?> _requestEnrollment<T>({
    required VpnProtocol protocol,
    required String locationId,
    required bool Function() current,
    required Future<T> Function() send,
    bool Function()? destinationAllowed,
  }) {
    if (destinationAllowed?.call() == false) return Future<T?>.value();
    if (currentDeviceId != null) return _requestDeviceMove(send);
    final userId = profile!.userId;
    final request = (protocol: protocol, locationId: locationId);
    return _requestDeviceMove<T?>(() async {
      final previous = await _store.beginDeviceEnrollment(userId, request);
      if (!current() || profile?.userId != userId || currentDeviceId != null) {
        return null;
      }
      if (previous != null && previous.protocol != protocol) {
        // A concurrent preparation reached the protected record first.
        // Only a connection that reconciled its answer may change family.
        throw StateError('Unresolved device enrollment');
      }
      if (destinationAllowed?.call() == false) {
        // Only a marker just created here is known never to have been sent.
        if (previous == null) {
          await _safe<void>(_store.clearDeviceEnrollment(userId));
        }
        return null;
      }
      try {
        return await send();
      } on ApiException catch (error) {
        // A refusal of a retry does not disprove an earlier enrollment.
        if (_refusedByService(error) && previous == null) {
          await _safe<void>(_store.clearDeviceEnrollment(userId));
        }
        rethrow;
      }
    });
  }

  /// Sends a request that enrolls this PC or can move its device to another
  /// server. The outcome stays open until the service answers: a command
  /// that was cancelled, a lost answer or a gateway error do not undo it.
  Future<T> _requestDeviceMove<T>(Future<T> Function() request) async {
    final deviceId = currentDeviceId;
    final evidence = _deviceRegistry.serverEvidence;
    if (deviceId != null) {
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
        _deviceRegistry.serverEvidence = evidence;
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
    await _safe<void>(_persistBoundDeviceId(deviceId));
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

  void _clearResolvedDeviceLimit() {
    if (deviceEnrollmentIssue?.kind == DeviceEnrollmentIssueKind.deviceLimit &&
        devices.length < deviceLimit) {
      deviceEnrollmentIssue = null;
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
      final previousPlaces = deviceLimit - devices.length;
      deviceLimit = deviceList.limit;
      devices = deviceList.devices;
      // Protected storage can recover while this session remains open.
      // Reconcile only against a fresh authenticated list. A second
      // failure leaves irreversible actions disabled.
      if (userId != null &&
          _deviceRegistry.bindingUnknown &&
          _deviceRegistry.legacyBinding == null) {
        await _recallDevice(userId, retry: true);
        mutationEpoch = _deviceRegistry.mutationEpoch;
        if (!current()) return;
        if (_deviceRegistry.bindingUnknown &&
            _deviceRegistry.legacyBinding == null) {
          deviceErrorMessage = AppController._deviceStorageError;
          return;
        }
      }
      final uncertain = _deviceRegistry.uncertainRevocations;
      for (final entry in uncertain.entries.toList()) {
        if (entry.key.$1 != userId) continue;
        if (!devices.any((device) => device.deviceId == entry.key.$2)) {
          _deviceRegistry.revokedAt[entry.key] = entry.value;
        }
        uncertain.remove(entry.key);
      }
      final legacy = _deviceRegistry.legacyBinding;
      if (legacy != null && legacy.account == userId) {
        if (devices.any((device) => device.deviceId == legacy.device)) {
          currentDeviceId = legacy.device;
          mutationEpoch = _deviceRegistry.mutationEpoch;
        } else {
          await _store.clearCurrentDeviceId();
          if (!current()) return;
          currentDeviceId = null;
          mutationEpoch = _deviceRegistry.mutationEpoch;
        }
        _deviceRegistry.legacyBinding = null;
        _deviceRegistry.bindingUnknown = false;
      }
      final removals = _deviceRegistry.removals;
      final pending = removals.pending[userId];
      final missing = currentDeviceId;
      if (userId != null &&
          pending != null &&
          missing == null &&
          !removals.removed.contains(userId) &&
          !devices.any((device) => device.deviceId == pending) &&
          _deviceRevocationCommand == null) {
        // The server carried out the request. Keep the cleanup obligation
        // across a live tunnel, an explicit stop and a window restart.
        removals.removed.add(userId);
        await _saveDeviceRemovals();
        if (!current()) return;
      }
      if (missing != null && _deviceRegistry.current == null) {
        if (_isRevokingCurrentDevice) return;
        final owner = await _enrolledDevice();
        if (!current()) return;
        if (userId != null &&
            (owner?.accountId == userId || pending == missing) &&
            _profiles.release?.deviceId != missing) {
          removals.removed.add(userId);
          if (!await _saveDeviceRemovals()) {
            // Preserve the durable owner and binding so the next launch
            // can still verify their absence and retry this write.
            if (!current()) return;
            currentDeviceId = null;
            _deviceRegistry.bindingUnknown = true;
            deviceErrorMessage = AppController._localCleanupWarningMessage;
            if (removals.deferredReadable) {
              removals.deferred.add(userId);
              await _safe<void>(
                _store.saveDeferredDeviceRemovals(removals.deferred),
              );
            }
            return;
          }
          if (!current()) return;
          await _safe<void>(_store.clearDeviceEnrollment(userId));
          if (!current()) return;
        }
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
        }
        if (!current()) return;
      }
      if (pending != null && !isConnectionBusy) {
        await _finishDeferredDeviceRemoval();
        if (!current()) return;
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
      // Listeners must see the selection that belongs to this inventory,
      // even when no background profile preparation follows the refresh.
      _restoreStealthSelection();
      // The GET accompanying a refusal can still show the same spare places
      // as before it. Keep the refusal until a place actually opens up or
      // a subsequent refresh confirms capacity after the attempt.
      if (!isConnectionCommandRunning ||
          deviceLimit - devices.length > previousPlaces) {
        _clearResolvedDeviceLimit();
      }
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
      final epoch = _session.epoch;
      final userId = profile?.userId;
      final local = currentDeviceId == deviceId;
      if (local) _joinSharedStop(_StopReason.localCleanup);
      final queued = running
          .then<void>((_) {}, onError: (Object _) {})
          .then<DeviceRevocationResult>((_) {
            if (!_isCurrentSession(epoch, userId) ||
                (currentDeviceId == deviceId) != local) {
              return DeviceRevocationResult.failed;
            }
            return _revokeDeviceById(deviceId);
          });
      return local ? queued.whenComplete(_leaveSharedStop) : queued;
    }
    if (_disposed ||
        _session.isSigningOut ||
        _deviceRegistry.cleanup != null ||
        _isInstallingUpdate) {
      return Future.value(DeviceRevocationResult.failed);
    }
    if (_deviceRegistry.bindingUnknown) {
      deviceErrorMessage = AppController._deviceStorageError;
      _notify();
      return Future.value(DeviceRevocationResult.failed);
    }
    // Reserve the native lifecycle before reading the token or issuing DELETE.
    final revokingCurrentDevice = deviceId == currentDeviceId;
    if (revokingCurrentDevice) _joinSharedStop(_StopReason.localCleanup);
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
        if (revokingCurrentDevice) _leaveSharedStop();
        _deviceStopPending = false;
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
    // Quit must wait even while the journal of the accepted removal is
    // being saved, before the native disconnect can be sent.
    _deviceStopPending =
        revokingCurrentDevice && PlatformFeatures.interfaceDrivesDisconnect;
    if (_isCurrentSession(sessionEpoch, userId)) {
      _deviceRegistry.invalidateSnapshots();
      if (userId != null) {
        _deviceRegistry.revokedAt[(userId, deviceId)] =
            _deviceRegistry.mutationEpoch;
      }
      // The server's confirmed outcome cannot be undone by a disk or native
      // cleanup failure. Update the visible account list immediately.
      _deviceRegistry.removeLocally(deviceId);
      _clearResolvedDeviceLimit();
      _notify();
    }
    if (!revokingCurrentDevice) return DeviceRevocationResult.revoked;
    // The server no longer accepts this PC's identity, whatever happened to
    // the session while the request was in flight: its tunnel, identity and
    // binding are cleaned up, and the state settled, in every case.
    final cleanedUp = await _forgetRevokedLocalDevice(deviceId, userId!);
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
    if (profile == null || token == null || userId == null) {
      deviceErrorMessage =
          'Connectez-vous à votre compte pour gérer vos appareils.';
      _notify();
      return false;
    }
    deviceErrorMessage = null;
    _pendingSignIn = null;
    _notify();
    final removals = _deviceRegistry.removals;
    final removingLocal = _isRevokingCurrentDevice;
    final alreadyPending = removals.pending[userId] == deviceId;
    var uncertainEnrollment = false;
    if (!removingLocal &&
        currentDeviceId == null &&
        !removals.removed.contains(userId)) {
      // The service may already have published our first device even if
      // the POST answer never reaches us. A DELETE on that row must also
      // protect against a later automatic enrollment under a different key.
      try {
        final enrollment = await _store.pendingDeviceEnrollment(userId);
        if (!_isCurrentSession(sessionEpoch, userId)) return false;
        uncertainEnrollment = enrollment != null && currentDeviceId == null;
      } catch (_) {
        deviceErrorMessage = AppController._deviceStorageError;
        _notify();
        return false;
      }
    }
    void undoIntent() {
      if (uncertainEnrollment) {
        removals.provisional.remove(userId);
        removals.removed.remove(userId);
      } else {
        removals.pending.remove(userId);
      }
    }

    final newIntent = (removingLocal && !alreadyPending) || uncertainEnrollment;
    if (newIntent) {
      if (uncertainEnrollment) {
        removals.provisional.add(userId);
        removals.removed.add(userId);
      } else {
        removals.pending[userId] = deviceId;
      }
      if (!await _saveDeviceRemovals()) {
        undoIntent();
        deviceErrorMessage = AppController._deviceStorageError;
        _notify();
        return false;
      }
      if (!_isCurrentSession(sessionEpoch, userId)) return false;
    }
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
      if (newIntent && error is ApiException && _refusedByService(error)) {
        undoIntent();
        await _saveDeviceRemovals();
      }
      if (!_isCurrentSession(sessionEpoch, userId)) return false;
      if (!removingLocal &&
          (error is! ApiException || !_refusedByService(error))) {
        _deviceRegistry.invalidateSnapshots();
        _deviceRegistry.uncertainRevocations[(userId, deviceId)] =
            _deviceRegistry.mutationEpoch;
      }
      if (error is ApiException &&
          error.isUnauthorized &&
          !_hasLocalApiCause(error)) {
        await _expireLocalSession();
        return false;
      }
      deviceErrorMessage = 'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.';
      _notify();
      return false;
    }
  }

  Future<bool> _eraseDeviceIdentity() async {
    var succeeded = true;
    for (final erase in [
      _wireguard.resetIdentity,
      // A temporarily absent runtime does not establish that the account's
      // protected key has been erased.
      _wireguard.resetAmneziaWgIdentity,
      _openVpn.deleteProfile,
    ]) {
      try {
        await erase();
      } catch (_) {
        succeeded = false;
      }
    }
    return succeeded;
  }

  /// Never erase a replacement device's keys, or the keys of the account
  /// that signed in while the removal was pending.
  Future<void> _finishDeferredDeviceRemoval() async {
    final running = _deviceRegistry.cleanup;
    if (running != null) return running;
    final account = profile?.userId;
    final removals = _deviceRegistry.removals;
    if (account == null ||
        !removals.removed.contains(account) ||
        !removals.pending.containsKey(account) ||
        currentDeviceId != null ||
        _deviceRegistry.bindingUnknown ||
        _nativeOwnedByAnotherUser ||
        _runtimeVerificationPending ||
        activeProtocol != null ||
        requiresExplicitDisconnect ||
        restartsOnDemand ||
        _isRevokingCurrentDevice ||
        _disposed) {
      return;
    }
    final completion = Completer<void>();
    _deviceRegistry.cleanup = completion.future;
    try {
      if (await _eraseDeviceIdentity()) {
        removals.pending.remove(account);
        if (await _saveDeviceRemovals()) return;
      }
      deviceErrorMessage = AppController._localCleanupWarningMessage;
    } finally {
      _deviceRegistry.cleanup = null;
      completion.complete();
    }
  }

  /// Stops both tunnels, erases this PC's WireGuard identity and OpenVPN
  /// profile, then forgets the binding of the revoked [deviceId]. The final
  /// VPN state is the native one, read again: never a leftover
  /// `disconnecting`. Returns whether every local step succeeded.
  Future<bool> _forgetRevokedLocalDevice(
    String deviceId,
    String account,
  ) async {
    var cleanupFailed = false;
    Future<void> cleanup(Future<void> Function() action) async {
      try {
        await action();
      } catch (_) {
        cleanupFailed = true;
      }
    }

    final removals = _deviceRegistry.removals;
    removals.removed.add(account);
    // The pending intent already survives a restart. Confirm it before
    // clearing the owner, even if key deletion has to be retried later.
    await _saveDeviceRemovals();
    _noteUserStop();
    _cancelStartupAutoConnect();
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    final running = _invalidateConnectionOperation(
      state: VpnStatus.disconnecting,
    );
    await _endCancelledCommand(running);
    if (_disposed) return false;
    await cleanup(() => _disconnectActiveTunnel(explicit: true));
    if (!cleanupFailed && !await _eraseDeviceIdentity()) cleanupFailed = true;
    // No command can begin while this device is being removed, so this
    // read settles the state the invalidation above left in `disconnecting`.
    await _restoreNetworkStateAfterFailedDisconnect(
      activeProtocol,
      beforeStop: _sharedStop?.beforeStop,
    );
    if (_disposed) return false;
    errorMessage = killSwitchReleaseNotice ?? errorMessage;
    if (currentDeviceId == null || currentDeviceId == deviceId) {
      _deviceRegistry.owner = null;
      await cleanup(_store.clearDeviceOwner);
      await cleanup(() => _store.clearDeviceEnrollment(account));
      currentDeviceId = null;
      _amneziaWgProfile = null;
      realDeviceLocation = null;
      await cleanup(_store.clearCurrentDeviceId);
    }
    _migration.clear();
    await cleanup(_store.clearLocationMigration);
    if (!cleanupFailed) removals.pending.remove(account);
    if (!await _saveDeviceRemovals()) cleanupFailed = true;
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
    final epoch = _session.epoch;
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        _deviceRegistry.cleanup != null ||
        _isInstallingUpdate ||
        activeProfile == null ||
        runtimeOwnedByAnotherUser) {
      return DeviceForgetResult.failed;
    }
    if (_deviceRegistry.bindingUnknown) {
      deviceErrorMessage = AppController._deviceStorageError;
      _notify();
      return DeviceForgetResult.failed;
    }
    if (currentDeviceId == null) await _endFirstEnrollment();
    final account = activeProfile.userId;
    if (!_isCurrentSession(epoch, account) || _deviceRegistry.bindingUnknown) {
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
            bool current() =>
                _isCurrentSession(epoch, account) &&
                _acceptConnectionOperation(operationId) &&
                currentDeviceId == null &&
                !_deviceRegistry.bindingUnknown;
            // A request whose answer was lost can still occupy a place
            // on the account. Never silently enroll a replacement key.
            final removals = _deviceRegistry.removals;
            removals.provisional.remove(account);
            removals.removed.add(account);
            deviceErrorMessage = null;
            final saved = await _saveDeviceRemovals();
            if (!saved || !current()) {
              await _restoreNetworkStateAfterFailedDisconnect(
                activeProtocol ?? _retainedProtectionProtocol,
                operationId: operationId,
                beforeStop: _sharedStop?.beforeStop,
              );
              if (!saved && current()) {
                deviceErrorMessage = AppController._deviceStorageError;
                _notify();
              }
              return;
            }
            _noteUserStop();
            _cancelAutomaticReconnect();
            _migration.reconnectProtocol = null;
            var cleanupFailed = false;
            try {
              await _disconnectActiveTunnel(explicit: true);
            } catch (_) {
              cleanupFailed = true;
            }
            await _restoreNetworkStateAfterFailedDisconnect(
              activeProtocol ?? _retainedProtectionProtocol,
              operationId: operationId,
              beforeStop: _sharedStop?.beforeStop,
            );
            if (!current()) return;
            // An identity is erased only once its tunnel is confirmed down.
            if (!cleanupFailed && vpnStatus == VpnStatus.disconnected) {
              try {
                await _store.clearDeviceOwner();
                if (!current()) return;
                // This journal can only be replayed with the original keys.
                await _store.clearDeviceEnrollment(account);
              } catch (_) {
                if (current()) {
                  deviceErrorMessage = AppController._deviceStorageError;
                  _notify();
                }
                return;
              }
              if (!current()) return;
              _deviceRegistry.owner = null;
              cleanupFailed = !await _eraseDeviceIdentity();
            } else {
              cleanupFailed = true;
            }
            localCleanupFailed = cleanupFailed;
            ran = true;
          },
          initialState: VpnStatus.disconnecting,
          // Like the revocation of this device, this stop is not cancellable.
          cancellable: false,
        ),
      );
      if (!ran) return DeviceForgetResult.failed;
    }
    if (_disposed) return DeviceForgetResult.failed;
    if (profile?.userId == activeProfile.userId) await _signOut();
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
    final sharedStop = _sharedStop;
    final beforeStop = sharedStop?.beforeStop ?? trafficSampleKey;
    final foreignAtRequest = usesAnotherAccountsVpn;
    final cancelling = _connectionCommandCancellable;
    final displayed = _displayedTunnel;
    final lastSeen = _lastVisibleLocalTunnel;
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
      await _deviceRegistry.cleanup;
      // A joined operation may have already stopped the original VPN, or
      // been refused. The account transition must never issue a second stop.
      var preserveSharedVpn =
          foreignAtRequest ||
          usesAnotherAccountsVpn ||
          sharedStop?.release != null;
      final protocolToDisconnect = _runtimeVerificationPending
          ? null
          : await _protocolRequiringDisconnect();
      if (protocolToDisconnect != null &&
          PlatformFeatures.sharedVpnConfiguration) {
        final lastOwner = await _networkProtectionOwner();
        // A failed snapshot may leave only a presence bit. That cannot
        // authorize a sign-out to stop a VPN shared by other Mac users.
        preserveSharedVpn =
            preserveSharedVpn ||
            usesAnotherAccountsVpn ||
            AppController._nativeOwners.any(
              (owner) => _nativeProtectionStates[owner] == null,
            ) ||
            (lastOwner != null &&
                lastOwner.nativeOwner != protocolToDisconnect.nativeOwner);
      }
      if (!preserveSharedVpn) _noteUserStop();
      if (preserveSharedVpn) {
        // macOS: the VPN of another account of this Mac, which only an
        // explicit Disconnect stops from here.
        await _loadTunnelState(observationOnly: true, beforeStop: beforeStop);
      } else if (protocolToDisconnect != null) {
        // The last observation could still be idle when sign-out began.
        // Quit must wait for this newly discovered tunnel or rule too.
        if (PlatformFeatures.interfaceDrivesDisconnect && !_disposed) {
          _transitionConnection(null, VpnStatus.disconnecting);
          _notify();
        }
        _killSwitchReleaseRefused = false;
        try {
          if (PlatformFeatures.protocolsShareSession) {
            // A sign-out is local, even during a prior cancellation. Ask
            // for one owner-checked stop across both possible families.
            await _disconnectProtocol(
              protocolToDisconnect,
              shared: _SharedStop(
                _StopScope.local,
                displayed,
                beforeStop,
                lastSeen: lastSeen,
                cancelling: cancelling,
              ),
            );
            await _confirmNativeDisconnect();
          } else if (_disconnectUnconfirmed) {
            await _disconnectActiveTunnel();
          } else {
            await _disconnectProtocol(protocolToDisconnect);
          }
          _markNativeDisconnected();
        } catch (_) {
          await _restoreNetworkStateAfterFailedDisconnect(
            protocolToDisconnect,
            beforeStop: beforeStop,
          );
        }
      } else if (!_runtimeVerificationPending) {
        await _restoreNetworkStateAfterFailedDisconnect(
          null,
          beforeStop: beforeStop,
        );
      }
      if (!preserveSharedVpn) await _finishDeferredDeviceRemoval();
      // Account switches can replace the last owner evidence, especially
      // on platforms retaining one device. Retry the withdrawal first.
      if (_deviceRegistry.removals.needsWrite) await _saveDeviceRemovals();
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
      _deviceRegistry.legacyBinding = null;
      try {
        await _store.clearCurrentDeviceId();
        _deviceRegistry.bindingUnknown = false;
      } catch (_) {
        _deviceRegistry.bindingUnknown = true;
      }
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
