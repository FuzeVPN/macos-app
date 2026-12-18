// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

extension AmneziaWgFlow on AppController {
  Future<bool> _checkAmneziaWgDeviceLocation(
    String token,
    int? operationId,
  ) async {
    if (currentDeviceId == null) return true;
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (devicesReachable &&
        (currentDeviceId == null ||
            _deviceRegistry.current?.location?.id == _requestedLocation?.id)) {
      return true;
    }
    // The API attaches AmneziaWG on the device's own server only. A device
    // that still sits elsewhere, its profile already given back, moves
    // with its WireGuard registration first.
    if (devicesReachable &&
        !currentDeviceHasAmneziaWgProfile &&
        await _moveDeviceToRequestedLocation(token, operationId)) {
      return true;
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (vpnStatus != VpnStatus.error) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = devicesReachable
          ? AppController._locationChangeFailedMessage
          : deviceErrorMessage;
    }
    _notify();
    return false;
  }

  /// Moves this device to the requested server the way a WireGuard
  /// connection does, without starting a tunnel. A failure is reported by
  /// the regular enrollment handler.
  Future<bool> _moveDeviceToRequestedLocation(
    String token,
    int? operationId,
  ) async {
    final userId = profile?.userId;
    final target = _requestedLocation;
    if (userId == null ||
        target == null ||
        !target.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return false;
    }
    bool current() => _acceptConnectionOperation(operationId);
    try {
      final publicKey = await _wireguard.getOrCreatePublicKey(
        accountId: userId,
      );
      if (!current()) return false;
      _deviceRegistry.invalidateSnapshots();
      final registration = await _registerDevice(
        token: token,
        publicKey: publicKey,
        operationId: operationId,
      );
      if (registration == null || !current()) return false;
      final configuration = registration.configuration;
      currentDeviceId = configuration.deviceId;
      if (!await _saveDeviceBinding(
        configuration.deviceId,
        protocol: VpnProtocol.wireGuard,
        operationId: operationId,
      )) {
        return false;
      }
      if (!current()) return false;
      realDeviceLocation = target;
      if (_supportsPreparedProfiles) {
        await _rememberActivation(publicKey, configuration);
      }
      return current();
    } on ApiException catch (error) {
      if (!current()) return false;
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: false,
        operationId: operationId,
      );
      return false;
    } on PlatformException {
      return false;
    }
  }

  Future<void> _refreshCurrentAmneziaWgProfile(
    String token, {
    int? expectedRefreshEpoch,
  }) async {
    final deviceId = currentDeviceId;
    final refreshEpoch = expectedRefreshEpoch ?? _deviceRegistry.refreshEpoch;
    if (deviceId == null || refreshEpoch != _deviceRegistry.refreshEpoch) {
      return;
    }
    final advertised = _deviceRegistry.current?.hasAmneziaWgProfile == true;
    // Keep positive evidence across a read failure. A previous 404, however,
    // cannot attest that the profile is still absent on the next attempt.
    if (advertised) {
      _amneziaWgProfile = (deviceId: deviceId, present: true);
    } else if (_currentAmneziaWgPresence == false) {
      _amneziaWgProfile = null;
    }
    if (!_amneziaWgRuntimeAvailable) return;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final mutationEpoch = _deviceRegistry.mutationEpoch;
    final presenceBeforeRead = _currentAmneziaWgPresence;
    final cached = _stealth.cache?.amneziaWg;
    void discardObsoleteProfile() {
      final activation = _stealth.cache;
      if (cached == null ||
          cached.deviceId != deviceId ||
          activation == null ||
          !identical(activation.amneziaWg, cached)) {
        return;
      }
      // Only a definitive refusal or an activating peer invalidates the
      // snapshot. A temporary outage must preserve offline reconnection.
      unawaited(
        _safe<void>(
          _storeStealthActivation(activation.withAmnezia(null, null)),
        ),
      );
      _scheduleStealthRefresh();
    }

    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        currentDeviceId == deviceId &&
        refreshEpoch == _deviceRegistry.refreshEpoch &&
        _deviceRegistry.mutationEpoch == mutationEpoch;
    try {
      final result = await _api.getAmneziaWgProfile(
        token: token,
        deviceId: deviceId,
      );
      if (!current()) return;
      _amneziaWgProfile = (deviceId: deviceId, present: true);
      if (!result.ready) discardObsoleteProfile();
    } on ApiException catch (error) {
      _recordAmneziaWgApiFailure('profile_read_failed', error);
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        await _expireLocalSession();
        return;
      }
      // Background preparation may have attached a profile while this
      // earlier GET was outstanding. Its 404 predates that attachment.
      if (!advertised &&
          _currentAmneziaWgPresence == presenceBeforeRead &&
          error.observedHttpStatus == HttpStatus.notFound) {
        _amneziaWgProfile = (deviceId: deviceId, present: false);
        discardObsoleteProfile();
      }
    } catch (error) {
      // An unreadable profile does not confirm its absence.
      _traceControllerFailure('devices', 'amneziawg_profile_refresh', error);
    }
  }

  /// Only the first manual connection may provision a new logical device.
  /// Preparation always supplies an id and attaches to that exact device.
  Future<({AmneziaWgProfile profile, String publicKey, bool restored})?>
  _requestAmneziaProfile({
    required String token,
    required String userId,
    required String? deviceId,
    required Location location,
    required bool Function() current,
  }) async {
    if (!current()) return null;
    var restored = false;
    final publicKey = await _wireguard.getOrCreateAmneziaWgPublicKey(userId);
    if (!current()) return null;
    final name = deviceId == null ? await _deviceRegistry.name() : null;
    if (!current()) return null;
    // A location that announces IPv6 for AmneziaWG receives a dual-stack
    // request. With the same key it also adds IPv6 to an IPv4 profile.
    var dualStack = location.amneziaWgDualStack;
    var familiesChanged = false;
    var nodeWaits = 0;
    AmneziaWgProfile enrolled;
    while (true) {
      try {
        enrolled = deviceId == null
            ? await _api.createAmneziaWgDevice(
                token: token,
                name: name!,
                publicKey: publicKey,
                locationId: location.id,
                dualStack: dualStack,
              )
            : await _api.attachAmneziaWgProfile(
                token: token,
                deviceId: deviceId,
                publicKey: publicKey,
                locationId: location.id,
                dualStack: dualStack,
              );
        break;
      } on ApiException catch (error) {
        if (!current()) return null;
        final status = error.observedHttpStatus;
        if (dualStack &&
            !familiesChanged &&
            status == HttpStatus.serviceUnavailable &&
            error.errorCode == 'ipv6_unavailable') {
          // The node lost its IPv6 exit after the catalogue was read. A
          // device without a dual-stack profile may still take IPv4, and
          // the service then keeps native IPv6 blocked.
          familiesChanged = true;
          dualStack = false;
          unawaited(refreshLocations());
          await DiagnosticLog.record(
            area: 'network',
            event: 'ipv6_enrollment_fallback',
            code: 'ipv6_unavailable',
          );
          if (!current()) return null;
          continue;
        }
        if (!dualStack &&
            status == HttpStatus.conflict &&
            error.errorCode == 'amneziawg_ipv6_profile_locked') {
          // This device already holds a dual-stack profile, which never
          // shrinks to IPv4: read it back and keep both routes protected.
          restored = true;
          if (deviceId != null) {
            enrolled = await _api.getAmneziaWgProfile(
              token: token,
              deviceId: deviceId,
              locationId: location.id,
            );
            break;
          }
          // Without a known device, only the same key restores it.
          if (!familiesChanged) {
            familiesChanged = true;
            dualStack = true;
            continue;
          }
        }
        // The API answers a short lock or allocation wait on the node with
        // 503 and a brief Retry-After. The same key and device make the
        // repeated request restore the same profile.
        final retryAfter = error.retryAfterSeconds;
        if (nodeWaits >= AppController._amneziaWgEnrollmentRetries ||
            status != HttpStatus.serviceUnavailable ||
            error.errorCode != 'node_unavailable' ||
            retryAfter == null ||
            retryAfter < 1 ||
            retryAfter > 5) {
          rethrow;
        }
        nodeWaits++;
        await Future<void>.delayed(Duration(seconds: retryAfter));
        if (!current()) return null;
      }
    }
    if (!current()) return null;
    return (profile: enrolled, publicKey: publicKey, restored: restored);
  }

  Future<AmneziaWgConfiguration?> _awaitAmneziaActivation(
    AmneziaWgProfile enrolled, {
    required String token,
    required Location location,
    required bool Function() current,
  }) async {
    final activation = Stopwatch()..start();
    final deviceId = enrolled.deviceId;
    const activationBudget = Duration(seconds: 30);
    while (!enrolled.ready && current()) {
      final retry = Duration(seconds: max(1, enrolled.retryAfterSeconds));
      if (activation.elapsed + retry >= activationBudget) break;
      await Future<void>.delayed(retry);
      if (!current()) return null;
      final remaining = activationBudget - activation.elapsed;
      if (remaining <= Duration.zero) return null;
      try {
        enrolled = await _api
            .getAmneziaWgProfile(
              token: token,
              deviceId: deviceId,
              locationId: location.id,
            )
            .timeout(remaining);
      } on TimeoutException {
        return null;
      }
      if (enrolled.deviceId != deviceId || enrolled.locationId != location.id) {
        throw const FormatException('Invalid AmneziaWG profile.');
      }
    }
    if (!current()) return null;
    return enrolled.configuration;
  }

  void _noteAmneziaEnrollmentFailure(String userId, ApiException error) {
    _recordAmneziaWgApiFailure('api_enrollment_failed', error);
    final retryAfter = error.retryAfterSeconds;
    if (error.observedHttpStatus == HttpStatus.tooManyRequests &&
        retryAfter != null &&
        retryAfter > 0) {
      _amneziaWgRetry = (
        userId: userId,
        until: _now().add(Duration(seconds: retryAfter)),
      );
    }
  }

  /// Preparation never consumes a quota slot or withdraws an inactive profile.
  /// The caller stores the configuration with the matching WireGuard binding.
  Future<({AmneziaWgConfiguration configuration, String publicKey})?>
  _prepareAmneziaForDevice({
    required String token,
    required String userId,
    required String deviceId,
    required Location location,
    required bool Function() current,
    bool identityWasReset = false,
  }) async {
    final retry = _amneziaWgRetry;
    if (retry != null &&
        retry.userId == userId &&
        _now().isBefore(retry.until)) {
      return null;
    }
    bool bound() =>
        current() &&
        currentDeviceId == deviceId &&
        profile?.userId == userId &&
        (realDeviceLocation == null || realDeviceLocation!.id == location.id);
    try {
      final result = await _requestAmneziaProfile(
        token: token,
        userId: userId,
        deviceId: deviceId,
        location: location,
        current: bound,
      );
      if (!bound() || result == null) return null;
      final enrolled = result.profile;
      if (enrolled.deviceId != deviceId || enrolled.locationId != location.id) {
        throw const FormatException('Invalid AmneziaWG profile.');
      }
      _amneziaWgProfile = (deviceId: deviceId, present: true);
      final configuration = await _awaitAmneziaActivation(
        enrolled,
        token: token,
        location: location,
        current: bound,
      );
      if (!bound() || configuration == null) return null;
      _profiles.renewedFor = null;
      return (configuration: configuration, publicKey: result.publicKey);
    } on ApiException catch (error) {
      if (!bound()) return null;
      _noteAmneziaEnrollmentFailure(userId, error);
      if (error.observedHttpStatus == HttpStatus.conflict &&
          error.errorCode == 'amneziawg_profile_exists') {
        _amneziaWgProfile = (deviceId: deviceId, present: true);
      }
      if (!identityWasReset &&
          _profiles.renewedFor != deviceId &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          activeProtocol != VpnProtocol.amneziaWg) {
        // The account no longer accepts this AmneziaWG key and no tunnel
        // uses it. Like WireGuard during a connection, the profile gets a
        // new pair instead of staying out of reach, once per device until
        // a profile is attached.
        _profiles.renewedFor = deviceId;
        await _safe<void>(_wireguard.resetAmneziaWgIdentity(accountId: userId));
        if (!bound()) return null;
        return _prepareAmneziaForDevice(
          token: token,
          userId: userId,
          deviceId: deviceId,
          location: location,
          current: current,
          identityWasReset: true,
        );
      }
      rethrow;
    }
  }

  Future<void> _enrollAndConnectAmneziaWg(
    String token, {
    required bool identityWasReset,
    bool allowProfileRelease = true,
    int? operationId,
  }) async {
    final userId = profile!.userId;
    final location = _requestedLocation!;
    final sessionEpoch = _session.epoch;
    bool current() =>
        _isCurrentSession(sessionEpoch, userId) &&
        _acceptConnectionOperation(operationId);
    if (!current()) return;
    _deviceRegistry.invalidateSnapshots();
    try {
      final deviceId = currentDeviceId;
      // A profile this attempt creates is withdrawn again when its first
      // connection fails. One the server already held is kept.
      final mayCreate = deviceId == null
          ? devicesReachable
          : _currentAmneziaWgPresence == false;
      final result = await _requestAmneziaProfile(
        token: token,
        userId: userId,
        deviceId: deviceId,
        location: location,
        current: current,
      );
      if (!current() || result == null) return;
      final enrolled = result.profile;
      // Even a POST with no local binding can restore a device by key.
      final profileIsNew =
          mayCreate &&
          !result.restored &&
          enrolled.createdByRequest &&
          (deviceId != null ||
              !devices.any((device) => device.deviceId == enrolled.deviceId));
      // Keep the new binding even if server activation takes longer than
      // this attempt. A later attempt attaches to the same logical device.
      currentDeviceId = enrolled.deviceId;
      _amneziaWgProfile = (deviceId: enrolled.deviceId, present: true);
      // The user explicitly requested this profile again after removing it.
      _profiles.removedAt = null;
      realDeviceLocation = location;
      if (!await _saveDeviceBinding(
        enrolled.deviceId,
        protocol: VpnProtocol.amneziaWg,
        operationId: operationId,
      )) {
        return;
      }

      final configuration = await _awaitAmneziaActivation(
        enrolled,
        token: token,
        location: location,
        current: current,
      );
      if (!current()) return;
      if (configuration == null) {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = 'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.';
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _knownTunnelLocationIds.remove(VpnProtocol.amneziaWg);
      _notify();
      try {
        await _wireguard.connectAmneziaWg(configuration, accountId: userId);
      } on PlatformException catch (error) {
        if (!current() ||
            error.code == connectionCancelledCode ||
            error.code == 'runtime_owned_by_another_user') {
          rethrow;
        }
        // A lost broker reply does not tell us whether the tunnel started.
        // Neither an ambiguous failure nor a failed status read permits a
        // destructive cleanup. An idle, prepared owner can still report AWG.
        final connected = await _safe(
          _observeAmneziaWgConnection().timeout(const Duration(seconds: 4)),
        );
        if (!current()) return;
        if (connected == true) {
          if (_markNativeConnected(
            VpnProtocol.amneziaWg,
            operationId: operationId,
            cached: true,
          )) {
            _scheduleProfilePreparation();
          }
          return;
        }
        if (profileIsNew &&
            connected == false &&
            const {
              'tunnel_handshake_timeout',
              'tunnel_failure',
              'runtime_unavailable',
              'key_unavailable',
              'storage_failure',
              'permission_denied',
              'invalid_configuration',
              'network_protection_failed',
            }.contains(error.code)) {
          await _withdrawUnusedAmneziaWgProfile(
            token,
            deviceId: enrolled.deviceId,
            userId: userId,
            deviceIsNew: deviceId == null,
            current: current,
          );
        }
        rethrow;
      }
      if (!current()) return;
      if (_markNativeConnected(
        VpnProtocol.amneziaWg,
        operationId: operationId,
      )) {
        _scheduleProfilePreparation();
      }
    } on ApiException catch (error) {
      if (!current()) return;
      _noteAmneziaEnrollmentFailure(userId, error);
      final capacityIssue = _locationCapacityIssue(error);
      if (capacityIssue != null) {
        _transitionConnection(operationId, VpnStatus.error);
        deviceEnrollmentIssue = capacityIssue;
        _refreshAfterCapacityRejection(capacityIssue, location);
        return;
      }
      switch (error.errorCode) {
        case 'amneziawg_profile_exists'
            when error.observedHttpStatus == HttpStatus.conflict:
          if (currentDeviceId case final id?) {
            _amneziaWgProfile = (deviceId: id, present: true);
          }
          // The profile on the server belongs to a key this device no
          // longer has. Give it back, then enroll the current key once.
          if (allowProfileRelease &&
              await _releaseAmneziaWgLock(token, current: current)) {
            await _enrollAndConnectAmneziaWg(
              token,
              identityWasReset: identityWasReset,
              allowProfileRelease: false,
              operationId: operationId,
            );
            return;
          }
          if (!current()) return;
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = AppController._amneziaWgConnectionFailedMessage;
          return;
        // The dual-stack profile of this key waits for the node's IPv6 exit
        // and could not be read back. It is never reduced to IPv4.
        case 'amneziawg_ipv6_profile_locked'
            when error.observedHttpStatus == HttpStatus.conflict:
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = 'Le profil AmneziaWG est en cours d’activation. Réessayez dans quelques instants.';
          return;
        case 'device_location_locked'
            when error.observedHttpStatus == HttpStatus.conflict:
          // The connection start has already given back a profile that
          // held another server: what locks the device now is a server
          // change that has not finished yet.
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = 'Le changement de serveur est en cours. Réessayez dans quelques instants.';
          return;
        // The catalogue that offered this location is stale.
        case 'amneziawg_version_unsupported'
            when error.observedHttpStatus == HttpStatus.conflict:
          unawaited(refreshLocations());
        case 'ipv6_unavailable'
            when error.observedHttpStatus == HttpStatus.serviceUnavailable:
          unawaited(refreshLocations());
        case 'invalid_amneziawg_profile':
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = 'Le profil AmneziaWG reçu est invalide.';
          return;
      }
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
    } on FormatException {
      if (!current()) return;
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Le profil AmneziaWG reçu est invalide.';
    }
  }

  Future<bool?> _observeAmneziaWgConnection() async {
    final connected = await _wireguard.isConnected();
    final backend = await _wireguard.activeProtocol();
    if (backend == VpnProtocol.amneziaWg) return connected;
    if (backend == null && !connected) return false;
    return null;
  }

  /// Withdraws a profile whose first connection failed. Left in place, it
  /// locks the device to this server and refuses a WireGuard enrollment to a
  /// device that has no other profile. Best effort: a profile the server
  /// keeps is given back by the next server change.
  Future<void> _withdrawUnusedAmneziaWgProfile(
    String token, {
    required String deviceId,
    required String userId,
    required bool deviceIsNew,
    required bool Function() current,
  }) async {
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
    } catch (error) {
      if (error is ApiException) {
        _recordAmneziaWgApiFailure('profile_revocation_failed', error);
        if (current() && error.isUnauthorized && !_hasLocalApiCause(error)) {
          await _expireLocalSession();
        }
      }
      return;
    }
    if (!current()) return;
    _deviceRegistry.invalidateSnapshots();
    _amneziaWgProfile = (deviceId: deviceId, present: false);
    // The next profile needs a new pair. The failed tunnel has stopped, and
    // the reset leaves its network protection in place.
    await _safe<void>(_wireguard.resetAmneziaWgIdentity(accountId: userId));
    // A device that held this profile alone has given its place back.
    if (deviceIsNew && current() && currentDeviceId == deviceId) {
      await _forgetCurrentDeviceBinding();
    }
  }

  Future<void> _retryAfterAmneziaWgIdentityReset(int operationId) async {
    final userId = profile?.userId;
    if (userId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      return;
    }
    try {
      await _wireguard.resetAmneziaWgIdentity(accountId: userId);
      if (!_acceptConnectionOperation(operationId)) return;
      await _startDeviceConnection(
        identityWasReset: true,
        forcedProtocol: VpnProtocol.amneziaWg,
        operationId: operationId,
      );
    } on PlatformException {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      errorMessage =
          'L’identité VPN de cet appareil n’a pas pu être réinitialisée.';
      await _restoreRetainedNetworkProtection(operationId: operationId);
      _notify();
    }
  }

  void _recordAmneziaWgApiFailure(String event, ApiException error) {
    final requestId = error.serverRequestId;
    if (requestId == null) return;
    unawaited(
      DiagnosticLog.record(
        area: 'amneziawg',
        event: event,
        httpStatus: error.observedHttpStatus,
        serverRequestId: requestId,
      ),
    );
  }

  /// Gives back the AmneziaWG profile that ties this device to its server,
  /// so that a server change the user asked for can go ahead. Nobody has to
  /// remove it by hand: the profile is attached again on the destination when
  /// AmneziaWG is next needed. The caller has stopped any AmneziaWG tunnel.
  Future<bool> _releaseAmneziaWgLock(
    String token, {
    required bool Function() current,
  }) async {
    final deviceId = currentDeviceId;
    final userId = profile?.userId;
    if (deviceId == null || userId == null || !current()) return false;
    try {
      _deviceRegistry.invalidateSnapshots();
      await _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId);
    } catch (error) {
      if (!current()) return false;
      if (error is ApiException) {
        _recordAmneziaWgApiFailure('profile_revocation_failed', error);
        if (error.isUnauthorized && !_hasLocalApiCause(error)) {
          await _expireLocalSession();
        }
      }
      return false;
    }
    if (!current() || currentDeviceId != deviceId) return false;
    _deviceRegistry.invalidateSnapshots();
    _amneziaWgProfile = (deviceId: deviceId, present: false);
    // Remembering the old server keeps the background preparation from
    // attaching the profile there again while the device is moving.
    _forgetPreparedAmnezia(removed: true);
    if (_automaticReconnectIntent == VpnProtocol.amneziaWg) {
      _cancelAutomaticReconnect();
    }
    // The next profile needs a new pair. The reset leaves any network
    // protection in place.
    await _safe<void>(_wireguard.resetAmneziaWgIdentity(accountId: userId));
    if (!current()) return false;
    // A device that held this profile alone is gone from the account: the
    // list says whether this one still has a server to leave.
    await refreshDevices();
    return current();
  }
}
