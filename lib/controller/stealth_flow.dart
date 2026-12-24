// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// No server completed the handshake of a tunnel.
const _tunnelUnanswered = 'tunnel_handshake_timeout';
const _stealthConnectionFailedMessage = 'La connexion en mode furtif a échoué.';
const _stealthRefreshPause = Duration(minutes: 5);

class _StealthState {
  String? version;
  StealthAvailability? availability;
  Future<void>? reading;
  bool unsupported = false;
  bool engineRejected = false;
  String? rejectedDevice;
  String? missingWireGuard;
  String? unavailableLocation;
  DateTime? retryAfter;
  // No renewal of the grant before this time, whatever its own date says.
  DateTime? nextRefresh;
  StealthCache? cache;
  Timer? timer;
  Future<void> writes = Future.value();

  bool get outdated =>
      engineRejected ||
      (availability?.available == true &&
          !availability!.supportsEngine(version ?? ''));
  bool get enabled => version != null && !unsupported && !outdated;
}

extension StealthFlow on AppController {
  String get _stealthUnavailableMessage => stealthUpdateRequired
      ? stealthUpdateRequiredMessage
      : 'Le mode furtif est indisponible.';

  bool get _canRequestStealth =>
      _stealth.enabled &&
      profile != null &&
      _stealth.availability?.available == true &&
      (_stealth.missingWireGuard == null ||
          currentDeviceId != _stealth.missingWireGuard) &&
      (currentDeviceId == null || currentDeviceId != _stealth.rejectedDevice);

  bool get _canOfferStealth =>
      _validStealthCache(_stealth.cache?.location) != null ||
      (_canRequestStealth &&
          (_stealth.availability!.locationIds.isNotEmpty ||
              currentDeviceId != null));

  StealthCache? _stealthActivation(Location? target) {
    if (!_stealth.enabled || currentDeviceId == _stealth.rejectedDevice) {
      return null;
    }
    return _boundActivation(target);
  }

  StealthCache? _boundActivation(Location? target) {
    final cache = _stealth.cache;
    if (cache == null ||
        target?.id != cache.location.id ||
        currentDeviceId != cache.configuration.deviceId ||
        (realDeviceLocation != null &&
            realDeviceLocation!.id != cache.location.id) ||
        (profile == null
            ? !savedSessionVerificationPending
            : profile!.userId != cache.accountId)) {
      return null;
    }
    return cache;
  }

  StealthCache? _validStealthCache(Location? target) {
    final cache = _stealthActivation(target);
    return cache?.grant?.validUntil.isAfter(_now()) == true ? cache : null;
  }

  bool _supportsStealth(Location location) {
    if (_validStealthCache(location) != null) return true;
    if (!_canRequestStealth || _stealth.unavailableLocation == location.id) {
      return false;
    }
    // Admission on a full node can close after this device was enrolled.
    if (currentDeviceId != null && _currentStealthLocation?.id == location.id) {
      return true;
    }
    return location.supportedProtocols.contains(VpnProtocol.wireGuard) &&
        _stealth.availability!.locationIds.contains(location.id);
  }

  Location? get _currentStealthLocation =>
      realDeviceLocation ??
      _deviceRegistry.current?.location ??
      _stealth.cache?.location;

  List<Location> get _stealthLocations {
    final current = _currentStealthLocation;
    return [
      ...locations.where(_supportsStealth),
      if (current != null &&
          !locations.any((item) => item.id == current.id) &&
          _supportsStealth(current))
        current,
    ];
  }

  void _restoreStealthSelection() {
    if (_stealth.cache case final cache? when selectedLocation == null) {
      if ((_unavailableLocationId == null ||
              _unavailableLocationId == cache.location.id) &&
          _keepsUnlistedLocation(cache.location)) {
        selectedLocation = cache.location;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
    }
    if (protocolPreference != VpnProtocolPreference.stealth ||
        selectedLocation != null ||
        !stealthAvailable) {
      return;
    }
    final wanted = _unavailableLocationId;
    final candidates = _stealthLocations;
    selectedLocation = wanted == null
        ? preferredLocation(candidates)
        : candidates.where((item) => item.id == wanted).firstOrNull;
    if (selectedLocation != null) {
      _locationSelectionUnavailable = false;
      _unavailableLocationId = null;
    }
  }

  Future<void> _loadStealthCache() async {
    if (!_supportsPreparedProfiles || currentDeviceId == null) return;
    final epoch = _session.epoch;
    final cache = await _safe(_store.stealthCache());
    if (_disposed ||
        epoch != _session.epoch ||
        cache == null ||
        cache.configuration.deviceId != currentDeviceId) {
      return;
    }
    _stealth.cache = cache;
    if (cache.amneziaRemoved) _profiles.removedAt = cache.location.id;
    if (cache.amneziaWg != null) {
      _amneziaWgProfile = (
        deviceId: cache.configuration.deviceId,
        present: true,
      );
    }
    if (activeProtocol == VpnProtocol.stealth) {
      _knownTunnelLocationIds[VpnProtocol.stealth] = cache.location.id;
      tunnelLocationId = cache.location.id;
    }
    _restoreStealthSelection();
    _scheduleStealthRefresh();
  }

  // Serialise invalidation with writes. A late refresh from a previous
  // account or node cannot recreate its grant after logout or migration.
  Future<void> _storeStealthActivation(StealthCache? cache) {
    _stealth.cache = cache;
    final write = _stealth.writes.then((_) async {
      if (cache == null) {
        await _store.clearStealthCache();
      } else if (identical(_stealth.cache, cache)) {
        await _store.saveStealthCache(cache);
      }
    });
    _stealth.writes = write.catchError((_) {});
    return write;
  }

  void _forgetStealthActivation() {
    _stealth.timer?.cancel();
    _stealth.unavailableLocation = null;
    _stealth.nextRefresh = null;
    if (_stealth.cache != null) {
      unawaited(_safe<void>(_storeStealthActivation(null)));
    }
  }

  void _resetStealthAccount() {
    _amneziaWgProfile = null;
    _profiles.removedAt = null;
    _profiles.preparing = null;
    _forgetStealthActivation();
    _stealth
      ..availability = null
      ..reading = null
      ..unsupported = false
      ..engineRejected = false
      ..retryAfter = null
      ..missingWireGuard = null
      ..rejectedDevice = null;
  }

  Future<void> refreshStealth() {
    final userId = profile?.userId;
    if (userId == null ||
        _disposed ||
        _session.isSigningOut ||
        _stealth.version == null) {
      return Future.value();
    }
    final pending = _stealth.reading;
    if (pending != null) return pending;
    final epoch = _session.epoch;
    final read = _readStealthAvailability(epoch, userId).whenComplete(() {
      if (_isCurrentSession(epoch, userId)) _stealth.reading = null;
    });
    return _stealth.reading = read;
  }

  /// The read made when the account was loaded can have failed: asks again
  /// before a connection to [target] that cannot do without the answer.
  Future<void> _readUnknownStealthAvailability(Location? target) async {
    if (!_stealthAvailabilityUnread ||
        (target != null && _supportsStealth(target))) {
      return;
    }
    await Future.any([refreshStealth(), _commandInterrupted]);
  }

  /// Whether the service has not said yet where Stealth is available, and can
  /// be asked.
  bool get _stealthAvailabilityUnread =>
      profile != null &&
      _stealth.enabled &&
      _stealth.availability == null &&
      (PlatformFeatures.apiUnderKillSwitch ||
          !_retainedProtectionBlocksTraffic);

  Future<void> _readStealthAvailability(int epoch, String userId) async {
    bool current() => _isCurrentSession(epoch, userId);
    try {
      final token = await _accessToken();
      if (!current() || token == null) return;
      final available = await _api.getStealth(token);
      if (!current()) return;
      _stealth
        ..availability = available
        ..unsupported = false
        ..unavailableLocation = null;
    } on ApiException catch (error) {
      if (!current() || _hasLocalApiCause(error)) return;
      if (error.isUnauthorized) {
        await _expireLocalSession();
        return;
      }
      if (error.statusCode != HttpStatus.notFound &&
          error.errorCode != 'account_login_required') {
        return;
      }
      _stealth.unsupported = true;
    } catch (_) {
      // A temporary failure changes neither admission nor a valid grant.
      return;
    }
    if (current()) {
      _restoreStealthSelection();
      _scheduleStealthRefresh();
      _notify();
    }
  }

  /// A regular registration also yields the activation a later switch to
  /// Stealth needs. Reuse an existing grant only for an identical binding.
  Future<StealthCache> _rememberActivation(
    String publicKey,
    DeviceConfiguration configuration, {
    Location? target,
  }) async {
    final location = target ?? _requestedLocation!;
    // The device has left the server its AmneziaWG profile was given back
    // on: preparation may attach one again, here or back there.
    if (_profiles.removedAt != location.id) _profiles.removedAt = null;
    final previous = _boundActivation(location);
    final same =
        previous != null &&
        previous.publicKey == publicKey &&
        _sameTunnel(previous.configuration, configuration);
    final cache = StealthCache(
      accountId: profile!.userId,
      publicKey: publicKey,
      location: location,
      configuration: configuration,
      amneziaWg: previous?.amneziaWg,
      amneziaPublicKey: previous?.amneziaPublicKey,
      amneziaRemoved: _profiles.removedAt == location.id,
      grant: same ? previous.grant : null,
      suppressEarlyRefresh: same && previous.suppressEarlyRefresh,
    );
    _stealth.timer?.cancel();
    _stealth.unavailableLocation = null;
    _stealth.missingWireGuard = null;
    await _safe<void>(_storeStealthActivation(cache));
    _scheduleStealthRefresh();
    return cache;
  }

  static bool _sameTunnel(DeviceConfiguration a, DeviceConfiguration b) =>
      a.endpoint == b.endpoint &&
      a.serverPublicKey == b.serverPublicKey &&
      a.address == b.address;

  bool _currentActivation(StealthCache cache) =>
      !_disposed &&
      identical(_stealthActivation(cache.location), cache) &&
      !_session.isSigningOut &&
      !isLocationMigrationActive;

  Future<StealthCache?> _issueStealth(
    StealthCache cache,
    String token, {
    bool afterFailure = false,
  }) async {
    if (!_currentActivation(cache) || !_canRequestStealth) return null;
    final delay = _stealth.retryAfter?.difference(_now());
    if (delay != null && delay > Duration.zero) {
      throw ApiException(
        statusCode: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: (delay.inMilliseconds + 999) ~/ 1000,
      );
    }
    final epoch = _session.epoch;
    bool current() =>
        _isCurrentSession(epoch, cache.accountId) &&
        _currentActivation(cache) &&
        _canRequestStealth;
    final deviceId = cache.configuration.deviceId;
    late final StealthGrant grant;
    try {
      grant = await _api.requestStealth(
        token,
        deviceId: deviceId,
        engineVersion: _stealth.version!,
      );
    } on ApiException catch (error) {
      if (!current()) return null;
      if (_hasLocalApiCause(error)) rethrow;
      if (error.statusCode == HttpStatus.notFound ||
          error.errorCode == 'device_not_wireguard' ||
          error.statusCode == HttpStatus.badRequest) {
        if (error.errorCode == 'device_not_wireguard') {
          _stealth.missingWireGuard = deviceId;
        } else {
          _stealth.rejectedDevice = deviceId;
        }
        if (cache.grant != null) {
          await _safe<void>(
            _storeStealthActivation(
              StealthCache(
                accountId: cache.accountId,
                publicKey: cache.publicKey,
                location: cache.location,
                configuration: cache.configuration,
                amneziaWg: cache.amneziaWg,
                amneziaPublicKey: cache.amneziaPublicKey,
                amneziaRemoved: cache.amneziaRemoved,
              ),
            ),
          );
          if (!_isCurrentSession(epoch, cache.accountId)) return null;
        }
      } else if (error.errorCode == 'stealth_engine_outdated') {
        _stealth.engineRejected = true;
      } else if (error.errorCode == 'stealth_unavailable') {
        _stealth.unavailableLocation = cache.location.id;
      } else if (error.errorCode == 'account_login_required') {
        _stealth.unsupported = true;
      } else {
        if (error.statusCode == HttpStatus.tooManyRequests) {
          _stealth.retryAfter = _now().add(
            Duration(seconds: max(1, error.retryAfterSeconds ?? 60)),
          );
        }
        rethrow;
      }
      _notify();
      return null;
    }

    if (!current() ||
        grant.deviceId != deviceId ||
        !grant.validUntil.isAfter(_now())) {
      return null;
    }
    final unchanged =
        afterFailure && cache.grant?.sameCredentials(grant) == true;
    final replacement = StealthCache(
      accountId: cache.accountId,
      publicKey: cache.publicKey,
      location: cache.location,
      configuration: cache.configuration,
      amneziaWg: cache.amneziaWg,
      amneziaPublicKey: cache.amneziaPublicKey,
      amneziaRemoved: cache.amneziaRemoved,
      grant: grant,
      suppressEarlyRefresh: unchanged,
    );
    _stealth.unavailableLocation = null;
    // The service can answer with a grant that is due already, and a clock
    // that is ahead makes every one so: asking again at once would never end.
    final received = _now();
    _stealth.nextRefresh = grant.refreshAfter.isAfter(received)
        ? null
        : received.add(_stealthRefreshPause);
    if (PlatformFeatures.extensionKeepsConnection &&
        activeProtocol == VpnProtocol.stealth &&
        vpnStatus == VpnStatus.connected) {
      unawaited(
        _safe(
          _wireguard.renewStealth(
            replacement.configuration,
            accountId: replacement.accountId,
            clientPublicKey: replacement.publicKey,
            entries: grant.attempts,
          ),
        ),
      );
    }
    await _safe<void>(_storeStealthActivation(replacement));
    if (!_currentActivation(replacement)) return null;
    _scheduleStealthRefresh();
    return unchanged ? null : replacement;
  }

  void _scheduleStealthRefresh({bool retry = false}) {
    _stealth.timer?.cancel();
    final cache = _stealth.cache;
    final grant = cache?.grant;
    if (cache == null || grant == null || !_currentActivation(cache)) return;
    final now = _now();
    if (!grant.validUntil.isAfter(now)) return;
    var at = grant.validUntil;
    if (_canRequestStealth &&
        activeProtocol != null &&
        vpnStatus == VpnStatus.connected &&
        _stealth.unavailableLocation != cache.location.id) {
      at = grant.refreshAfter;
      for (final pause in [_stealth.retryAfter, _stealth.nextRefresh]) {
        if (pause != null && pause.isAfter(at)) at = pause;
      }
      if (retry && !at.isAfter(now)) {
        at = _stealth.nextRefresh = now.add(_stealthRefreshPause);
      }
      if (at.isAfter(grant.validUntil)) at = grant.validUntil;
    }
    _stealth.timer = Timer(at.difference(now), () async {
      if (!_currentActivation(cache)) return;
      _notify();
      if (!_canRequestStealth ||
          activeProtocol == null ||
          vpnStatus != VpnStatus.connected ||
          _stealth.unavailableLocation == cache.location.id) {
        return;
      }
      try {
        final now = _now();
        if (isConnectionBusy ||
            now.isBefore(grant.refreshAfter) ||
            !now.isBefore(grant.validUntil)) {
          return;
        }
        final token = await _accessToken();
        if (token != null &&
            !isConnectionBusy &&
            vpnStatus == VpnStatus.connected) {
          await _issueStealth(cache, token);
        }
      } on ApiException catch (error) {
        if (_currentActivation(cache) &&
            error.isUnauthorized &&
            !_hasLocalApiCause(error)) {
          await _expireLocalSession();
        }
      } catch (_) {
        // Keep the last working activation until its own expiry.
      } finally {
        if (_currentActivation(cache)) _scheduleStealthRefresh(retry: true);
      }
    });
  }

  Future<bool> _tryStealth(StealthCache cache, int? operationId) async {
    final grant = cache.grant!;
    for (final attempt in grant.attempts) {
      if (!_acceptConnectionOperation(operationId) ||
          !_currentActivation(cache) ||
          !grant.validUntil.isAfter(_now())) {
        return false;
      }
      if (ipv4OnlyEnabled && (attempt['address'] as String).contains(':')) {
        continue;
      }
      try {
        await _changingApiPath(
          _wireguard.connectStealth(
            cache.configuration,
            accountId: cache.accountId,
            clientPublicKey: cache.publicKey,
            attempt: attempt,
          ),
        );
      } on PlatformException catch (error) {
        if (error.code == 'tunnel_handshake_timeout' ||
            error.code == 'stealth_transport_failed') {
          continue;
        }
        rethrow;
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      if (_markNativeConnected(VpnProtocol.stealth, operationId: operationId)) {
        _confirmDeviceServer(cache.location);
        _noteUnroutedSplitTunnelRanges(_wireguard.unroutedSplitTunnelRanges);
      }
      return true;
    }
    return false;
  }

  /// False only with [deferFailure], when no entry is available, the service
  /// could not be asked for one, or none carried the tunnel: the state is
  /// then left untouched and the caller owns the next step and the final
  /// error. Every other outcome, success included, is settled here.
  Future<bool> _connectStealth(
    StealthCache activation,
    String token, {
    int? operationId,
    bool deferFailure = false,
  }) async {
    bool current() => _acceptConnectionOperation(operationId);
    if (!current()) return true;
    _stealth.timer?.cancel();
    _knownTunnelLocationIds.remove(VpnProtocol.stealth);
    final replay = _validStealthCache(activation.location);
    Future<StealthCache?> request(
      StealthCache cache, {
      bool afterFailure = false,
    }) async {
      try {
        final access = afterFailure ? await _accessToken() : token;
        if (!current() || access == null) return null;
        return await _issueStealth(cache, access, afterFailure: afterFailure);
      } catch (error) {
        // No answer, or one that asks to wait, says nothing about the direct
        // steps. A refusal of the session, account or device ends them too.
        if (!deferFailure ||
            (error is ApiException &&
                _refusedByService(error) &&
                error.statusCode != HttpStatus.tooManyRequests)) {
          rethrow;
        }
        return null;
      }
    }

    try {
      final first = replay ?? await request(activation);
      if (!current()) return true;
      if (first == null) {
        if (deferFailure) return false;
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = _stealthUnavailableMessage;
        return true;
      }
      if (!_transitionConnection(operationId, VpnStatus.connecting)) {
        return true;
      }
      _notify();
      if (await _tryStealth(first, operationId) || !current()) return true;
      if (replay != null &&
          _currentActivation(replay) &&
          _canRequestStealth &&
          (!replay.suppressEarlyRefresh ||
              !_now().isBefore(replay.grant!.refreshAfter))) {
        final next = await request(replay, afterFailure: true);
        if (!current()) return true;
        if (next != null && await _tryStealth(next, operationId)) {
          return true;
        }
      }
      if (!current()) return true;
      if (deferFailure) return false;
      if (_transitionConnection(operationId, VpnStatus.error)) {
        _recordNativeConnectionFailure(operationId, _tunnelUnanswered);
        errorMessage = !stealthAvailable
            ? _stealthUnavailableMessage
            : _stealthConnectionFailedMessage;
      }
    } on ApiException catch (error) {
      if (!current()) return true;
      await _handleDeviceEnrollmentError(
        error,
        identityWasReset: false,
        operationId: operationId,
      );
    } on PlatformException catch (error) {
      if (!current()) return true;
      if (error.code == connectionCancelledCode) {
        await _settleCancelledConnect(
          operationId,
          area: 'wireguard',
          error: error,
        );
        return true;
      }
      if (error.code == 'key_unavailable') {
        _forgetStealthActivation();
        deviceEnrollmentIssue = AppController._localIdentityUnavailableIssue;
      }
      if (error.code == 'broker_response_timeout' &&
          await _recoverNativeConnection(
            VpnProtocol.stealth,
            operationId: operationId,
          )) {
        return true;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return true;
      _recordNativeConnectionFailure(operationId, error.code);
      errorMessage = _wireGuardPlatformErrorMessage(error.code);
    } catch (_) {
      if (_transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = _stealthConnectionFailedMessage;
      }
    } finally {
      if (current()) _scheduleStealthRefresh();
    }
    return true;
  }
}
