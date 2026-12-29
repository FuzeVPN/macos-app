// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

class _ProfilePreparation {
  final activationReady = Completer<void>();
  final amneziaRequested = Completer<void>();
  final done = Completer<void>();
  String? locationId;
  Future<void>? preparingStealth;
  Future<void>? preparingAmnezia;
  Completer<void>? attachingAmnezia;

  void finishAttachment() {
    final pending = attachingAmnezia;
    if (pending != null && !pending.isCompleted) pending.complete();
  }
}

class _PreparationState {
  _ProfilePreparation? preparation;
  Future<void>? get preparing => preparation?.done.future;
  String? removedAt;
  // The device whose AmneziaWG pair was already renewed without success.
  String? renewedFor;
  // The device whose AmneziaWG profile was given back, until the service
  // shows what became of it, and whether it answered.
  ({String deviceId, bool answered})? release;
}

extension AutomaticFlow on AppController {
  bool get _supportsPreparedProfiles =>
      _stealth.version != null ||
      (_amneziaWgRuntimeAvailable &&
          protocolPreference == VpnProtocolPreference.automatic);

  bool get _needsProfilePreparation {
    if (profile == null || !_supportsPreparedProfiles) return false;
    final location = _currentStealthLocation;
    final cache = _boundActivation(location);
    if (cache == null || location == null) return true;
    return (_validStealthCache(location) == null &&
            _canRequestStealth &&
            _stealth.unavailableLocation != location.id) ||
        (cache.amneziaWg == null &&
            _amneziaWgRuntimeAvailable &&
            !splitTunnel.enabled &&
            _profiles.removedAt != location.id &&
            location.supportedProtocols.contains(VpnProtocol.amneziaWg));
  }

  StealthCache? _offlineActivation(Location? location, {VpnProtocol? forced}) {
    final cache = _boundActivation(location);
    if (cache == null) return null;
    final protocol =
        forced ??
        (protocolPreference == VpnProtocolPreference.automatic
            ? VpnProtocol.wireGuard
            : vpnProtocol);
    return switch (protocol) {
      VpnProtocol.wireGuard => cache,
      VpnProtocol.amneziaWg =>
        cache.amneziaWg != null &&
                !splitTunnel.enabled &&
                _amneziaWgRuntimeAvailable
            ? cache
            : null,
      VpnProtocol.stealth => _validStealthCache(location),
      VpnProtocol.openVpn => null,
    };
  }

  /// Whether this PC can still connect to [location], which the list no
  /// longer shows: a full server leaves it and keeps its devices.
  bool _keepsUnlistedLocation(Location location) {
    if (protocolPreference != VpnProtocolPreference.openVpn) {
      return _offlineActivation(location) != null;
    }
    final listed = _deviceRegistry.current?.location;
    if (listed != null &&
        listed.id == location.id &&
        listed.protocolsAdvertised &&
        !listed.supportedProtocols.contains(VpnProtocol.openVpn)) {
      return false;
    }
    return openVpnRuntimeAvailable &&
        location.supportedProtocols.contains(VpnProtocol.openVpn) &&
        location.id != _fullLocationId &&
        (_boundActivation(location) != null ||
            _confirmedOpenVpnLocation?.id == location.id);
  }

  /// The device list also describes servers that cannot issue a WireGuard
  /// activation. A stale list or an explicit withdrawal is not an admission.
  Location? get _confirmedOpenVpnLocation {
    // The first registration can be newer than the last device list.
    // Keep its confirmed server until the next inventory describes it.
    final device = _deviceRegistry.current;
    final location = device == null ? realDeviceLocation : device.location;
    if (protocolPreference != VpnProtocolPreference.openVpn ||
        !openVpnRuntimeAvailable ||
        profile == null ||
        currentDeviceId == null ||
        !devicesReachable ||
        _deviceRegistry.serverEvidence != DeviceServerEvidence.confirmed ||
        location == null ||
        location.id != realDeviceLocation?.id ||
        location.id == _fullLocationId ||
        !location.supportedProtocols.contains(VpnProtocol.openVpn)) {
      return null;
    }
    return location;
  }

  List<Location> get _locationsWithActivation {
    final location = _confirmedOpenVpnLocation ?? _stealth.cache?.location;
    if (location == null ||
        !_keepsUnlistedLocation(location) ||
        locations.any((item) => item.id == location.id)) {
      return locations;
    }
    return [...locations, location];
  }

  void _forgetPreparedAmnezia({bool removed = false}) {
    final cache = _stealth.cache;
    if (removed) _profiles.removedAt = _currentStealthLocation?.id;
    if (cache != null) {
      unawaited(
        _safe<void>(
          _storeStealthActivation(
            cache.withAmnezia(null, null, removed: removed),
          ),
        ),
      );
      _scheduleStealthRefresh();
    }
  }

  void _scheduleProfilePreparation() {
    if (_supportsPreparedProfiles && !_disposed) {
      unawaited(prepareConnectionProfiles());
    }
  }

  /// Preparation never changes a device's node. Enrollment and mutations
  /// that can lock the device to this node finish before a move.
  Future<void> prepareConnectionProfiles() {
    final running = _profiles.preparing;
    if (running != null) return running;
    final userId = profile?.userId;
    if (!_supportsPreparedProfiles ||
        userId == null ||
        _disposed ||
        _session.isSigningOut ||
        // Its session is not touched: a new key would stop its tunnel.
        _nativeOwnedByAnotherUser ||
        _runtimeVerificationPending ||
        _disconnectUnconfirmed ||
        isLocationMigrationActive ||
        _isRevokingCurrentDevice ||
        _isInstallingUpdate ||
        (requiresExplicitDisconnect && vpnStatus != VpnStatus.connected) ||
        (_connectionCommand != null && vpnStatus != VpnStatus.connected)) {
      return Future.value();
    }
    final epoch = _session.epoch;
    final enrolling = currentDeviceId == null;
    final preparation = _profiles.preparation = _ProfilePreparation();
    preparation.done.complete(
      _prepareProfiles(epoch, userId, preparation).whenComplete(() {
        final activation = preparation.activationReady;
        if (!activation.isCompleted) activation.complete();
        preparation.finishAttachment();
        if (identical(preparation, _profiles.preparation)) {
          _profiles.preparation = null;
          if (_isCurrentSession(epoch, userId)) {
            // Devices may already be open when the first binding arrives.
            // A later profile refresh must not keep retrying a failed GET.
            if (enrolling) _refreshMissingDeviceOnDisplay();
            _notify();
          }
        }
      }),
    );
    return preparation.done.future;
  }

  /// Every protocol needs the device binding. Only a move needs to wait for
  /// an unrelated attachment, whose lock must be released before moving.
  Future<void> _joinPreparation(
    _ProfilePreparation preparation,
    VpnProtocol? forcedProtocol,
    int? operationId,
  ) async {
    bool current() =>
        _acceptConnectionOperation(operationId) &&
        identical(_profiles.preparation, preparation);
    await Future.any([preparation.activationReady.future, _commandInterrupted]);
    if (!current()) return;
    final target = _requestedLocation;
    if (target != null && target.id != preparation.locationId) {
      final attaching = preparation.attachingAmnezia;
      if (attaching != null && !attaching.isCompleted) {
        await Future.any([attaching.future, _commandInterrupted]);
        if (!current()) return;
      }
      _profiles.preparation = null;
      for (final check in _pendingPauses) {
        check();
      }
      return;
    }
    if (_offlineActivation(target, forced: forcedProtocol) != null) return;
    final protocol = _protocolForConnection(forcedProtocol: forcedProtocol);
    final pending = switch (protocol) {
      VpnProtocol.stealth => preparation.preparingStealth,
      VpnProtocol.amneziaWg => preparation.preparingAmnezia,
      VpnProtocol.wireGuard || VpnProtocol.openVpn || null => null,
    };
    if (pending == null) return;
    if (protocol == VpnProtocol.amneziaWg) {
      final requested = preparation.amneziaRequested;
      if (!requested.isCompleted) requested.complete();
    }
    await Future.any([pending, _commandInterrupted]);
  }

  Future<void> _prepareProfiles(
    int epoch,
    String userId,
    _ProfilePreparation preparation,
  ) async {
    bool current() =>
        identical(_profiles.preparation, preparation) &&
        _isCurrentSession(epoch, userId) &&
        !_deviceRegistry.bindingUnknown &&
        !_isRevokingCurrentDevice &&
        !isLocationMigrationActive &&
        !_isInstallingUpdate &&
        !_nativeOwnedByAnotherUser;
    Future<void> failed(Object error) async {
      // An optional profile can fail while the other one is still pending.
      // A refused session takes effect immediately, whichever replied first.
      if (error is ApiException &&
          current() &&
          error.isUnauthorized &&
          !_hasLocalApiCause(error)) {
        await _expireLocalSession();
      }
    }

    try {
      if (!current()) return;
      final device = currentDeviceId;
      // Background preparation can create a device even when automatic
      // connection at launch is off. Never enroll on a provisional server.
      if (_preferences.protocolNeedsReload ||
          (device == null &&
              (_migration.waitingForChoice ||
                  _cancelledLaunchEnrollment == epoch))) {
        return;
      }
      final existing = _currentStealthLocation;
      // Do not guess the location of a previously enrolled device.
      final target = device == null ? selectedLocation : existing;
      if (target == null || !devicesReachable) return;
      // The answer to an attachment does not name the device's server.
      bool placed() =>
          device == null ||
          (_deviceRegistry.serverEvidence == DeviceServerEvidence.confirmed &&
              _devicePlacedOn(target));
      if (!placed()) return;
      final location =
          locations.where((node) => node.id == target.id).firstOrNull ?? target;
      if (!location.supportedProtocols.contains(VpnProtocol.wireGuard)) return;
      final token = await _accessToken();
      if (!current() || token == null || currentDeviceId != device) return;
      var cache = _boundActivation(location);
      if (cache == null ||
          (device != null && _stealth.missingWireGuard == device)) {
        bool allowed() =>
            current() &&
            currentDeviceId == device &&
            (device != null ||
                (!_connectionChoicesPending &&
                    _cancelledLaunchEnrollment != epoch &&
                    selectedLocation?.id == location.id &&
                    apiReachable &&
                    devicesReachable &&
                    locations.any(
                      (node) =>
                          node.id == location.id &&
                          node.supportedProtocols.contains(VpnProtocol.wireGuard),
                    ) &&
                    !_deviceRegistry.removals.blocksEnrollment(userId) &&
                    devices.length < deviceLimit));
        // A missing key is created, which stops a tunnel of its family: not
        // for an enrollment that will not follow.
        if (!allowed()) return;
        if (device == null &&
            await _store.pendingDeviceEnrollment(userId) != null) {
          // Only an explicit connection can reconcile an unknown binding.
          return;
        }
        if (!allowed()) return;
        final key = await _wireguard.getOrCreatePublicKey(accountId: userId);
        if (!allowed()) return;
        final DeviceConfiguration activation;
        if (device == null) {
          final registered = await _registerNewActivation(
            token,
            key,
            location,
            current,
            // Recheck after the name lookup and the first enrollment write.
            // Once sent, the answer must be kept even if the choice changes.
            destinationAllowed: allowed,
          );
          if (registered == null) return;
          activation = registered.configuration;
        } else {
          activation = await _api.attachWireGuardProfile(
            token: token,
            deviceId: device,
            publicKey: key,
          );
          if (activation.deviceId != device) return;
        }
        if (!current() || currentDeviceId != device || !placed()) return;
        currentDeviceId = activation.deviceId;
        _confirmDeviceServer(location);
        _rememberDeviceOwner();
        await _persistBoundDeviceId(activation.deviceId);
        if (!current() || currentDeviceId != activation.deviceId) return;
        cache = await _rememberActivation(key, activation, target: location);
      }
      if (!current()) return;
      preparation.locationId = location.id;
      preparation.activationReady.complete();
      bool preparingHere() =>
          current() &&
          (_connectionCommand == null || _requestedLocation?.id == location.id);
      if (!preparingHere()) return;
      final activation = cache;
      Future<void> prepareStealth() async {
        if (_stealthAvailabilityUnread || _stealth.reading != null) {
          await refreshStealth();
        }
        if (preparingHere() &&
            _canRequestStealth &&
            _validStealthCache(location) == null &&
            _stealth.unavailableLocation != location.id) {
          await _issueStealth(activation, token);
        }
      }

      final stealth = prepareStealth().catchError(failed);
      preparation.preparingStealth = stealth;
      Future<void> prepareAmnezia() async {
        // Avoid locking a device to a server it may be about to leave.
        // A request for AmneziaWG on this server can start the one shared
        // attachment immediately, even while Stealth is still pending.
        await Future.any([stealth, preparation.amneziaRequested.future]);
        if (!preparingHere()) return;
        preparation.attachingAmnezia = Completer<void>();
        try {
          await _prepareAmnezia(
            activation,
            token,
            location,
            current,
            onAttached: preparation.finishAttachment,
          );
        } finally {
          preparation.finishAttachment();
        }
      }

      final amnezia = prepareAmnezia().catchError(failed);
      preparation.preparingAmnezia = amnezia;
      await Future.wait([stealth, amnezia]);
    } catch (error) {
      // The next explicit connection can report an enrollment or local
      // storage failure. Never discard an unrelated, working configuration.
      await failed(error);
    }
  }

  Future<void> _prepareAmnezia(
    StealthCache activation,
    String token,
    Location location,
    bool Function() current, {
    void Function()? onAttached,
  }) async {
    final cache = _boundActivation(location);
    if (!current() ||
        splitTunnel.enabled ||
        cache == null ||
        !StealthFlow._sameBinding(cache, activation) ||
        !_amneziaWgRuntimeAvailable ||
        _profiles.removedAt == location.id ||
        !location.supportedProtocols.contains(VpnProtocol.amneziaWg) ||
        (cache.amneziaWg != null &&
            (!location.amneziaWgDualStack || cache.amneziaWg!.dualStack))) {
      return;
    }
    // A concurrent Stealth grant replaces the cache. Preserve it without
    // reviving a removed profile or overwriting a newer activation.
    StealthCache? latest() {
      final active = _boundActivation(location);
      if (!current() ||
          splitTunnel.enabled ||
          _profiles.removedAt == location.id ||
          active == null ||
          !StealthFlow._sameBinding(cache, active) ||
          !identical(active.amneziaWg, cache.amneziaWg) ||
          active.amneziaRemoved != cache.amneziaRemoved) {
        return null;
      }
      return active;
    }

    final ready = await _prepareAmneziaForDevice(
      token: token,
      userId: cache.accountId,
      deviceId: cache.configuration.deviceId,
      location: location,
      current: () => latest() != null,
      onAttached: onAttached,
    );
    final active = latest();
    if (active == null || ready == null) return;
    await _storeStealthActivation(
      active.withAmnezia(ready.configuration, ready.publicKey),
    );
    _scheduleStealthRefresh();
  }

  static bool _failedStoredTransport(String? code) =>
      code == _tunnelUnanswered || code == 'endpoint_resolution_failed';

  /// Starts [activation], kept from an earlier connection. When its endpoint
  /// cannot be resolved or no server answers, the service may have a new key
  /// or address, or no longer hold this device. Returns true when
  /// [connectAgain] ran on what the service said, and settled the state.
  Future<bool> _connectStored(
    StealthCache activation,
    String token, {
    required int? operationId,
    required Future<void> Function() connectAgain,
  }) async {
    PlatformException? failure;
    try {
      await _connectPrepared(activation, token, operationId: operationId);
    } on PlatformException catch (error) {
      if (!_failedStoredTransport(error.code)) rethrow;
      failure = error;
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    // A device list read during the attempt can also replace the activation,
    // which ends that attempt without an outcome.
    final replaced =
        failure == null &&
        (vpnStatus == VpnStatus.preparing ||
            vpnStatus == VpnStatus.connecting) &&
        _boundActivation(activation.location)?.configuration !=
            activation.configuration;
    // The service no longer knows this device for Stealth: it may have left
    // the account.
    final refused =
        vpnProtocol == VpnProtocol.stealth &&
        vpnStatus == VpnStatus.error &&
        currentDeviceId != null &&
        currentDeviceId == _stealth.rejectedDevice;
    final settled = _nativeConnectionFailure;
    if (failure == null &&
        !replaced &&
        !refused &&
        (settled?.operationId != operationId ||
            !_failedStoredTransport(settled?.code))) {
      return false;
    }
    final message = errorMessage;
    _transitionConnection(operationId, VpnStatus.error);
    _transitionConnection(operationId, VpnStatus.preparing);
    errorMessage = null;
    if (replaced || await _renewUnansweredActivation(activation, operationId)) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await connectAgain();
      return true;
    }
    // A stored activation starts without reading the account, and a server
    // gives no reason when it stays silent for an expired subscription.
    if (_acceptConnectionOperation(operationId) &&
        vpnStatus != VpnStatus.error &&
        profile != null &&
        devicesReachable) {
      await _checkSubscriptionBeforeConnection(token, operationId: operationId);
    }
    // Still the outcome of the first attempt, unless the service gave a
    // better one or the connection was cancelled.
    if (!_acceptConnectionOperation(operationId)) return false;
    if (vpnStatus == VpnStatus.error) {
      if (deviceEnrollmentIssue?.kind ==
          DeviceEnrollmentIssueKind.subscriptionRequired) {
        _cancelAutomaticReconnect();
      }
      return false;
    }
    if (failure != null) throw failure;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = message;
    return false;
  }

  /// A computer removed from the account is only added again by a connection
  /// the user asked for.
  bool get _mayEnrollDevice =>
      currentDeviceId != null ||
      _connectionRequestedByUser ||
      !_deviceRegistry.removals.blocksEnrollment(profile?.userId ?? '');

  /// Ends an automatic connection that would add a removed computer again.
  /// Returns whether it did.
  Future<bool> _refuseRemovedDevice(int? operationId) async {
    if (_mayEnrollDevice) return false;
    _cancelAutomaticReconnect();
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = null;
    deviceEnrollmentIssue = AppController._deviceRemovedIssue;
    await _restoreRetainedNetworkProtection(operationId: operationId);
    _notify();
    return true;
  }

  /// The service withdrew the identity of this computer. A connection the
  /// user asked for replaces it, which adds the computer again. An automatic
  /// one reads the list, and goes on only for a device this computer gave
  /// back itself.
  Future<bool> _mayReplaceIdentity() async {
    if (_connectionRequestedByUser) return true;
    if (currentDeviceId == null || profile == null) return false;
    await _readDeviceServer();
    return currentDeviceId == null && _mayEnrollDevice;
  }

  /// A grant can stay bound to the same peer even when its DNS or IPv6
  /// configuration has changed. A new tunnel must use those changes.
  static bool _sameWireGuardProfile(
    DeviceConfiguration a,
    DeviceConfiguration b,
  ) =>
      StealthFlow._sameTunnel(a, b) &&
      listEquals(a.dns, b.dns) &&
      listEquals(a.effectiveAddresses, b.effectiveAddresses) &&
      listEquals(a.ipFamilies, b.ipFamilies) &&
      listEquals(a.allowedIps, b.allowedIps);

  /// Asks the service about an [activation] that failed. Returns
  /// whether another connection would start something else.
  Future<bool> _renewUnansweredActivation(
    StealthCache activation,
    int? operationId,
  ) async {
    bool current() => _acceptConnectionOperation(operationId);
    final location = activation.location;
    final amneziaWg = _boundActivation(location)?.amneziaWg;
    if (profile == null || !await _readDeviceServer() || !current()) {
      return false;
    }
    final cache = _boundActivation(location);
    if (cache == null) return true;
    // The AmneziaWG profile is read with the device list.
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    final amneziaWgChanged =
        (automatic || vpnProtocol == VpnProtocol.amneziaWg) &&
        !identical(cache.amneziaWg, amneziaWg);
    if (!automatic && vpnProtocol == VpnProtocol.amneziaWg) {
      return amneziaWgChanged;
    }
    try {
      final token = await _accessToken();
      if (!current() || token == null) return false;
      final configuration = await _api.attachWireGuardProfile(
        token: token,
        deviceId: cache.configuration.deviceId,
        publicKey: cache.publicKey,
      );
      final bound = _boundActivation(location);
      if (!current() ||
          bound?.configuration != cache.configuration ||
          configuration.deviceId != cache.configuration.deviceId ||
          _sameWireGuardProfile(cache.configuration, configuration)) {
        return amneziaWgChanged;
      }
      await _rememberActivation(
        cache.publicKey,
        configuration,
        target: location,
      );
      return current();
    } on ApiException catch (error) {
      if (!current() || !_refusedByService(error)) return amneziaWgChanged;
      if (const {
        'device_identity_revoked',
        'wireguard_profile_exists',
      }.contains(error.errorCode)) {
        // This computer's key no longer opens the profile: the enrollment
        // renews the key, or says why it cannot.
        _forgetStealthActivation();
        return true;
      }
      if (_isEnrollmentAccountRefusal(error)) {
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: false,
          attachingWireGuardProfile: true,
          operationId: operationId,
        );
        return false;
      }
      return amneziaWgChanged;
    } catch (_) {
      return amneziaWgChanged;
    }
  }

  /// Each step receives the same immutable activation. Only a transport
  /// failure advances to the next step. Cancellation, key and WFP failures
  /// stop the entire operation. The step remembered for this network is
  /// tried first; the remaining steps follow in their usual order.
  Future<void> _connectPrepared(
    StealthCache activation,
    String token, {
    required int? operationId,
    bool newlyEnrolled = false,
  }) async {
    final automatic = protocolPreference == VpnProtocolPreference.automatic;
    final location = _requestedLocation!;
    bool current() =>
        _acceptConnectionOperation(operationId) &&
        _boundActivation(location)?.configuration == activation.configuration;
    if (!current()) return;
    var cache = activation;
    // A manual connection has already joined its own preparation or found
    // a cached profile. Only automatic fallback needs the alternatives.
    final pending = automatic ? _profiles.preparing : null;
    // Stealth uses the WireGuard tunnel's DNS. AmneziaWG carries its
    // own DNS and endpoint, both IPv4 even in a dual-stack profile.
    final usableStealthDns =
        !ipv4OnlyEnabled ||
        cache.configuration.dns.any((server) => !server.contains(':'));
    final stealthUnknown =
        automatic &&
        usableStealthDns &&
        !_supportsStealth(location) &&
        _stealthAvailabilityUnread;
    if (stealthUnknown) unawaited(refreshStealth());
    final candidates = <VpnProtocol>[
      if (automatic || vpnProtocol == VpnProtocol.wireGuard)
        VpnProtocol.wireGuard,
      if ((automatic || vpnProtocol == VpnProtocol.amneziaWg) &&
          _amneziaWgRuntimeAvailable &&
          (cache.amneziaWg != null ||
              ((pending != null || (automatic && profile != null)) &&
                  location.supportedProtocols.contains(
                    VpnProtocol.amneziaWg,
                  ))) &&
          !splitTunnel.enabled)
        VpnProtocol.amneziaWg,
      if ((automatic ? usableStealthDns : vpnProtocol == VpnProtocol.stealth) &&
          (_supportsStealth(location) ||
              stealthUnknown ||
              (automatic && pending != null)))
        VpnProtocol.stealth,
    ];
    const order = [
      VpnProtocol.wireGuard,
      VpnProtocol.amneziaWg,
      VpnProtocol.stealth,
    ];
    if (automatic) {
      final hint = await _networkMemory.firstStep(location.id);
      if (!current()) return;
      // The remembered step only goes first. The others keep their order
      // behind it: a network that starts blocking the remembered protocol
      // must not lose direct WireGuard until the hint expires. Stealth waits
      // behind them while the service has not said that it is available.
      if (hint > 0 &&
          !(stealthUnknown && order[hint] == VpnProtocol.stealth) &&
          candidates.remove(order[hint])) {
        candidates.insert(0, order[hint]);
      }
    }

    ({VpnProtocol protocol, PlatformException error})? previousFailure;
    var stealthExhausted = false;
    for (final step in candidates) {
      if (!current()) return;
      if (step != VpnProtocol.wireGuard && pending != null) {
        await Future.any([pending, _commandInterrupted]);
        if (!current()) return;
        cache = _boundActivation(location)!;
      }
      if (step == VpnProtocol.amneziaWg &&
          cache.amneziaWg == null &&
          automatic &&
          profile != null &&
          (newlyEnrolled || devicesReachable)) {
        // No profile was prepared ahead of this attempt, for instance on a
        // device enrolled under a manual choice. Attach it now rather than
        // give up on a network that only blocks direct WireGuard.
        try {
          await _prepareAmnezia(cache, token, location, current);
        } on ApiException catch (error) {
          if (current() && _isEnrollmentAccountRefusal(error)) rethrow;
        } catch (_) {
          // The failure of the previous step is reported below.
        }
        if (!current()) return;
        cache = _boundActivation(location)!;
      }
      if (step == VpnProtocol.amneziaWg && cache.amneziaWg == null) continue;
      if (step == VpnProtocol.stealth) {
        await _readUnknownStealthAvailability(location);
        if (!current()) return;
      }
      if (step == VpnProtocol.stealth && !_supportsStealth(location)) continue;
      if (step != vpnProtocol) {
        vpnProtocol = step;
        if (!await _prepareConnectionNetworkProtection(
          step,
          operationId: operationId,
        )) {
          return;
        }
      }
      if (!current()) return;
      _knownTunnelLocationIds.remove(step);
      if (step == VpnProtocol.stealth) {
        // A missing grant must neither block a later direct attempt nor
        // hide the earlier failure that warrants revalidating this cache.
        if (!await _connectStealth(
          cache,
          token,
          operationId: operationId,
          deferFailure:
              automatic &&
              (step != candidates.last ||
                  (!newlyEnrolled &&
                      _failedStoredTransport(previousFailure?.error.code))),
        )) {
          if (!current()) return;
          stealthExhausted = true;
          continue;
        }
      } else {
        final direct = step == VpnProtocol.wireGuard;
        final local = direct
            ? await _wireguard.getOrCreatePublicKey(accountId: cache.accountId)
            : await _wireguard.getOrCreateAmneziaWgPublicKey(cache.accountId);
        if (!current()) return;
        if (local != (direct ? cache.publicKey : cache.amneziaPublicKey)) {
          if (direct) {
            _forgetStealthActivation();
          } else {
            _forgetPreparedAmnezia();
          }
          throw PlatformException(code: 'key_unavailable');
        }
        if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
        _notify();
        try {
          if (direct) {
            await _changingApiPath(_wireguard.connect(cache.configuration));
          } else {
            await _changingApiPath(
              _wireguard.connectAmneziaWg(
                cache.amneziaWg!,
                accountId: cache.accountId,
              ),
            );
          }
          if (!current()) return;
          final running = await _acceptNativeTunnel(step, operationId);
          if (current() && running == step && !usesAnotherAccountsVpn) {
            _confirmDeviceServer(location);
          }
        } on PlatformException catch (error) {
          if (!current()) return;
          // Other candidates have independent endpoints and usable DNS.
          final directNeedsIpv6 =
              direct &&
              ipv4OnlyEnabled &&
              error.code == 'wireguard_ipv4_unavailable';
          if (automatic &&
              step != candidates.last &&
              (_failedStoredTransport(error.code) || directNeedsIpv6)) {
            // A timeout on another transport cannot explain away an
            // unresolvable WireGuard endpoint.
            if (previousFailure?.error.code != 'endpoint_resolution_failed') {
              previousFailure = (protocol: step, error: error);
            }
            continue;
          }
          if (error.code != 'broker_response_timeout' ||
              !await _recoverNativeConnection(step, operationId: operationId)) {
            rethrow;
          }
        }
      }
      if (automatic &&
          current() &&
          !usesAnotherAccountsVpn &&
          activeProtocol == step &&
          vpnStatus == VpnStatus.connected) {
        await _networkMemory.remember(location.id, order.indexOf(step));
      }
      return;
    }
    if (previousFailure != null) {
      vpnProtocol = previousFailure.protocol;
      throw previousFailure.error;
    }
    if (_transitionConnection(operationId, VpnStatus.error)) {
      errorMessage = stealthExhausted && stealthAvailable
          ? _stealthConnectionFailedMessage
          : _stealthUnavailableMessage;
    }
  }
}
