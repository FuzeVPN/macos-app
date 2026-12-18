// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

class _PreparationState {
  Future<void>? preparing;
  String? removedAt;
  // The device whose AmneziaWG pair was already renewed without success.
  String? renewedFor;
  // The account whose device on this PC was removed. Only a connection
  // the user asks for enrolls it again.
  String? removedDeviceFor;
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

  List<Location> get _locationsWithActivation {
    final location = _stealth.cache?.location;
    if (location == null ||
        _offlineActivation(location) == null ||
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

  /// Preparation never changes a device's node. Enrollment and both
  /// attachments share one serial operation with the foreground command.
  Future<void> prepareConnectionProfiles() {
    final running = _profiles.preparing;
    if (running != null) return running;
    final userId = profile?.userId;
    if (!_supportsPreparedProfiles ||
        userId == null ||
        _disposed ||
        _session.isSigningOut ||
        runtimeOwnedByAnotherUser ||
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
    late final Future<void> task;
    task = _prepareProfiles(epoch, userId).whenComplete(() {
      if (identical(task, _profiles.preparing)) _profiles.preparing = null;
      if (_isCurrentSession(epoch, userId)) _notify();
    });
    return _profiles.preparing = task;
  }

  Future<void> _prepareProfiles(int epoch, String userId) async {
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        !_isRevokingCurrentDevice &&
        !isLocationMigrationActive &&
        !_isInstallingUpdate &&
        !runtimeOwnedByAnotherUser;
    try {
      if (!current()) return;
      final device = currentDeviceId;
      final existing = _currentStealthLocation;
      // Do not guess the location of a previously enrolled device.
      final target = device == null ? selectedLocation : existing;
      if (target == null || !devicesReachable) return;
      final location =
          locations.where((node) => node.id == target.id).firstOrNull ?? target;
      if (!location.supportedProtocols.contains(VpnProtocol.wireGuard)) return;
      final token = await _accessToken();
      if (!current() || token == null || currentDeviceId != device) return;
      var cache = _boundActivation(location);
      if (cache == null ||
          (device != null && _stealth.missingWireGuard == device)) {
        final key = await _wireguard.getOrCreatePublicKey(accountId: userId);
        if (!current() || currentDeviceId != device) return;
        final DeviceConfiguration activation;
        if (device == null) {
          if (selectedLocation?.id != location.id ||
              !apiReachable ||
              _profiles.removedDeviceFor == userId ||
              devices.length >= deviceLimit) {
            return;
          }
          final registered = await _registerNewActivation(
            token,
            key,
            location,
            current,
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
        if (!current() || currentDeviceId != device) return;
        currentDeviceId = activation.deviceId;
        realDeviceLocation = location;
        await _store.saveCurrentDeviceId(activation.deviceId);
        if (!current() || currentDeviceId != activation.deviceId) return;
        cache = await _rememberActivation(key, activation, target: location);
      }
      if (!current()) return;
      final reading = _stealth.reading;
      if (reading != null) await reading;
      await _prepareAlternatives(cache, token, location, current);
    } on ApiException catch (error) {
      if (current() && error.isUnauthorized && !_hasLocalApiCause(error)) {
        await _expireLocalSession();
      }
    } catch (_) {
      // The next explicit connection can report an enrollment or local
      // storage failure. Never discard an unrelated, working configuration.
    }
  }

  Future<void> _prepareAlternatives(
    StealthCache activation,
    String token,
    Location location,
    bool Function() current,
  ) async {
    bool bound() =>
        current() && identical(_boundActivation(location), activation);
    if (!bound()) return;
    if (_canRequestStealth &&
        _validStealthCache(location) == null &&
        _stealth.unavailableLocation != location.id) {
      try {
        await _issueStealth(activation, token);
      } on ApiException catch (error) {
        if (error.isUnauthorized) rethrow;
      } catch (_) {
        // A missing grant must not prevent the independent AWG attachment.
      }
    }
    final cache = _boundActivation(location);
    if (!current() ||
        cache == null ||
        cache.configuration.deviceId != activation.configuration.deviceId ||
        cache.publicKey != activation.publicKey ||
        !_amneziaWgRuntimeAvailable ||
        _profiles.removedAt == location.id ||
        !location.supportedProtocols.contains(VpnProtocol.amneziaWg) ||
        (cache.amneziaWg != null &&
            (!location.amneziaWgDualStack || cache.amneziaWg!.dualStack))) {
      return;
    }
    bool sameDevice() =>
        current() &&
        _profiles.removedAt != location.id &&
        identical(_boundActivation(location), cache);
    final ready = await _prepareAmneziaForDevice(
      token: token,
      userId: cache.accountId,
      deviceId: cache.configuration.deviceId,
      location: location,
      current: sameDevice,
    );
    if (!sameDevice() || ready == null) return;
    await _storeStealthActivation(
      cache.withAmnezia(ready.configuration, ready.publicKey),
    );
    _scheduleStealthRefresh();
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
    if (newlyEnrolled &&
        automatic &&
        profile != null &&
        ((cache.amneziaWg == null &&
                _amneziaWgRuntimeAvailable &&
                location.supportedProtocols.contains(VpnProtocol.amneziaWg)) ||
            (_validStealthCache(location) == null && _canRequestStealth))) {
      try {
        await _prepareAlternatives(activation, token, location, current);
      } on ApiException catch (error) {
        if (current() && error.isUnauthorized && !_hasLocalApiCause(error)) {
          await _expireLocalSession();
          return;
        }
      } catch (_) {
        // Direct WireGuard still uses the original activation.
      }
      if (!current()) return;
      cache = _boundActivation(location)!;
    }
    // An existing WireGuard activation can start while background
    // provisioning is still waiting for the API. Join that work only
    // when an alternative is actually needed.
    final pending = _profiles.preparing;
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
      if ((automatic || vpnProtocol == VpnProtocol.stealth) &&
          (_supportsStealth(location) || (automatic && pending != null)))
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
      // must not lose direct WireGuard until the hint expires.
      if (hint > 0 && candidates.remove(order[hint])) {
        candidates.insert(0, order[hint]);
      }
    }

    PlatformException? previousFailure;
    var stealthExhausted = false;
    for (final step in candidates) {
      if (!current()) return;
      if (step != VpnProtocol.wireGuard && pending != null) {
        await pending;
        if (!current()) return;
        cache = _boundActivation(location)!;
      }
      if (step == VpnProtocol.amneziaWg &&
          cache.amneziaWg == null &&
          automatic &&
          profile != null &&
          devicesReachable) {
        // No profile was prepared ahead of this attempt, for instance on a
        // device enrolled under a manual choice. Attach it now rather than
        // give up on a network that only blocks direct WireGuard.
        try {
          await _prepareAlternatives(cache, token, location, current);
        } on ApiException catch (error) {
          if (current() && error.isUnauthorized && !_hasLocalApiCause(error)) {
            await _expireLocalSession();
            return;
          }
        } catch (_) {
          // The failure of the previous step is reported below.
        }
        if (!current()) return;
        cache = _boundActivation(location)!;
      }
      if (step == VpnProtocol.amneziaWg && cache.amneziaWg == null) continue;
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
        // Remembered Stealth runs ahead of the direct steps: leave its
        // exhausted entries to them instead of ending the operation.
        if (!await _connectStealth(
          cache,
          token,
          operationId: operationId,
          deferFailure: automatic && step != candidates.last,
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
            await _wireguard.connect(cache.configuration);
          } else {
            await _wireguard.connectAmneziaWg(
              cache.amneziaWg!,
              accountId: cache.accountId,
            );
          }
          if (!current()) return;
          _markNativeConnected(step, operationId: operationId);
          realDeviceLocation = location;
          if (direct) {
            _noteUnroutedSplitTunnelRanges(
              _wireguard.unroutedSplitTunnelRanges,
            );
          }
        } on PlatformException catch (error) {
          if (!current()) return;
          if (automatic &&
              step != candidates.last &&
              const {
                'tunnel_handshake_timeout',
                'endpoint_resolution_failed',
              }.contains(error.code)) {
            previousFailure = error;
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
          activeProtocol == step &&
          vpnStatus == VpnStatus.connected) {
        await _networkMemory.remember(location.id, order.indexOf(step));
      }
      return;
    }
    if (previousFailure != null) throw previousFailure;
    if (_transitionConnection(operationId, VpnStatus.error)) {
      errorMessage = stealthExhausted && stealthAvailable
          ? _stealthConnectionFailedMessage
          : _stealthUnavailableMessage;
    }
  }
}
