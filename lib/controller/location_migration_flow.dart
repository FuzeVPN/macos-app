// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The steps of a server-side location migration: suspending the tunnel,
// following the server's drain and activation, then reconnecting or
// releasing what the migration retained. They run inside connection
// commands and share the connection state machine with every other VPN
// action, which is why they extend [AppController] instead of standing
// apart; the migration's own state lives in [LocationMigrationTracker].
const _locationChangeContinuesMessage =
    'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.';

extension LocationMigrationFlow on AppController {
  /// Drops what the last server change left on the screen: it speaks of a
  /// device and a server that a new choice, connection or account replaces.
  /// The notices of a change still followed describe its progress and stay.
  /// One followed without its identifier only waited for this.
  void _dismissEndedLocationChange() {
    if (_migration.awaitedTarget != null) _migration.cancelReconnect();
    if (isLocationMigrationActive || _migration.hasScheduledPoll) return;
    locationMigrationError = null;
    locationMigrationMessage = null;
  }

  /// The user chose [target] while a change without its identifier was
  /// awaited: the tunnel that change still owed comes back there instead.
  void _replaceAwaitedLocationChange(Location target) {
    final owed =
        _migration.awaitedTarget != null &&
            _migration.restoration != TunnelRestoration.none
        ? _migration.reconnectProtocol
        : null;
    _dismissEndedLocationChange();
    if (owed == null) return;
    _reconnectAfterFailedLocationChange(target, owed, operationId: null);
  }

  /// The server has just enrolled this device where it was asked to: an
  /// OpenVPN change stored earlier is over, whatever is still said of it.
  void _forgetStoredLocationMigration() {
    if (isLocationMigrationActive) return;
    // A read can already hold the old marker while awaiting the session.
    // Invalidate that read too, before clearing the durable copy.
    if (_migration.resumingId != null || _migration.markerReads > 0) {
      _migration.cancelPolling();
      _migration.resumingId = null;
    }
    unawaited(_safe<void>(_store.clearLocationMigration()));
  }

  /// A rejected replacement can leave an older durable marker even though
  /// its GET was cancelled. A new choice must still take precedence over it.
  Future<StoredLocationChoice> _orderedLocationChoice(String id) async {
    final deviceId = currentDeviceId;
    final userId = profile?.userId;
    if (deviceId == null || userId == null) return StoredLocationChoice(id);
    if (_migration.markerReads > 0) {
      return StoredLocationChoice(id, readingDeviceId: deviceId);
    }
    final StoredLocationMigration? marker;
    try {
      marker = await _store.locationMigration();
    } catch (_) {
      final known = _migration.resumingId;
      return known == null
          ? StoredLocationChoice(id, readingDeviceId: deviceId)
          : StoredLocationChoice(id, afterMigration: known);
    }
    if (marker == null ||
        marker.userId != userId ||
        marker.deviceId != deviceId) {
      return StoredLocationChoice(id);
    }
    return StoredLocationChoice(id, afterMigration: marker.migrationId);
  }

  // Capture before the prewrite. An absent catalogue entry can still be the
  // user's choice, including the order of that choice relative to a migration.
  StoredLocationChoice? _previousLocationChoice({Location? fallback}) {
    final id = selectedLocation?.id ?? _unavailableLocationId ?? fallback?.id;
    if (id == null) return null;
    final saved = _migration.savedChoice;
    return saved != null && saved.id == id ? saved : StoredLocationChoice(id);
  }

  Future<void> _restorePreviousChoice(StoredLocationChoice choice) =>
      _store.saveSelectedLocation(choice.encode());

  /// A refresh may have completed under the confirmation dialog, during the
  /// service check or while the choice was being saved. A server that holds
  /// this device may be full and therefore absent from discovery.
  Location? _currentDestination(Location request) {
    final listed = _listedLocation(request.id);
    if (listed != null) return listed;
    if (request.id == _fullLocationId) return null;
    if (!_devicePlacedOn(request)) {
      return _locationsReadAt == null ? request : null;
    }
    final held = _deviceRegistry.current?.location;
    return held != null && held.id == request.id && held.protocolsAdvertised
        ? held
        : request;
  }

  /// Final synchronous check after reading keys, the device name and any
  /// first-enrollment marker. No await separates it from the API call.
  bool _allowsEnrollmentAt(
    Location request,
    VpnProtocol enrollmentProtocol,
    int? operationId,
  ) {
    if (!_acceptConnectionOperation(operationId)) return false;
    final latest = _currentDestination(request);
    // OpenVPN uses a WireGuard identity to create its first logical device,
    // even on a server that only offers OpenVPN tunnels.
    if (latest != null &&
        (vpnProtocol == VpnProtocol.openVpn ||
            latest.supportedProtocols.contains(enrollmentProtocol)) &&
        (vpnProtocol == VpnProtocol.stealth
            ? _supportsStealth(latest)
            : latest.supportedProtocols.contains(vpnProtocol))) {
      return true;
    }
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = latest == null
        ? AppController._locationUnavailableMessage
        : AppController._locationIncompatibleMessage;
    _notify();
    return false;
  }

  /// Stage the user's intent without showing the destination as active.
  /// Neither the source tunnel nor a server profile has been touched yet.
  Future<Location?> _stageLocationChange(
    Location target,
    int? operationId, {
    required VpnProtocol? expected,
  }) async {
    final previous = _previousLocationChoice();
    void refuse(String message) {
      if (_acceptConnectionOperation(operationId)) {
        _transitionConnection(
          operationId,
          activeProtocol == null ? VpnStatus.disconnected : VpnStatus.connected,
        );
        pendingTargetLocation = null;
        locationMigrationMessage = null;
        errorMessage = message;
        _notify();
      }
    }

    try {
      final choice = await _orderedLocationChoice(target.id);
      if (!_acceptConnectionOperation(operationId)) return null;
      await _store.saveSelectedLocation(choice.encode());
    } catch (_) {
      refuse('Le serveur choisi n’a pas pu être enregistré sur cet ordinateur.');
      return null;
    }
    final latest = _currentDestination(target);
    if (_acceptConnectionOperation(operationId) &&
        latest != null &&
        (expected == null || _protocolForLocation(latest) == expected)) {
      _preferences.locationChoiceSaved();
      pendingTargetLocation = latest;
      return latest;
    }
    if (previous != null && previous.id != target.id) {
      await _safe<void>(_restorePreviousChoice(previous));
    }
    refuse(
      latest == null
          ? AppController._locationUnavailableMessage
          : AppController._locationIncompatibleMessage,
    );
    return null;
  }

  Future<void> _confirmPreparedLocationChange(int operationId) async {
    final request = pendingTargetLocation;
    if (request == null) return;
    if (_connectionChoicesPending &&
        !await _resolveConnectionChoices(operationId)) {
      return;
    }
    final sourceProtocol = activeProtocol;
    if (vpnProtocol == VpnProtocol.stealth &&
        protocolPreference != VpnProtocolPreference.automatic) {
      await _readUnknownStealthAvailability(request);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    final target = _currentDestination(request);
    final targetProtocol = target == null ? null : _protocolForLocation(target);
    if (target == null || targetProtocol == null) {
      if (sourceProtocol != null) {
        _transitionConnection(operationId, VpnStatus.connected);
      } else if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
      )) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      errorMessage = target == null
          ? AppController._locationUnavailableMessage
          : AppController._locationIncompatibleMessage;
      pendingTargetLocation = null;
      _notify();
      return;
    }
    // Let the regular connection path perform its automatic fallback.
    final forcedProtocol =
        protocolPreference == VpnProtocolPreference.automatic
        ? null
        : targetProtocol;
    final current = _currentStealthLocation;
    final previous = current == null || current.id == target.id
        ? null
        : _listedLocation(current.id) ?? current;
    if (sourceProtocol != null &&
        !await _serviceCanChangeLocation(
          needsAccount:
              _offlineActivation(target, forced: forcedProtocol) == null,
          // Only a WireGuard activation is kept on this computer.
          canReturnAlone:
              targetProtocol != VpnProtocol.openVpn &&
              _offlineActivation(previous, forced: forcedProtocol) != null,
        )) {
      if (!_transitionConnection(operationId, VpnStatus.connected)) return;
      pendingTargetLocation = null;
      errorMessage = AppController._locationChangeFailedMessage;
      _notify();
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    if (targetProtocol == VpnProtocol.openVpn) {
      await _startPreparedLocationMigration(
        operationId: operationId,
        reconnectProtocol: sourceProtocol,
        destinationProtocol: targetProtocol,
      );
      if (sourceProtocol != null &&
          (_serviceFailedLocationChange(operationId) ||
              _destinationUnanswered(operationId))) {
        _reconnectAfterFailedLocationChange(
          target,
          targetProtocol,
          operationId: operationId,
        );
      }
      return;
    }

    // WireGuard has no asynchronous certificate migration.
    final previousChoice = _previousLocationChoice(fallback: previous);
    final staged = await _stageLocationChange(
      target,
      operationId,
      expected: targetProtocol,
    );
    if (staged == null || !_acceptConnectionOperation(operationId)) return;
    var chosen = false;
    try {
      if (sourceProtocol != null &&
          !await _suspendForLocationChange(
            sourceProtocol,
            operationId: operationId,
          )) {
        if (previousChoice != null && previousChoice.id != target.id) {
          await _safe<void>(_restorePreviousChoice(previousChoice));
        }
        // The state is settled; the destination is no longer pending.
        if (_acceptConnectionOperation(operationId)) {
          pendingTargetLocation = null;
          _notify();
        }
        return;
      }
      if (!_acceptConnectionOperation(operationId)) return;
      _applyLocation(staged, operationId: operationId);
      chosen = true;
      pendingTargetLocation = null;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        forcedProtocol: forcedProtocol,
        operationId: operationId,
      );
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _restoreNetworkStateAfterFailedDisconnect(
        sourceProtocol,
        operationId: operationId,
      );
      errorMessage ??= AppController._locationChangeFailedMessage;
      _notify();
    }
    if (sourceProtocol == null || !chosen) return;
    // The service has the device on that server: connecting at once would only
    // wait for the same answer again.
    if (!_destinationUnanswered(operationId)) {
      if (!_serviceFailedLocationChange(operationId)) return;
      await _returnFromFailedLocationChange(
        target,
        previous: previous,
        forcedProtocol: forcedProtocol,
        operationId: operationId,
      );
    }
    _reconnectAfterFailedLocationChange(
      target,
      targetProtocol,
      operationId: operationId,
    );
  }

  /// Asks the service through the tunnel that still works, before a server
  /// change stops it: only the service can carry the change out, for an
  /// account that it accepts ([needsAccount], unless the destination has its
  /// activation here). When it does not answer, the tunnel itself may be what
  /// no longer works, and leaving its server the remedy: the change then goes
  /// on if the previous server can be connected to again without the service
  /// ([canReturnAlone]).
  Future<bool> _serviceCanChangeLocation({
    required bool needsAccount,
    required bool canReturnAlone,
  }) async {
    final token = await _safe(_store.token());
    if (token == null || (needsAccount && profile == null)) return false;
    try {
      await Future.any<void>([
        _api.devices(token),
        _commandInterrupted,
      ]).timeout(AppController._locationChangeCheckLimit);
      return true;
    } on ApiException catch (error) {
      if (error.observedHttpStatus == null) return canReturnAlone;
      if (error.isUnauthorized) _expireSessionAfterCommand();
      _showAccountRefusal(error);
      return false;
    } on FormatException {
      return true;
    } catch (_) {
      return canReturnAlone;
    }
  }

  /// The service refused the account while the running command left the tunnel
  /// alone. Ending the session during that command would leave the state of the
  /// tunnel in doubt.
  void _expireSessionAfterCommand() {
    final epoch = _session.epoch;
    final userId = profile?.userId;
    unawaited(
      _safe<void>(_connectionCommand ?? Future<void>.value()).then((_) async {
        if (_isCurrentSession(epoch, userId)) {
          await _safe<void>(_expireLocalSession());
        }
      }),
    );
  }

  /// Whether the server change of [operationId] ended without a tunnel and
  /// without anything left to follow.
  bool _locationChangeEndedDown(int? operationId) =>
      _acceptConnectionOperation(operationId) &&
      profile != null &&
      activeProtocol == null &&
      vpnStatus != VpnStatus.connected &&
      !isLocationMigrationActive &&
      _migration.awaitedTarget == null &&
      !_userStoppedVpn &&
      !runtimeOwnedByAnotherUser &&
      !_disconnectUnconfirmed &&
      !(operationId != null && _connectCancelled(operationId));

  /// Whether that is the service's doing. A failure of this computer would
  /// be the same on any server, and a refusal of the account needs the user.
  bool _serviceFailedLocationChange(int? operationId) {
    final nativeFailure = _nativeConnectionFailure;
    final issue = deviceEnrollmentIssue?.kind;
    return _locationChangeEndedDown(operationId) &&
        (nativeFailure == null || nativeFailure.operationId != operationId) &&
        !AppController._reconnectNeedsUser.contains(issue) &&
        // The same issue tells that this computer lacks the OpenVPN component.
        (issue != DeviceEnrollmentIssueKind.openVpnSignerUnavailable ||
            openVpnRuntimeAvailable);
  }

  /// Whether the connection at the destination failed because no VPN server
  /// answered, which may not last. On Windows, the user tries again.
  bool _destinationUnanswered(int? operationId) {
    final failure = _nativeConnectionFailure;
    return PlatformFeatures.endlessReconnect &&
        failure != null &&
        failure.operationId == operationId &&
        (AutomaticFlow._failedStoredTransport(failure.code) ||
            failure.code == 'openvpn_no_server_response' ||
            failure.code == 'openvpn_connection_timeout') &&
        !AppController._reconnectNeedsUser.contains(
          deviceEnrollmentIssue?.kind,
        );
  }

  /// A server change goes on, and connects when it ends.
  bool get _followsLocationChange =>
      _migration.reconnectProtocol != null &&
      (isLocationMigrationActive || _migration.awaitedTarget != null);

  /// A step of a followed change to [target] has ended. The change that goes
  /// on still owes its [restoration]; one that ended without a tunnel leaves
  /// it to the automatic reconnection, which goes where the device is.
  void _restoreTunnelAfterLocationChange(
    Location? target,
    VpnProtocol? protocol,
    TunnelRestoration restoration, {
    int? operationId,
  }) {
    if (_followsLocationChange) {
      _migration.restoration = restoration;
      return;
    }
    final owed = switch (restoration) {
      TunnelRestoration.none => false,
      TunnelRestoration.afterServiceFailure =>
        _serviceFailedLocationChange(operationId) ||
            _destinationUnanswered(operationId),
      TunnelRestoration.afterAnyFailure =>
        _locationChangeEndedDown(operationId) &&
            !AppController._reconnectNeedsUser.contains(
              deviceEnrollmentIssue?.kind,
            ),
    };
    if (owed && protocol != null) {
      _reconnectAfterFailedLocationChange(
        target,
        protocol,
        operationId: operationId,
      );
    }
  }

  /// The change to [target] stopped the tunnel, then failed: connects again
  /// where the device is, normally on the [previous] server, whose activation
  /// kept on this computer also works without the service.
  Future<void> _returnFromFailedLocationChange(
    Location target, {
    required Location? previous,
    required VpnProtocol? forcedProtocol,
    required int operationId,
  }) async {
    if (_deviceRegistry.serverEvidence == DeviceServerEvidence.uncertain) {
      await _readDeviceServer();
      if (!_locationChangeEndedDown(operationId)) return;
    }
    final known =
        _deviceRegistry.serverEvidence != DeviceServerEvidence.uncertain;
    final arrived = known && _devicePlacedOn(target);
    if (!arrived &&
        (previous == null ||
            !(known && _devicePlacedOn(previous)) &&
                _offlineActivation(previous, forced: forcedProtocol) == null)) {
      return;
    }
    final destination = arrived ? target : previous!;
    final issue = deviceEnrollmentIssue;
    if (selectedLocation?.id != destination.id) {
      await _selectLocation(destination, operationId: operationId);
      if (!_acceptConnectionOperation(operationId)) return;
    }
    _connectionTargetLocation = destination;
    deviceEnrollmentIssue = null;
    errorMessage = null;
    if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
    await _startDeviceConnection(
      identityWasReset: false,
      forcedProtocol: forcedProtocol,
      operationId: operationId,
    );
    if (arrived || !_acceptConnectionOperation(operationId)) return;
    if (issue?.kind == DeviceEnrollmentIssueKind.serverFull ||
        issue?.kind == DeviceEnrollmentIssueKind.capacityUnavailable) {
      // Still why the connection is not where the user wanted it.
      deviceEnrollmentIssue ??= issue;
    } else if (vpnStatus == VpnStatus.connected) {
      errorMessage ??= AppController._locationChangeFailedMessage;
    }
    _notify();
  }

  /// The confirmation of the change promised a connection restored by itself.
  void _reconnectAfterFailedLocationChange(
    Location? target,
    VpnProtocol protocol, {
    required int? operationId,
  }) {
    if (!_locationChangeEndedDown(operationId)) return;
    // Set in any case: the runtime has nothing left to replay.
    _failedLocationChange = target ?? selectedLocation;
    if (!automaticReconnectEnabled) return;
    _automaticReconnectIntent = protocol;
    _automaticReconnectAttempts = 0;
    _connectivityCycleRestarts = 0;
    _ignoreConnectivityEventsUntil = _now();
    _scheduleAutomaticReconnect();
  }

  /// Stops the source tunnel of a location change. Returns true once it is
  /// confirmed down. Every failure (the protection could not be prepared,
  /// the suspension failed, the tunnel is still up) settles the state from
  /// native reads before returning false: a tunnel still up is shown
  /// connected, a stopped one under its protection blocked, never a
  /// leftover `disconnecting` nor a failure over a working tunnel.
  Future<bool> _suspendForLocationChange(
    VpnProtocol protocol, {
    int? operationId,
  }) async {
    try {
      if (_preparesConnectionNetworkProtection) {
        // Suspend under the source owner's prepared policy. The destination
        // prepares its own policy before enrollment, transferring it
        // natively. A failed preparation settles the state itself.
        if (!await _prepareConnectionNetworkProtection(
          protocol,
          operationId: operationId,
        )) {
          return false;
        }
        if (protocol.nativeOwner == VpnProtocol.wireGuard) {
          await _changingApiPath(_wireguard.suspendForMigration());
        } else {
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'migration_tunnel_suspend_started',
          );
          await _changingApiPath(_openVpn.suspendForMigration());
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'migration_tunnel_suspend_succeeded',
          );
        }
      } else {
        await _disconnectActiveTunnel();
      }
      if (!_acceptConnectionOperation(operationId)) return false;
      if (await _isTunnelStillConnected(protocol)) {
        throw StateError('Le tunnel est toujours actif.');
      }
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return false;
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return false;
      if (!runtimeOwnedByAnotherUser) {
        errorMessage = switch (vpnStatus) {
          VpnStatus.blocked => 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
          VpnStatus.error when requiresExplicitDisconnect => errorMessage,
          _ => AppController._locationChangeFailedMessage,
        };
      }
      _notify();
      return false;
    }
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return true;
  }

  Future<void> _startPreparedLocationMigration({
    bool connectWhenReady = false,
    int? operationId,
    VpnProtocol? reconnectProtocol,
    VpnProtocol? destinationProtocol,
  }) async {
    if (_connectionChoicesPending &&
        !await _resolveConnectionChoices(operationId)) {
      return;
    }
    final request = pendingTargetLocation;
    final sessionEpoch = _session.epoch;
    // A replacement may start while an older marker's first GET is still
    // pending. Its success and error paths must both lose ownership now.
    if (!isLocationMigrationActive && _migration.awaitedTarget == null) {
      _migration.cancelPolling();
      _migration.resumingId = null;
    }
    final migrationEpoch = _migration.epoch;
    final token = await _safe(_accessToken());
    final activeProfile = profile;
    final deviceId = currentDeviceId;
    if (request == null ||
        token == null ||
        activeProfile == null ||
        deviceId == null ||
        isLocationMigrationActive) {
      if (_acceptConnectionOperation(operationId)) {
        _transitionConnection(
          operationId,
          activeProtocol == null ? VpnStatus.disconnected : VpnStatus.connected,
        );
      }
      return;
    }

    bool sameMove() =>
        _isCurrentSession(sessionEpoch, activeProfile.userId) &&
        currentDeviceId == deviceId &&
        _migration.epoch == migrationEpoch;
    if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
    // Read before the tunnel stops: the lock is told from its server.
    final releaseAmneziaWg = locationLockedByAmneziaWg(request);
    final stopsTunnel = activeProtocol != null;
    _migration.resumeMarkerMissing = false;
    _migration.restoredProtocols = const {};
    locationMigrationError = null;
    locationMigrationMessage = 'Changement de serveur…';
    final wantedProtocol =
        destinationProtocol ??
        reconnectProtocol ??
        (connectWhenReady ? VpnProtocol.openVpn : null);
    final previousChoice = _previousLocationChoice();
    var requested = false;
    var failed = false;
    final target = selectedLocation?.id != request.id ||
            stopsTunnel ||
            _migration.savedChoice?.readingDeviceId != null
        ? await _stageLocationChange(
            request,
            operationId,
            expected: destinationProtocol,
          )
        : request;
    if (target == null ||
        !sameMove() ||
        !_acceptConnectionOperation(operationId)) {
      return;
    }
    // Whatever becomes of this command, the next connection asks for the
    // server the device may already be on, never for the way back.
    void keepRequestedLocation() {
      selectedLocation = target;
      _locationSelectionUnavailable = false;
      _unavailableLocationId = null;
      if (_acceptConnectionOperation(operationId)) {
        _connectionTargetLocation = target;
      }
    }

    try {
      if (reconnectProtocol != null) {
        if (!await _suspendForLocationChange(
          reconnectProtocol,
          operationId: operationId,
        )) {
          // Nothing was sent to the server: no migration started, and the
          // state is already settled from native reads.
          if (locationMigration == null) locationMigrationMessage = null;
          if (_acceptConnectionOperation(operationId)) {
            locationMigrationError = 'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
            _migration.reconnectProtocol = null;
            _notify();
          }
          return;
        }
      }
      if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
      _notify();
      // The server refuses to move a device whose AmneziaWG profile holds
      // its server. Give the profile back first; nobody removes it by hand.
      if (releaseAmneziaWg &&
          !await _releaseAmneziaWgLock(
            token,
            current: () =>
                sameMove() && _acceptConnectionOperation(operationId),
          )) {
        throw StateError('Le profil AmneziaWG n’a pas pu être rendu.');
      }
      if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
      final latest = _currentDestination(target);
      if (destinationProtocol != null &&
          (latest == null ||
              !latest.supportedProtocols.contains(destinationProtocol))) {
        locationMigrationError = latest == null
            ? AppController._locationUnavailableMessage
            : AppController._locationIncompatibleMessage;
        pendingTargetLocation = null;
        locationMigrationMessage = null;
        if (stopsTunnel &&
            reconnectProtocol != null &&
            operationId != null &&
            _serviceFailedLocationChange(operationId)) {
          await _returnFromFailedLocationChange(
            target,
            previous: _currentStealthLocation,
            forcedProtocol: reconnectProtocol,
            operationId: operationId,
          );
        }
        _notify();
        return;
      }
      _deviceRegistry.invalidateSnapshots();
      requested = true;
      final migration = await _requestDeviceMove(
        () => _api.startLocationMigration(
          token: token,
          deviceId: deviceId,
          locationId: target.id,
        ),
      );
      // Stopping the tunnel does not roll back a POST accepted by the
      // server. Keep its marker for this account and device, but never
      // restore the cancelled connection intent.
      if (!sameMove()) return;
      if (migration.deviceId != deviceId ||
          migration.targetLocationId != target.id) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      _migration.reconnectProtocol = _acceptConnectionOperation(operationId)
          ? wantedProtocol
          : null;
      if (stopsTunnel && _migration.reconnectProtocol != null) {
        _migration.restoration = TunnelRestoration.afterServiceFailure;
      }
      _migration.reconnectRequestedByUser = _connectionRequestedByUser;
      _migration.pollingStartedAt = _now();
      _migration.awaitedTarget = null;
      _migration.observed = true;
      _migration.unconfirmedArrivals = 0;
      _migration.chosenLocationId = null;
      var resumeMarkerSaved = true;
      try {
        await _store.saveLocationMigration(
          StoredLocationMigration(
            migrationId: migration.migrationId,
            deviceId: migration.deviceId,
            targetLocationId: migration.targetLocationId,
            userId: activeProfile.userId,
            targetProtocols: target.supportedProtocols,
          ),
        );
      } catch (_) {
        // The API has already accepted the operation. Keep following it in
        // memory instead of incorrectly claiming that it never started.
        resumeMarkerSaved = false;
      }
      if (!sameMove()) return;
      _migration.resumeMarkerMissing = !resumeMarkerSaved;
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      failed = true;
      if (requested && sameMove()) {
        if (_mayHaveStartedLocationMigration(error)) {
          keepRequestedLocation();
        } else if (previousChoice != null && previousChoice.id != target.id) {
          await _safe<void>(_restorePreviousChoice(previousChoice));
        }
      }
      if (!sameMove() || !_acceptConnectionOperation(operationId)) return;
      await _handleLocationMigrationError(error);
      if (error.errorCode == 'location_migration_pending' &&
          wantedProtocol != null &&
          _acceptConnectionOperation(operationId)) {
        _awaitLocationMigration(target, wantedProtocol);
        if (stopsTunnel) {
          _migration.restoration = TunnelRestoration.afterServiceFailure;
        }
      } else if (_migration.awaitedTarget != null &&
          (AppController._terminalLocationMigrationErrorCodes.contains(
                error.errorCode,
              ) ||
              AppController._reconnectNeedsUser.contains(
                deviceEnrollmentIssue?.kind,
              ) ||
              _locationCapacityIssue(error) != null)) {
        // Refused in its turn: nothing is left to wait for.
        _migration
          ..awaitedTarget = null
          ..reconnectProtocol = null;
      }
    } catch (_) {
      if (requested && sameMove()) keepRequestedLocation();
      if (!_acceptConnectionOperation(operationId)) return;
      locationMigrationError = 'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
      locationMigrationMessage = null;
      _notify();
    } finally {
      // No server move was requested. In particular a refused suspension
      // must not change the stored destination for the next launch.
      if (!requested &&
          sameMove() &&
          previousChoice != null &&
          previousChoice.id != target.id) {
        await _safe<void>(_restorePreviousChoice(previousChoice));
      }
    }
    final continues = isLocationMigrationActive;
    if (!continues &&
        !failed &&
        locationMigrationError == null &&
        vpnStatus != VpnStatus.preparing &&
        vpnStatus != VpnStatus.disconnecting) {
      // The server answered that it was ready: the change ended here, and
      // the reconnection it ran has settled its own state and notice.
      return;
    }
    if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message:
            locationMigrationError ??
            (continues ? _locationChangeContinuesMessage : null),
      );
      if (!retained &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      _notify();
    }
  }

  /// Follows a change the server is carrying out for this device but whose
  /// identifier never came: its answer was lost, or it was asked elsewhere.
  void _awaitLocationMigration(Location target, VpnProtocol protocol) {
    if (_migration.awaitedTarget?.id != target.id) {
      _migration.pollingStartedAt = _now();
    }
    // The device is about to leave the server the list still names.
    _deviceRegistry.serverEvidence = DeviceServerEvidence.uncertain;
    _migration
      ..awaitedTarget = target
      ..reconnectProtocol = protocol
      ..reconnectRequestedByUser = _connectionRequestedByUser;
    _scheduleAwaitedLocationCheck();
  }

  void _scheduleAwaitedLocationCheck() => _migration.schedulePoll(
    5,
    () => unawaited(_checkAwaitedLocation()),
  );

  /// Connects once the device list shows that the awaited change is over.
  /// Past the fast window, the request is also sent again: the change may
  /// have ended elsewhere, and the answer can bring its identifier.
  Future<void> _checkAwaitedLocation() async {
    final target = _migration.awaitedTarget;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    bool awaiting() =>
        target != null &&
        _isCurrentSession(sessionEpoch, userId) &&
        !isLocationMigrationActive &&
        identical(_migration.awaitedTarget, target) &&
        _migration.reconnectProtocol != null;
    if (!awaiting()) return;
    await refreshDevices();
    if (!awaiting()) return;
    final arrived =
        devicesReachable && _deviceRegistry.current?.location?.id == target!.id;
    if (isConnectionBusy ||
        _isInstallingUpdate ||
        (!arrived && !_migration.pollsSlowly)) {
      _scheduleAwaitedLocationCheck();
      return;
    }
    final protocol = _migration.reconnectProtocol!;
    final restoration = _migration.restoration;
    // As in [_finishLocationMigration].
    final requestedByUser =
        _migration.reconnectRequestedByUser && _stoppedOutsideAppOverridden;
    if (arrived) _migration.cancelReconnect();
    await _runConnectionCommand((operationId) async {
      _connectionTargetLocation = target;
      await _startDeviceConnection(
        identityWasReset: false,
        forcedProtocol: protocol,
        operationId: operationId,
      );
      final listed = _deviceRegistry.current?.location;
      if (!arrived &&
          listed != null &&
          restoration != TunnelRestoration.none &&
          _locationChangeEndedDown(operationId)) {
        // Refused at last: the tunnel comes back where the device stayed.
        await _selectLocation(listed, operationId: operationId);
      }
      _restoreTunnelAfterLocationChange(
        target,
        protocol,
        restoration,
        operationId: operationId,
      );
    }, initialState: VpnStatus.preparing, userConnect: requestedByUser);
    if (awaiting() && !_migration.hasScheduledPoll) {
      _scheduleAwaitedLocationCheck();
    }
  }

  Future<bool> _isTunnelStillConnected(VpnProtocol protocol) async {
    if (protocol == VpnProtocol.openVpn) return _openVpn.isConnected();
    if (!await _wireguard.isConnected()) return false;
    return await _wireGuardBackend() == protocol;
  }

  Future<void> _resumeStoredLocationMigration({
    int? operationId,
    bool reloadChoiceIfPresent = false,
  }) async {
    if (_migration.waitingForServer) return;
    if (isLocationMigrationActive) {
      // The finalizer of a ready poll joins the active command, so the
      // command itself must never wait for that poll.
      if (_connectionCommand == null) await _pollLocationMigration();
      return;
    }
    if (operationId == null && _connectionCommand != null) {
      // Do not read the previous marker during another command's POST.
      // A replacement invalidates pending reads and writes its own marker.
      if (!_migration.hasScheduledPoll) _scheduleLocationMigrationPoll(2);
      return;
    }
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final activeProfile = profile;
    _migration.markerReads++;
    final String? token;
    final StoredLocationMigration? pendingMarker;
    try {
      pendingMarker = await _safe<StoredLocationMigration?>(
        _store.locationMigration(),
      );
      // Most launches have no migration. Only reopen the session for a
      // matching marker, keeping the read reserved through both awaits.
      final needsToken =
          pendingMarker != null &&
          activeProfile != null &&
          pendingMarker.userId == activeProfile.userId &&
          pendingMarker.deviceId == currentDeviceId &&
          epoch == _migration.epoch &&
          _isCurrentSession(sessionEpoch, activeProfile.userId);
      token = needsToken ? await _safe<String?>(_accessToken()) : null;
    } finally {
      _migration.markerReads--;
    }
    final marker = pendingMarker;
    if (epoch != _migration.epoch || isLocationMigrationActive) return;
    _migration.storedUnread = false;
    if (activeProfile == null ||
        marker == null ||
        !_isCurrentSession(sessionEpoch, activeProfile.userId) ||
        marker.userId != activeProfile.userId ||
        marker.deviceId != currentDeviceId) {
      return;
    }
    _migration.resumingId = marker.migrationId;
    if (reloadChoiceIfPresent && _migration.savedChoice == null) {
      _migration.reloadChoice = true;
    }
    bool sameMarker() =>
        _isCurrentSession(sessionEpoch, activeProfile.userId) &&
        epoch == _migration.epoch &&
        currentDeviceId == marker.deviceId &&
        _migration.resumingId == marker.migrationId &&
        !isLocationMigrationActive;
    // Starts the clock of the fast polling window before any reschedule,
    // so that a lasting failure slows down instead of polling every 5 s.
    _migration.pollingStartedAt ??= _now();
    if (_migration.waitingForChoice) {
      // Resolve an ordinary saved destination too: the GET can fail, and
      // Connect must not fall back to the first public server meanwhile.
      // Only a choice ordered after this marker overrides a ready migration.
      await _readLaunchLocation(stillCurrent: sameMarker);
      if (!sameMarker()) return;
      if (_migration.waitingForChoice) {
        _scheduleLocationMigrationPoll(2);
        return;
      }
    }
    _migration.reloadChoice = false;
    final saved = _migration.savedChoice;
    if (saved != null &&
        (saved.afterMigration == marker.migrationId ||
            saved.readingDeviceId == marker.deviceId)) {
      _migration.chosenLocationId ??= saved.id;
      // The first preference read can fail at launch. A provisional
      // catalogue selection then predates this recovered, durable choice.
      if (_migration.chosenLocationId == saved.id &&
          (selectedLocation?.id ?? _unavailableLocationId) != saved.id) {
        final chosen = _listedLocation(saved.id);
        if (chosen == null) {
          _markUnavailableLocation(saved.id);
          if (saved.refused) _fullLocationId = saved.id;
          _restoreStealthSelection();
        } else {
          _applyLocation(chosen, operationId: operationId);
        }
      }
    }
    if (token == null) {
      // The marker says a migration may be running: an unreadable session
      // postpones following it, never abandons it.
      locationMigrationError = 'Le changement de serveur sera repris lorsque la connexion sera disponible.';
      _scheduleLocationMigrationPoll(5);
      _notify();
      return;
    }
    final target = _listedLocation(marker.targetLocationId);
    _migration.restoredProtocols = marker.targetProtocols;
    pendingTargetLocation = target ??
        (pendingTargetLocation?.id == marker.targetLocationId
            ? pendingTargetLocation
            : null);
    try {
      final migration = await _api.getLocationMigration(
        token: token,
        deviceId: marker.deviceId,
        migrationId: marker.migrationId,
      );
      if (!sameMarker()) return;
      if (migration.migrationId != marker.migrationId ||
          migration.targetLocationId != marker.targetLocationId ||
          migration.deviceId != marker.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      if (!sameMarker()) return;
      await _handleLocationMigrationError(error, keepResumeMarker: true);
    } catch (_) {
      if (!sameMarker()) return;
      locationMigrationError = 'Le changement de serveur sera repris lorsque la connexion sera disponible.';
      _scheduleLocationMigrationPoll(2);
      _notify();
    }
  }

  Future<void> _acceptLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    if (_disposed ||
        _session.isSigningOut ||
        migration.deviceId != currentDeviceId) {
      return;
    }
    final cancelled =
        operationId != null && !_acceptConnectionOperation(operationId);
    if (cancelled) _migration.reconnectProtocol = null;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    _deviceRegistry.invalidateSnapshots();
    locationMigration = migration;
    if (migration.status == LocationMigrationStatus.draining ||
        migration.status == LocationMigrationStatus.activating) {
      _migration.observed = true;
    }
    final advertised = _listedLocation(migration.targetLocationId);
    if (advertised?.protocolsAdvertised == true ||
        pendingTargetLocation?.id != migration.targetLocationId) {
      pendingTargetLocation = advertised;
    }
    locationMigrationError = null;
    switch (migration.status) {
      case LocationMigrationStatus.draining:
        final source = _locationName(migration.sourceLocationId);
        locationMigrationMessage = source.isEmpty
            ? 'Retrait de l’accès au serveur VPN…'
            : 'Retrait de l’accès à $source…';
        _scheduleLocationMigrationPoll(
          migration.retryAfterSeconds,
          serverWait: migration.hasRetryAfterHeader,
        );
        break;
      case LocationMigrationStatus.activating:
        final destination = _locationName(migration.targetLocationId);
        locationMigrationMessage = destination.isEmpty
            ? 'Activation sur le serveur VPN…'
            : 'Activation sur $destination…';
        _scheduleLocationMigrationPoll(
          migration.retryAfterSeconds,
          serverWait: migration.hasRetryAfterHeader,
        );
        break;
      case LocationMigrationStatus.ready:
        if (cancelled) {
          // A stop waits for its command. Finalize after this command exits.
          _scheduleLocationMigrationPoll(1);
        } else {
          await _finishLocationMigration(migration, operationId: operationId);
        }
        break;
      case LocationMigrationStatus.blocked:
        _migration.cancelScheduledPoll();
        await _reconcileMissingLocationMigration(
          message: 'Le changement de serveur nécessite une intervention. Réessayez plus tard ou contactez l’assistance.',
        );
        break;
    }
    if (_isCurrentSession(sessionEpoch, userId)) _notify();
  }

  String _locationName(String locationId) =>
      _listedLocation(locationId)?.displayName.trim() ??
      '';

  /// Polls the server's migration until it ends (see
  /// [LocationMigrationTracker.schedulePoll]).
  void _scheduleLocationMigrationPoll(
    int seconds, {
    bool serverWait = false,
  }) => _migration.schedulePoll(
    seconds,
    () => unawaited(
      _connectAfterLocationMigration(
        locationMigration == null
            ? _resumeStoredLocationMigration()
            : _pollLocationMigration(),
      ),
    ),
    serverWait: serverWait,
  );

  /// A launch connection waits for the server change that an earlier run left
  /// unfinished: it starts once this [step] was the last one.
  Future<void> _connectAfterLocationMigration(Future<void> step) async {
    await step;
    await _resumeDeferredStartupAutoConnect();
  }

  Future<void> _pollLocationMigration() async {
    if (!canPollLocationMigration) return;
    final migration = locationMigration;
    if (migration == null) return;
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    bool sameMigration() =>
        epoch == _migration.epoch &&
        _isCurrentSession(sessionEpoch, userId) &&
        locationMigration?.migrationId == migration.migrationId &&
        locationMigration?.deviceId == migration.deviceId;
    isPollingLocationMigration = true;
    _notify();
    try {
      final token = await _safe(_accessToken());
      if (!sameMigration()) return;
      if (token == null) {
        // An unreadable session is not the end of the migration: it still
        // refuses connections, so it is followed again shortly.
        locationMigrationError = 'La progression du changement de serveur est momentanément indisponible.';
        _scheduleLocationMigrationPoll(5);
        return;
      }
      if (migration.status == LocationMigrationStatus.ready ||
          migration.status == LocationMigrationStatus.blocked) {
        await _acceptLocationMigration(migration);
        return;
      }
      final update = await _api.getLocationMigration(
        token: token,
        deviceId: migration.deviceId,
        migrationId: migration.migrationId,
      );
      if (!sameMigration()) return;
      if (update.migrationId != migration.migrationId ||
          update.targetLocationId != migration.targetLocationId ||
          update.deviceId != migration.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(update);
    } on ApiException catch (error) {
      if (!sameMigration()) return;
      await _handleLocationMigrationError(error, keepResumeMarker: true);
    } catch (_) {
      if (!sameMigration()) return;
      locationMigrationError = 'La progression du changement de serveur est momentanément indisponible.';
      _scheduleLocationMigrationPoll(2);
    } finally {
      if (sameMigration()) {
        isPollingLocationMigration = false;
        _notify();
      }
    }
  }

  /// An authenticated device can carry just a location name. Prefer explicit
  /// capabilities to its legacy WireGuard default, never to an explicit
  /// withdrawal. A stored list is usable only for this marker's destination.
  Location? _readyLocation(String targetId) {
    final listed = _listedLocation(targetId);
    final device = _deviceRegistry.current?.location;
    final confirmed = device?.id == targetId ? device : null;
    final pending = pendingTargetLocation?.id == targetId
        ? pendingTargetLocation
        : null;
    if (confirmed != null &&
        confirmed.protocolsAdvertised &&
        !confirmed.supportedProtocols.contains(VpnProtocol.openVpn)) {
      return confirmed;
    }
    if (listed != null && listed.protocolsAdvertised) return listed;
    if (confirmed != null && confirmed.protocolsAdvertised) return confirmed;
    if (pending != null && pending.protocolsAdvertised) return pending;
    final target = confirmed ?? listed ?? pending;
    if (target == null || _migration.restoredProtocols.isEmpty) return target;
    return Location(
      id: target.id,
      city: target.city,
      countryCode: target.countryCode,
      displayName: target.displayName,
      supportedProtocols: _migration.restoredProtocols,
      supportedIpFamilies: target.supportedIpFamilies,
      p2pAllowed: target.p2pAllowed,
    );
  }

  /// The server the user chose since the followed change was asked for, by an
  /// earlier run or an account session that ended: the device goes there next.
  String? get _choiceIdSinceLocationChange {
    final id = selectedLocation?.id ?? _unavailableLocationId;
    return id == _migration.chosenLocationId ? id : null;
  }

  Location? get _nextMigrationDestination => _choiceIdSinceLocationChange == null
      ? pendingTargetLocation
      : selectedLocation;

  Future<void> _finishLocationMigration(
    LocationMigration migration, {
    int? operationId,
  }) async {
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final epoch = _migration.epoch;
    if (operationId == null) {
      final running = _connectionCommand;
      if (running != null) await _safe<void>(running);
      if (!_isCurrentSession(sessionEpoch, userId) ||
          epoch != _migration.epoch) {
        return;
      }
      if (isConnectionBusy) {
        _scheduleLocationMigrationPoll(2);
        return;
      }
      // macOS: the reconnection is the user's when the user asked for it
      // since a stop made outside the application that the runner still
      // reports: that Connect only started or joined the migration, so no
      // request of the user reached the runner. Otherwise it is automatic,
      // and a stop made since still holds.
      final requestedByUser =
          _migration.reconnectProtocol != null &&
          _migration.reconnectRequestedByUser &&
          _stoppedOutsideAppOverridden;
      final target = _nextMigrationDestination;
      final protocol = _migration.reconnectProtocol;
      final restoration = _migration.restoration;
      await _runConnectionCommand(
        (nextOperationId) async {
          await _finishLocationMigration(
            migration,
            operationId: nextOperationId,
          );
          _restoreTunnelAfterLocationChange(
            target,
            protocol,
            restoration,
            operationId: nextOperationId,
          );
        },
        initialState: vpnStatus,
        userConnect: requestedByUser,
        keepsLaunchRequest: _migration.reconnectProtocol == null,
      );
      // The finalization could not start, or was cancelled before it ended:
      // the ready migration still refuses connections, so it is followed
      // again instead of being left without any poll until the next launch.
      if (_isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch &&
          locationMigration != null &&
          !_migration.hasScheduledPoll) {
        _scheduleLocationMigrationPoll(2);
      }
      return;
    }
    _migration.cancelScheduledPoll();
    bool stillCurrent() {
      if (_acceptConnectionOperation(operationId) &&
          _isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch) {
        return true;
      }
      // A cancelled command (an explicit stop) ends this attempt, never the
      // migration: it is finalized again by the next poll, without the
      // reconnection the stop cancelled.
      if (_isCurrentSession(sessionEpoch, userId) &&
          epoch == _migration.epoch &&
          locationMigration != null) {
        _scheduleLocationMigrationPoll(2);
      }
      return false;
    }

    try {
      await refreshDevices();
      if (!stillCurrent()) return;
      if (!devicesReachable) {
        throw StateError('La destination ne peut pas être confirmée.');
      }
      final listed = _deviceRegistry.current?.location;
      if (listed != null && listed.id != migration.targetLocationId) {
        if (!_migration.observed) {
          // Another connection has moved the device since this change was
          // stored: the listed server is the one its traffic leaves from.
          final restoreListed =
              _migration.reconnectProtocol == null &&
              _choiceIdSinceLocationChange == null &&
              (selectedLocation?.id ?? _unavailableLocationId) ==
                  migration.targetLocationId;
          if (restoreListed) {
            await _store.saveSelectedLocation(listed.id);
            if (!stillCurrent()) return;
          }
          await _store.clearLocationMigration();
          if (!stillCurrent()) return;
          if (restoreListed) {
            _applyLocation(
              _listedLocation(listed.id) ?? listed,
              operationId: operationId,
            );
          }
          _migration.clear();
          return;
        }
        // The list may be a little late on a change that has just ended,
        // but it is never contradicted.
        if (++_migration.unconfirmedArrivals > 3) {
          await _reconcileMigrationDevice(
            'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.',
          );
          return;
        }
        throw StateError('L’appareil n’est pas sur la destination.');
      }
      // Only after ruling out an overtaken move do we need its destination.
      // A full node may be absent from discovery and available on the device.
      final target = _readyLocation(migration.targetLocationId);
      if (target == null) {
        if (++_migration.unconfirmedArrivals > 3) {
          await _reconcileMigrationDevice(
            'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.',
          );
          return;
        }
        throw StateError('La destination ne peut pas être confirmée.');
      }
      final choiceId = _choiceIdSinceLocationChange;
      final wanted = choiceId == null || choiceId == target.id
          ? target
          : selectedLocation;
      // A newer choice is already durable. Keep its ordering information
      // until the older marker is gone, including if this process exits.
      if (choiceId == null) {
        await _store.saveSelectedLocation(target.id);
        if (!stillCurrent()) return;
      }
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
      if (choiceId != null) {
        await _safe<void>(_store.saveSelectedLocation(choiceId));
        if (!stillCurrent()) return;
      }
      _deviceRegistry.invalidateSnapshots();
      _confirmDeviceServer(target);
      if (wanted == null) {
        _markUnavailableLocation(choiceId!);
        _migration.reconnectProtocol = null;
      } else {
        selectedLocation = wanted;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
      _connectionTargetLocation = wanted;
    } catch (_) {
      if (!stillCurrent()) return;
      locationMigrationMessage = null;
      locationMigrationError = 'Le serveur est prêt, mais sa confirmation locale a échoué. La reprise sera retentée automatiquement.';
      _scheduleLocationMigrationPoll(2);
      return;
    }
    final reconnectProtocol = _migration.reconnectProtocol;
    _migration.clear();
    locationMigrationMessage =
        'Serveur modifié. Vous pouvez maintenant vous connecter.';
    if (reconnectProtocol != null && profile != null) {
      vpnProtocol = reconnectProtocol;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        skipLocationMigrationCheck:
            _connectionTargetLocation?.id == migration.targetLocationId,
        forcedProtocol: reconnectProtocol,
        operationId: operationId,
      );
    } else {
      _prepareProfilesAfterMigration();
    }
  }

  void _prepareProfilesAfterMigration() {
    if (!_needsProfilePreparation) return;
    final command = _connectionCommand;
    if (command == null) {
      _scheduleProfilePreparation();
      return;
    }
    // The device snapshot was read while the migration was still active.
    // Provision the confirmed node once its command has released the lock.
    final epoch = _session.epoch;
    final userId = profile?.userId;
    unawaited(_safe<void>(command).then((_) {
      if (_isCurrentSession(epoch, userId)) _scheduleProfilePreparation();
    }));
  }

  Future<void> _handleLocationMigrationError(
    ApiException error, {
    bool keepResumeMarker = false,
  }) async {
    final localMessage = _localApiFailureMessage(error);
    _traceControllerFailure('account', 'location_migration', error);
    if (keepResumeMarker &&
        (error.statusCode == 408 ||
            error.statusCode == 429 ||
            error.statusCode >= 500)) {
      locationMigrationError = localMessage ?? 'La progression du changement de serveur est momentanément indisponible.';
      _scheduleLocationMigrationPoll(
        error.retryAfterSeconds ?? 2,
        serverWait: error.hasRetryAfterHeader ||
            (error.statusCode == 429 && error.retryAfterSeconds != null),
      );
      _notify();
      return;
    }
    _migration.cancelPolling();
    _emitDiagnosticError(
      _apiFailureDiagnostic(error, operation: 'refresh', stage: 'enrollment'),
    );
    // A migration kept for resumption still refuses connections: it is
    // followed again, slowly, rather than left without any poll until the
    // application restarts.
    void keepFollowing() {
      if (keepResumeMarker && locationMigration != null && profile != null) {
        _scheduleLocationMigrationPoll(
          LocationMigrationTracker.slowPollSeconds,
        );
      }
    }

    if (localMessage != null) {
      locationMigrationError = localMessage;
      if (!keepResumeMarker) {
        // The request never left this computer: no server change exists.
        locationMigrationMessage = null;
        locationMigration = null;
        pendingTargetLocation = null;
      }
      keepFollowing();
      _notify();
      return;
    }
    if (keepResumeMarker &&
        error.statusCode == HttpStatus.notFound &&
        error.observedHttpStatus == HttpStatus.notFound &&
        error.errorCode == 'not_found') {
      await _reconcileMissingLocationMigration();
      return;
    }
    final capacityIssue = _locationCapacityIssue(error);
    if (capacityIssue != null) {
      locationMigrationError = capacityIssue.message;
      await _refreshAfterCapacityRejection(capacityIssue, pendingTargetLocation);
    } else if (error.isUnauthorized) {
      await _expireLocalSession();
      // The change ended with its session. A sign-in completed meanwhile
      // leaves nothing to say.
      if (profile == null) {
        locationMigrationError =
            'Votre session a expiré. Connectez-vous de nouveau.';
        _notify();
      }
      return;
    } else if (_showAccountRefusal(error)) {
      locationMigrationError = null;
    } else {
      if (!keepResumeMarker &&
          error.observedHttpStatus == error.statusCode &&
          (error.errorCode == 'target_unavailable' ||
              AppController._locationMayBeGone.contains(error.statusCode))) {
        // The device is not on the server refused: its own may be full.
        _refreshLocationsInBackground(keepDeviceServer: true);
      }
      switch (error.errorCode) {
        case 'location_migration_pending':
          locationMigrationError = 'Un changement de serveur est déjà en cours pour cet appareil. Il sera repris ici dès que son identifiant est disponible.';
          break;
        case 'location_migration_blocked':
        case 'target_ca_mismatch':
          locationMigrationError = 'Le serveur cible ne peut pas être préparé pour le moment. Réessayez plus tard ou contactez l’assistance.';
          break;
        case 'target_unavailable':
        case 'openvpn_signer_unavailable':
          locationMigrationError = 'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.';
          break;
        case 'invalid_location':
        case 'not_found':
        case 'location_migration_conflict':
          locationMigrationError = 'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.';
          break;
        default:
          locationMigrationError = 'Le changement de serveur est momentanément indisponible. Réessayez plus tard.';
          break;
      }
    }
    locationMigrationMessage = null;
    if (keepResumeMarker &&
        capacityIssue == null &&
        // Only an answer the server really sent ends the migration; a
        // locally synthesized error proves nothing about it.
        error.observedHttpStatus == error.statusCode &&
        AppController._terminalLocationMigrationErrorCodes.contains(
          error.errorCode,
        )) {
      // The server refuses to carry this migration on: polling it would
      // refuse every connection for good. The device list decides, as for a
      // missing migration, where the device now is; an unreachable list
      // keeps the migration and follows it again.
      await _reconcileMissingLocationMigration(
        message: _migration.error!,
      );
      return;
    }
    if (!keepResumeMarker) {
      locationMigration = null;
      pendingTargetLocation = null;
    } else {
      keepFollowing();
    }
    _notify();
  }

  Future<void> _reconcileMissingLocationMigration({
    String message = 'Le changement de serveur ne peut pas être poursuivi. Actualisez les emplacements puis réessayez.',
  }) async {
    // A delayed terminal response runs outside the connection command that
    // prepared IPv4-only mode. Serialize its cleanup through the same command
    // finalizer. A live tunnel, a kill switch and any new owner keep priority.
    if (_connectionCommand == null &&
        _migration.reconnectProtocol != null &&
        _retainedProtectionProtocol != null &&
        activeProtocol == null &&
        ipv4OnlyEnabled &&
        !killSwitchEnabled) {
      final epoch = _migration.epoch;
      var started = false;
      await _runConnectionCommand((operationId) async {
        started = true;
        await _reconcileMigrationDevice(message, operationId: operationId);
      }, initialState: vpnStatus);
      if (!started && !_disposed && _migration.epoch == epoch) {
        _scheduleLocationMigrationPoll(2);
      }
      return;
    }
    await _reconcileMigrationDevice(message);
  }

  Future<void> _reconcileMigrationDevice(
    String message, {
    int? operationId,
  }) async {
    // Kept for the reconnection that a lost tunnel is still owed.
    if (_migration.restoration == TunnelRestoration.none) {
      _migration.reconnectProtocol = null;
    }
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    final migrationEpoch = _migration.epoch;
    final migration = locationMigration;
    final deviceRefreshEpoch = _deviceRegistry.refreshEpoch + 1;
    final deviceMutationEpoch = _deviceRegistry.mutationEpoch;
    bool sameMigration() =>
        _isCurrentSession(sessionEpoch, userId) &&
        migrationEpoch == _migration.epoch &&
        currentDeviceId == deviceId &&
        identical(locationMigration, migration);
    bool current() =>
        sameMigration() &&
        deviceRefreshEpoch == _deviceRegistry.refreshEpoch &&
        deviceMutationEpoch == _deviceRegistry.mutationEpoch;
    locationMigrationMessage = null;
    locationMigrationError = message;
    if (userId == null || deviceId == null) {
      // Nothing is left to reconcile it with, and a change that is kept
      // refuses every connection.
      _migration.clear();
      if (userId != null) locationMigrationError = message;
      _noteLocationMigrationEndedWithoutReconnect();
      _notify();
      return;
    }
    // Until the server's answer is reconciled, the migration is kept and,
    // since it refuses connections, followed again: never left blocking
    // without any poll. Reconciliation never releases the kill switch, and
    // leaves any reconnection to the automatic one.
    void retryLater() {
      if (!_isCurrentSession(sessionEpoch, userId) ||
          migrationEpoch != _migration.epoch) {
        return;
      }
      _scheduleLocationMigrationPoll(LocationMigrationTracker.slowPollSeconds);
      _notify();
    }

    // A newer device list or mutation (the Devices page, for example) only
    // supersedes this snapshot: the same migration is reconciled again
    // later instead of being left refusing connections without a poll.
    bool stillCurrent() {
      if (current()) return true;
      if (sameMigration()) retryLater();
      return false;
    }

    await refreshDevices();
    if (!stillCurrent()) return;
    if (!devicesReachable) {
      // The device's location cannot be confirmed yet.
      retryLater();
      return;
    }
    final confirmedLocation = _deviceRegistry.current?.location;
    // A terminal GET can arrive while a choice is still being written.
    // Serialize the entire decision with the preference write, including
    // deciding whether its write actually succeeded.
    var committed = false;
    final arrival = _preferences.experienceWriteQueue.then((_) async {
      if (!stillCurrent()) return;
      try {
        if (confirmedLocation != null && _choiceIdSinceLocationChange == null) {
          await _store.saveSelectedLocation(confirmedLocation.id);
          if (!stillCurrent()) return;
        }
        // A device listed without a location has no migration to resume.
        await _store.clearLocationMigration();
        if (!stillCurrent()) return;
        committed = true;
      } catch (_) {
        // Keep the resume state until the durable cleanup is confirmed.
        retryLater();
      }
    });
    _preferences.experienceWriteQueue = arrival;
    await arrival;
    if (!committed || !stillCurrent()) return;
    final choiceId = _choiceIdSinceLocationChange;
    final target = _nextMigrationDestination;
    final protocol = _migration.reconnectProtocol;
    final restoration = _migration.restoration;
    _migration.clear();
    locationMigrationError = message;
    if (confirmedLocation != null) {
      _confirmDeviceServer(confirmedLocation);
      if (choiceId == null) {
        selectedLocation = confirmedLocation;
        _locationSelectionUnavailable = false;
        _unavailableLocationId = null;
      }
      _prepareProfilesAfterMigration();
    }
    _noteLocationMigrationEndedWithoutReconnect();
    _restoreTunnelAfterLocationChange(
      target,
      protocol,
      restoration,
      operationId: operationId,
    );
    if (_isCurrentSession(sessionEpoch, userId)) _notify();
  }

  /// A migration ended without the reconnection it promised. A retained
  /// kill switch keeps blocking; its notice no longer says that the change
  /// continues.
  void _noteLocationMigrationEndedWithoutReconnect() {
    _migration.reconnectProtocol = null;
    if (vpnStatus == VpnStatus.blocked &&
        (_connectionCommand == null ||
            errorMessage == _locationChangeContinuesMessage)) {
      errorMessage = 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
    }
  }
}
