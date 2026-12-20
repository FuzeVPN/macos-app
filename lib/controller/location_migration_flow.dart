// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The steps of a server-side location migration: suspending the tunnel,
// following the server's drain and activation, then reconnecting or
// releasing what the migration retained. They run inside connection
// commands and share the connection state machine with every other VPN
// action, which is why they extend [AppController] instead of standing
// apart; the migration's own state lives in [LocationMigrationTracker].
extension LocationMigrationFlow on AppController {
  Future<void> _confirmPreparedLocationChange(int operationId) async {
    final target = pendingTargetLocation;
    if (target == null) return;
    final sourceProtocol = activeProtocol;
    final targetProtocol = _protocolForLocation(target);
    if (targetProtocol == null) {
      if (sourceProtocol != null) {
        _transitionConnection(operationId, VpnStatus.connected);
      } else if (!await _restoreRetainedNetworkProtection(
        operationId: operationId,
      )) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      errorMessage = 'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';
      pendingTargetLocation = null;
      _notify();
      return;
    }
    if (targetProtocol == VpnProtocol.openVpn) {
      await _startPreparedLocationMigration(
        operationId: operationId,
        reconnectProtocol: sourceProtocol,
        destinationProtocol: targetProtocol,
      );
      return;
    }

    // WireGuard has no asynchronous certificate migration. Stop the active
    // tunnel, select the destination, then reuse the existing registration
    // flow so the same logical device reconnects on the chosen node.
    try {
      if (sourceProtocol != null &&
          !await _suspendForLocationChange(
            sourceProtocol,
            operationId: operationId,
          )) {
        // The state is settled; the destination is no longer pending.
        if (_acceptConnectionOperation(operationId)) {
          pendingTargetLocation = null;
          _notify();
        }
        return;
      }
      if (!await _selectLocation(target, operationId: operationId)) {
        throw StateError('La destination n’a pas pu être enregistrée.');
      }
      pendingTargetLocation = null;
      if (!_transitionConnection(operationId, VpnStatus.preparing)) return;
      await _startDeviceConnection(
        identityWasReset: false,
        // Let the regular connection path perform its automatic fallback.
        forcedProtocol: protocolPreference == VpnProtocolPreference.automatic
            ? null
            : targetProtocol,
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
          await _wireguard.suspendForMigration();
        } else {
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'migration_tunnel_suspend_started',
          );
          await _openVpn.suspendForMigration();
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
    final target = pendingTargetLocation;
    final sessionEpoch = _session.epoch;
    final migrationEpoch = _migration.epoch;
    final token = await _safe(_accessToken());
    final activeProfile = profile;
    final deviceId = currentDeviceId;
    if (target == null ||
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
    final releaseAmneziaWg = locationLockedByAmneziaWg(target);
    _migration.resumeMarkerMissing = false;
    _migration.restoredProtocols = const {};
    locationMigrationError = null;
    locationMigrationMessage = 'Changement de serveur…';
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
      _deviceRegistry.invalidateSnapshots();
      final migration = await _api.startLocationMigration(
        token: token,
        deviceId: deviceId,
        locationId: target.id,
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
          ? destinationProtocol ??
                reconnectProtocol ??
                (connectWhenReady ? VpnProtocol.openVpn : null)
          : null;
      _migration.reconnectRequestedByUser = _connectionRequestedByUser;
      _migration.pollingStartedAt = _now();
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
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleLocationMigrationError(error);
    } catch (_) {
      if (!_acceptConnectionOperation(operationId)) return;
      locationMigrationError = 'Le changement de serveur n’a pas pu être démarré. Réessayez plus tard.';
      locationMigrationMessage = null;
      _notify();
    }
    if (_acceptConnectionOperation(operationId) && activeProtocol == null) {
      final retained = await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: locationMigrationError ?? 'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.',
      );
      if (!retained &&
          (vpnStatus == VpnStatus.preparing ||
              vpnStatus == VpnStatus.disconnecting)) {
        _transitionConnection(operationId, VpnStatus.disconnected);
      }
      _notify();
    }
  }

  Future<bool> _isTunnelStillConnected(VpnProtocol protocol) async {
    if (protocol == VpnProtocol.openVpn) return _openVpn.isConnected();
    if (!await _wireguard.isConnected()) return false;
    return await _wireGuardBackend() == protocol;
  }

  Future<void> _resumeStoredLocationMigration({int? operationId}) async {
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final activeProfile = profile;
    final token = await _safe(_accessToken());
    final marker = await _safe(_store.locationMigration());
    if (activeProfile == null ||
        marker == null ||
        !_isCurrentSession(sessionEpoch, activeProfile.userId) ||
        epoch != _migration.epoch ||
        marker.userId != activeProfile.userId ||
        marker.deviceId != currentDeviceId) {
      return;
    }
    // Starts the clock of the fast polling window before any reschedule,
    // so that a lasting failure slows down instead of polling every 5 s.
    _migration.pollingStartedAt ??= _now();
    if (token == null) {
      // The marker says a migration may be running: an unreadable session
      // postpones following it, never abandons it.
      locationMigrationError = 'Le changement de serveur sera repris lorsque la connexion sera disponible.';
      _scheduleLocationMigrationPoll(5);
      _notify();
      return;
    }
    final target = locations
        .where((item) => item.id == marker.targetLocationId)
        .firstOrNull;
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
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
      if (migration.migrationId != marker.migrationId ||
          migration.targetLocationId != marker.targetLocationId ||
          migration.deviceId != marker.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(migration, operationId: operationId);
    } on ApiException catch (error) {
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
      await _handleLocationMigrationError(error, keepResumeMarker: true);
    } catch (_) {
      if (!_isCurrentSession(sessionEpoch, activeProfile.userId) ||
          epoch != _migration.epoch) {
        return;
      }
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
    final advertised = locations
        .where((item) => item.id == migration.targetLocationId)
        .firstOrNull;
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
        _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
        break;
      case LocationMigrationStatus.activating:
        final destination = _locationName(migration.targetLocationId);
        locationMigrationMessage = destination.isEmpty
            ? 'Activation sur le serveur VPN…'
            : 'Activation sur $destination…';
        _scheduleLocationMigrationPoll(migration.retryAfterSeconds);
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
      locations
          .where((item) => item.id == locationId)
          .firstOrNull
          ?.displayName.trim() ??
      '';

  /// Polls the server's migration until it ends (see
  /// [LocationMigrationTracker.schedulePoll]).
  void _scheduleLocationMigrationPoll(int seconds) => _migration.schedulePoll(
    seconds,
    () => unawaited(
      locationMigration == null
          ? _resumeStoredLocationMigration()
          : _pollLocationMigration(),
    ),
  );

  Future<void> _pollLocationMigration() async {
    if (isPollingLocationMigration || locationMigration == null) return;
    final epoch = _migration.epoch;
    final sessionEpoch = _session.epoch;
    final userId = profile?.userId;
    isPollingLocationMigration = true;
    _notify();
    try {
      final token = await _safe(_accessToken());
      final migration = locationMigration;
      if (migration == null ||
          epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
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
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      if (update.migrationId != migration.migrationId ||
          update.targetLocationId != migration.targetLocationId ||
          update.deviceId != migration.deviceId) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      await _acceptLocationMigration(update);
    } on ApiException catch (error) {
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      await _handleLocationMigrationError(error, keepResumeMarker: true);
    } catch (_) {
      if (epoch != _migration.epoch ||
          !_isCurrentSession(sessionEpoch, userId)) {
        return;
      }
      locationMigrationError = 'La progression du changement de serveur est momentanément indisponible.';
      _scheduleLocationMigrationPoll(2);
    } finally {
      if (epoch == _migration.epoch &&
          _isCurrentSession(sessionEpoch, userId)) {
        isPollingLocationMigration = false;
        _notify();
      }
    }
  }

  /// An authenticated device can carry just a location name. Prefer explicit
  /// capabilities to its legacy WireGuard default, never to an explicit
  /// withdrawal. A stored list is usable only for this marker's destination.
  Location? _readyLocation(String targetId) {
    final listed = locations.where((item) => item.id == targetId).firstOrNull;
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
      await _runConnectionCommand(
        (nextOperationId) =>
            _finishLocationMigration(migration, operationId: nextOperationId),
        initialState: vpnStatus,
        userConnect: requestedByUser,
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
      // A ready migration belongs to this device even if its destination has
      // since filled up and disappeared from the public discovery catalogue.
      final target = _readyLocation(migration.targetLocationId);
      if (!devicesReachable || target == null) {
        throw StateError('La destination ne peut pas être confirmée.');
      }
      // Commit durable state before clearing the visible pending migration.
      await _store.saveSelectedLocation(target.id);
      if (!stillCurrent()) return;
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
      _deviceRegistry.invalidateSnapshots();
      realDeviceLocation = target;
      selectedLocation = target;
      _connectionTargetLocation = target;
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
        skipLocationMigrationCheck: true,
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
      _scheduleLocationMigrationPoll(error.retryAfterSeconds ?? 2);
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
      _refreshAfterCapacityRejection(capacityIssue, pendingTargetLocation);
    } else if (error.isUnauthorized) {
      await _expireLocalSession();
      locationMigrationError =
          'Votre session a expiré. Connectez-vous de nouveau.';
    } else {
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
        !error.isUnauthorized &&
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
      await _runConnectionCommand((_) async {
        started = true;
        await _reconcileMigrationDevice(message);
      }, initialState: vpnStatus);
      if (!started && !_disposed && _migration.epoch == epoch) {
        _scheduleLocationMigrationPoll(2);
      }
      return;
    }
    await _reconcileMigrationDevice(message);
  }

  Future<void> _reconcileMigrationDevice(String message) async {
    _migration.reconnectProtocol = null;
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
      _notify();
      return;
    }
    // Until the server's answer is reconciled, the migration is kept and,
    // since it refuses connections, followed again: never left blocking
    // without any poll. Reconciliation never releases the kill switch or
    // reconnects.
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
    try {
      if (confirmedLocation != null) {
        await _store.saveSelectedLocation(confirmedLocation.id);
        if (!stillCurrent()) return;
      }
      // A device the server lists without any location has no migration to
      // resume either: keeping the marker would refuse every connection.
      await _store.clearLocationMigration();
      if (!stillCurrent()) return;
    } catch (_) {
      // Keep the resume state until the durable cleanup is confirmed.
      retryLater();
      return;
    }
    _migration.clear();
    locationMigrationError = message;
    if (confirmedLocation != null) {
      selectedLocation = confirmedLocation;
      realDeviceLocation = confirmedLocation;
      _locationSelectionUnavailable = false;
      _unavailableLocationId = null;
      _prepareProfilesAfterMigration();
    }
    _noteLocationMigrationEndedWithoutReconnect();
    if (_isCurrentSession(sessionEpoch, userId)) _notify();
  }

  /// A migration ended without the reconnection it promised. A retained
  /// kill switch keeps blocking; its notice no longer says that the change
  /// continues, and the next Connect or Disconnect is the user's.
  void _noteLocationMigrationEndedWithoutReconnect() {
    _migration.reconnectProtocol = null;
    if (_connectionCommand == null && vpnStatus == VpnStatus.blocked) {
      errorMessage = 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.';
    }
  }
}
