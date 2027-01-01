// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

// The account session's steps: signing in (password or browser), loading
// the profile, validating a session saved by an earlier launch and
// retrying that validation, and expiring a session the server refused.
// Each step must observe the VPN commands it may not overlap and the
// identity changes it causes natively, so they extend [AppController]; the
// session's own state lives in [AccountSession].
extension AccountSessionFlow on AppController {
  /// During a saved-account read or after expiry there may be no profile.
  /// For work tied to a known user, [_isCurrentSession] also checks the ID.
  bool _isCurrentSessionEpoch(int epoch) =>
      !_disposed && !_session.isSigningOut && epoch == _session.epoch;

  Future<void> _loadProfile(String? token, {int? expectedSessionEpoch}) async {
    final sessionEpoch = expectedSessionEpoch ?? _session.epoch;
    bool canRead() =>
        !_disposed &&
        !_session.isSigningOut &&
        !_session.verificationDeferredByServer &&
        sessionEpoch == _session.epoch;
    if (!canRead()) {
      return;
    }
    final clock = Stopwatch()..start();
    if (token == null) {
      _traceControllerPhase(
        'account',
        'session_validation',
        'skipped',
        code: 'no_saved_session',
      );
      return;
    }
    _traceControllerPhase('account', 'session_validation', 'begin');
    try {
      // A pending request is resumed, a classic session converted and a
      // renewable one renewed when due before the saved session is checked.
      final current = await _sessions.current(token, upgrade: true);
      if (!canRead()) return;
      final loaded = await _api.me(current);
      if (!_isCurrentSessionEpoch(sessionEpoch)) {
        _traceControllerPhase(
          'account',
          'session_validation',
          'discarded',
          code: 'superseded',
          durationMs: clock.elapsedMilliseconds,
        );
        return;
      }
      // Changing profiles discards a foreign activation. Before that,
      // retain its ownership evidence for versions without an owner record.
      final activation = _stealth.cache;
      final cachedOwner = activation?.configuration.deviceId == currentDeviceId
          ? activation?.accountId
          : null;
      // Without any sign-in or sign-out since the launch (epoch 0), what this
      // window recorded already belongs to the saved account.
      if (!PlatformFeatures.diagnosticReports && sessionEpoch == 0) {
        _diagnosticAccount ??= loaded.userId;
      }
      profile = loaded;
      // Saving the token and changing the owner are separate Keychain
      // writes. The previous window may have quit between the two.
      await _recallDevice(loaded.userId, cachedOwner: cachedOwner);
      if (!_isCurrentSession(sessionEpoch, loaded.userId)) return;
      _pendingSignIn = null;
      _session.finishVerification();
      _traceSavedSessionVerification(
        'saved_session_verification_succeeded',
        durationMs: clock.elapsedMilliseconds,
      );
      _bindDiagnosticSession();
      _notify();
    } on ApiException catch (error) {
      if (!_isCurrentSessionEpoch(sessionEpoch)) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        _session.finishVerification();
        _traceSavedSessionVerification(
          'saved_session_verification_rejected',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        await _clearRejectedSavedSessionToken(sessionEpoch);
      } else {
        _session.validationPending = true;
        final seconds = error.retryAfterSeconds;
        // A 503 can defer verification for maintenance. A 429 can also
        // supply its delay in the API's JSON response.
        final deferred =
            error.statusCode == HttpStatus.tooManyRequests ||
            (error.statusCode == HttpStatus.serviceUnavailable &&
                error.hasRetryAfterHeader);
        if (deferred && seconds != null && seconds > 0) {
          _session.deferVerification(
            Duration(seconds: seconds),
            _savedVerificationDue,
          );
        }
        _session.verificationErrorMessage =
            _localApiFailureMessage(error) ??
            (error.errorCode == 'api_resolution_unavailable' ||
                    error.errorCode == 'request_timeout'
                ? AppController._serviceUnreachableMessage
                : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.');
        _traceSavedSessionVerification(
          'saved_session_verification_pending',
          code: error.diagnosticErrorCode,
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
      }
    } catch (error) {
      // An unavailable API does not invalidate the saved session. The profile
      // stays unverified until a later successful authentication check.
      if (!_isCurrentSessionEpoch(sessionEpoch)) return;
      _session.validationPending = true;
      _session.verificationErrorMessage =
          error is HandshakeException && _api.clockLooksWrong
          ? AppController._wrongClockMessage
          : error is SocketException ||
              error is HttpException ||
              error is HandshakeException ||
              error is TimeoutException
          ? AppController._serviceUnreachableMessage
          : 'Le service de connexion est momentanément indisponible. Réessayez plus tard.';
      _traceSavedSessionVerification(
        'saved_session_verification_pending',
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
    }
  }

  Future<void> _clearRejectedSavedSessionToken(int expectedEpoch) async {
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        expectedEpoch != _session.epoch) {
      return;
    }
    // Keep the rejected credential's cleanup in the same exclusion window as
    // account expiry. A newer login must never be erased by an older deletion.
    _suspendDiagnostics(purge: false);
    _session.expired = true;
    _resetStealthAccount();
    final reconnecting = _automaticReconnectIntent;
    if (reconnecting != null && !_resumesWithoutAccount(reconnecting)) {
      _cancelAutomaticReconnect();
    }
    _session.isExpiring = true;
    try {
      await _sessions.clear();
    } catch (_) {
      if (!_disposed && expectedEpoch == _session.epoch) {
        errorMessage = 'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
      }
    } finally {
      _session.isExpiring = false;
    }
  }

  Future<String?> _readSavedSessionToken() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('storage', 'saved_session_storage', 'begin');
    final epoch = _session.epoch;
    try {
      final token = await _store.token();
      if (!_isCurrentSessionEpoch(epoch)) return null;
      _session.markStorageReadable();
      _traceControllerPhase(
        'storage',
        'saved_session_storage',
        'completed',
        code: token == null ? 'absent' : 'present',
        durationMs: clock.elapsedMilliseconds,
      );
      return token;
    } catch (error) {
      if (_isCurrentSessionEpoch(epoch)) {
        // A failed read cannot establish that no account was saved.
        _session.markStorageUnreadable(
          corrupt: SessionRenewal.corruptSessionRead(error),
        );
        _traceSavedSessionVerification(
          'saved_session_storage_unavailable',
          error: error,
          stage: 'saved_session_storage',
          durationMs: clock.elapsedMilliseconds,
        );
      }
      return null;
    }
  }

  void _traceSavedSessionVerification(
    String event, {
    String? code,
    Object? error,
    String stage = 'session_validation',
    int? durationMs,
  }) => AccountSession.traceVerification(
    event,
    code: code,
    error: error,
    stage: stage,
    durationMs: durationMs,
  );

  void _cancelSavedSessionVerificationRetry() =>
      _session.cancelVerificationRetry();

  /// macOS: the account is verified through the kill switch that blocks the
  /// traffic (see [_savedSessionHeldByProtection]).
  bool get _verifiesSavedSessionWhileBlocked =>
      PlatformFeatures.apiUnderKillSwitch &&
      _retainedKillSwitchVerified &&
      savedSessionVerificationPending;

  /// Whether the user can ask for the verification of the saved session now.
  bool get canRetrySavedSessionVerification =>
      savedSessionVerificationPending &&
      !_session.verificationDeferredByServer &&
      !isVerifyingSavedSession &&
      !_runtimeVerificationPending &&
      !_savedSessionHeldByProtection &&
      !isConnectionBusy;

  bool get canClearCorruptSession =>
      isInitialized &&
      !_disposed &&
      profile == null &&
      _session.storageUnavailable &&
      _session.storageCorrupt &&
      !_session.isSigningOut &&
      !_session.signInInProgress &&
      !_session.isExpiring &&
      !_isInstallingUpdate &&
      canRetrySavedSessionVerification;

  /// Forget only the unreadable local credentials. The tunnel, device
  /// binding, identity, preferences and pending revocations all stay intact.
  Future<void> clearCorruptSession() async {
    if (!canClearCorruptSession) return;
    final epoch = _session.epoch;
    _cancelSavedSessionVerificationRetry();
    _session.recoveryInProgress = true;
    _session.isExpiring = true;
    _notify();
    var readable = false;
    try {
      final cleared = await _sessions.clearIfCorrupt();
      if (_disposed || epoch != _session.epoch) return;
      if (cleared) {
        _session.epoch++;
        _session.markStorageReadable();
        _session.validationPending = false;
        _session.expired = requiresExplicitDisconnect;
        _cancelStartupAutoConnect();
        _pendingSignIn = null;
      } else {
        readable = true;
      }
    } catch (error) {
      if (!_disposed && epoch == _session.epoch) {
        if (error is PlatformException && error.code == 'storage_access_denied') {
          _session.markStorageUnreadable();
        }
        _session.verificationErrorMessage =
            'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
        _traceControllerFailure('storage', 'saved_session_storage', error);
      }
    } finally {
      _session.isExpiring = false;
      _session.recoveryInProgress = false;
      if (!_disposed) _notify();
    }
    if (readable) await retrySavedSessionVerification();
  }

  /// A stored migration already has its own poll for the selection.
  bool get _launchChoiceMissing =>
      _preferences.protocolNeedsReload ||
      (_migration.waitingForChoice && _migration.resumingId == null);

  bool get _launchDataMissing =>
      _launchChoiceMissing ||
      (!apiReachable &&
          (_deferredStartupAutoConnect ||
              (profile != null && locations.isEmpty)));

  void _scheduleSavedSessionVerificationRetry() {
    final endless = _verifiesSavedSessionWhileBlocked;
    final delays = endless
        ? AccountSession.blockedVerificationDelays
        : _deferredStartupAutoConnect || _launchChoiceMissing
        ? AppController._serviceStartupVerificationDelays
        : AccountSession.verificationDelays;
    if (_disposed ||
        _session.isSigningOut ||
        !isInitialized ||
        (!savedSessionVerificationPending && !_launchDataMissing) ||
        _session.recoveryInProgress ||
        _runtimeVerificationPending ||
        isConnectionBusy ||
        _savedSessionHeldByProtection ||
        runtimeOwnedByAnotherUser) {
      return;
    }
    _session.scheduleVerificationRetry(
      delays,
      (epoch) => !_disposed && epoch == _session.epoch,
      _savedVerificationDue,
      endless: endless,
    );
  }

  void _savedVerificationDue(int epoch) {
    if (_disposed || epoch != _session.epoch) return;
    _api.invalidateBootstrapCache();
    unawaited(() async {
      if (savedSessionVerificationPending) {
        await _recoverSavedSession(allowAutoConnect: false);
      } else if (_launchDataMissing) {
        final retryChoice = _launchChoiceMissing;
        if (retryChoice) await _retryConnectionChoices();
        if (_disposed || epoch != _session.epoch) return;
        if (!apiReachable) {
          final saved = !retryChoice && _migration.resumingId == null
              ? await _readLaunchLocation()
              : null;
          if (_disposed || epoch != _session.epoch) return;
          await refreshLocations(saved);
        } else if (retryChoice &&
            !_connectionChoicesPending &&
            _needsProfilePreparation) {
          _scheduleProfilePreparation();
        }
      }
      if (_disposed || epoch != _session.epoch) return;
      await _resumeDeferredStartupAutoConnect();
      _scheduleSavedSessionVerificationRetry();
    }());
  }

  /// The account just loaded under the kill switch: the reconnection that
  /// lacked it does not wait for its next slow attempt. A server change that
  /// is still followed refuses every attempt: it connects when it ends, also
  /// for a user who [signedIn] without the automatic reconnection.
  void _reconnectWithLoadedAccount({bool signedIn = false}) {
    final protocol = _automaticReconnectIntent ?? _retainedProtectionProtocol;
    final followed = isLocationMigrationActive;
    if (!PlatformFeatures.apiUnderKillSwitch ||
        // With exclusions, the same kill switch shows an error.
        !_blockedForRetry ||
        _disconnectUnconfirmed ||
        protocol == null ||
        (!automaticReconnectEnabled && !(followed && signedIn)) ||
        _userStoppedVpn ||
        usesAnotherAccountsVpn ||
        isConnectionBusy) {
      return;
    }
    if (followed) {
      _cancelAutomaticReconnect();
      _migration
        ..reconnectProtocol = protocol
        ..restoration = TunnelRestoration.afterAnyFailure;
      return;
    }
    _automaticReconnectIntent = protocol;
    _automaticReconnectTimer?.cancel();
    _automaticReconnectTimer = null;
    _automaticReconnectAttempts = 0;
    _scheduleAutomaticReconnect();
  }

  Future<void> _recoverSavedSession({bool allowAutoConnect = true}) async {
    if (!savedSessionVerificationPending ||
        _session.verificationDeferredByServer ||
        _session.recoveryInProgress ||
        !isInitialized ||
        _disposed ||
        _session.isSigningOut ||
        _session.signInInProgress ||
        isConnectionBusy ||
        _runtimeVerificationPending ||
        _savedSessionHeldByProtection ||
        runtimeOwnedByAnotherUser) {
      return;
    }
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'saved_session_recovery', 'begin');
    final epoch = _session.epoch;
    _session.recoveryInProgress = true;
    _notify();
    try {
      final token = await _readSavedSessionToken();
      if (!_isCurrentSessionEpoch(epoch)) return;
      if (_session.storageUnavailable) return;
      if (token == null) {
        _session.validationPending = false;
        _cancelSavedSessionVerificationRetry();
        return;
      }
      await _loadProfile(token);
      final userId = profile?.userId;
      bool current() => userId != null && _isCurrentSession(epoch, userId);
      if (!current() || savedSessionVerificationPending) return;
      final savedLocation = await _readLaunchLocation();
      if (!current()) return;
      await refreshLocations(savedLocation);
      // The public catalogue can finish after a sign-out and a new login.
      // Never use its completion to start work on the replacement account.
      if (!current()) return;
      await refreshDevices();
      if (!current()) return;
      await _resumeStoredLocationMigration();
      // [allowAutoConnect] was decided before the requests above: an
      // explicit stop made meanwhile still wins over the launch connection.
      if (current() &&
          _canAutoConnectOnLaunch &&
          allowAutoConnect &&
          vpnStatus == VpnStatus.disconnected &&
          !isConnectionBusy) {
        _deferredStartupAutoConnect = true;
        await _resumeDeferredStartupAutoConnect();
      }
      if (current()) {
        _reconnectWithLoadedAccount();
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'saved_session_recovery',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      _session.recoveryInProgress = false;
      _scheduleSavedSessionVerificationRetry();
      _traceControllerPhase(
        'account',
        'saved_session_recovery',
        'finished',
        code: savedSessionVerificationPending
            ? 'verification_pending'
            : 'settled',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!_disposed) _notify();
    }
  }

  Future<T> _browserWork<T>(Future<T> work, Completer<void> cancellation) =>
      Future.any([
        work,
        cancellation.future.then<T>((_) => throw BrowserAuthException.canceled),
      ]);

  Future<AuthSession> _authenticateWithBrowser(
    Completer<void> cancellation,
  ) async {
    final clock = Stopwatch()..start();
    Future<T> beforeDeadline<T>(Future<T> work) {
      final remaining = _browserAuth.timeout - clock.elapsed;
      return _browserWork(work, cancellation)
          .timeout(
            remaining > Duration.zero ? remaining : Duration.zero,
            onTimeout: () => throw BrowserAuthException.timeout,
          )
          .then((value) {
            if (clock.elapsed >= _browserAuth.timeout) {
              throw BrowserAuthException.timeout;
            }
            return value;
          });
    }

    browserSignInStatus = BrowserSignInStatus.openingBrowser;
    errorMessage = null;
    _notify();
    _browserAuthStage = 'browser_auth_listener';
    _traceControllerPhase('account', 'browser_auth_listener', 'begin');
    _browserAuth.pageTexts = AppStrings.forLanguage(language.resolved)
        .browserAuthPageTexts;
    final creating = _browserAuth.start();
    // Binding can finish after an explicit cancellation. Close that listener
    // as well; it must never become an orphan waiting for browser traffic.
    unawaited(
      creating.then<void>((attempt) {
        if (cancellation.isCompleted) unawaited(attempt.dispose());
      }, onError: (Object _, StackTrace _) {}),
    );
    final attempt = await beforeDeadline(creating);
    _browserAuthAttempt = attempt;
    _traceControllerPhase('account', 'browser_auth_listener', 'completed');
    final url = attempt.authorizationUri(
      BrandConfig.portalDesktopConnect,
      BrandConfig.desktopBrowserClientId,
    );
    _browserAuthorizationUri = url;
    _browserAuthStage = 'browser_auth_open';
    _traceControllerPhase('account', 'browser_auth_open', 'begin');
    bool opened;
    try {
      opened = await beforeDeadline(
        _browserLauncher(url).timeout(const Duration(seconds: 10)),
      );
    } on BrowserAuthException {
      rethrow;
    } catch (_) {
      // Platform messages can contain the complete authorization URL.
      throw BrowserAuthException.launchFailed;
    }
    if (!opened) {
      throw BrowserAuthException.launchFailed;
    }
    _traceControllerPhase('account', 'browser_auth_open', 'completed');
    browserSignInStatus = BrowserSignInStatus.waitingForBrowser;
    _notify();
    _browserAuthStage = 'browser_auth_callback';
    _traceControllerPhase('account', 'browser_auth_callback', 'begin');
    final code = await beforeDeadline(attempt.callback);
    _traceControllerPhase('account', 'browser_auth_callback', 'completed');
    browserSignInStatus = BrowserSignInStatus.completingSignIn;
    _notify();
    _browserAuthStage = 'browser_auth_exchange';
    _traceControllerPhase('account', 'browser_auth_exchange', 'begin');
    // Do not retry this one-use code after a lost response. A fresh explicit
    // browser authorization is required instead.
    final session = await beforeDeadline(
      _api.exchangeWindowsBrowserCode(
        code: code,
        redirectUri: attempt.redirectUri,
        codeVerifier: attempt.codeVerifier,
      ),
    );
    _traceControllerPhase('account', 'browser_auth_exchange', 'completed');
    // Once the token arrives within the authorization deadline, finalize the
    // normal session. Do not interrupt protected storage with that deadline.
    await _browserWork(_window.show(), cancellation);
    return session;
  }

  /// Passive read of both tunnels and protections after an identity change
  /// or its refusal. A command that began meanwhile owns the state instead.
  Future<void> _observeNativeStateAfterIdentityChange() async {
    if (_disposed || _connectionCommand != null || _stopRequest != null) {
      return;
    }
    await _loadTunnelState(
      observationOnly: true,
      expectedGeneration: _connectionStateMachine.generation,
    );
    if (!_disposed) _notify();
  }

  Future<bool> _performSignIn(
    Future<AuthSession> Function() authenticate, {
    bool browser = false,
  }) async {
    if (_canResumeAccountWithVpn && _automaticReconnectInProgress) {
      // An attempt to resume the tunnel needs no account and ends by itself.
      await _safe<void>(_connectionCommand ?? Future<void>.value());
    }
    if (_session.isSigningOut ||
        _session.isExpiring ||
        _disposed ||
        _session.signInInProgress ||
        browserSignInBusy) {
      return false;
    }
    if (runtimeOwnedByAnotherUser) {
      errorMessage = AppController._otherSessionMessage;
      _notify();
      return false;
    }
    if (_runtimeVerificationPending) {
      errorMessage = _runtimeVerificationFailureMessage;
      _notify();
      return false;
    }
    // Preparing another account's identity stops its tunnel and releases its
    // protection natively: a sign-in never starts while a VPN command exists,
    // nor over a tunnel or a retained protection, except that of the account
    // that signs in again (see [AppController.signInKeepsVpn]).
    if (_signInBlockedByVpn || (browser && browserSignInBlocked)) {
      errorMessage = AppController._disconnectBeforeSignInMessage;
      _notify();
      return false;
    }
    _session.signInInProgress = true;
    // After several refusals, still what the first one replaced.
    final earlier = _signInRefusal;
    final replaced = earlier != null && errorMessage == earlier.message
        ? earlier.replaced
        : errorMessage;
    _signInRefusal = null;
    // Nothing queued for the session being replaced may start a command
    // while the identity changes (see [_runConnectionCommand]), nor after
    // it for the next account: no automatic reconnect, no reconnect after a
    // migration, no deferred launch connection.
    final pausedReconnect = _automaticReconnectIntent;
    final chosenLocation = _locationChosenWhileDown;
    final failedChange = _failedLocationChange;
    _cancelAutomaticReconnect();
    _migration.reconnectProtocol = null;
    _cancelStartupAutoConnect();
    final generation = ++_session.signInGeneration;
    // An older saved-session validation must not overwrite this new account.
    final previousUser = profile?.userId;
    final interruptedPoll = isPollingLocationMigration ? locationMigration : null;
    final sessionEpoch = _session.beginSignInEpoch();
    isPollingLocationMigration = false;
    _invalidateAccountRequests();
    bool ownsSignIn() =>
        !_session.isSigningOut &&
        !_disposed &&
        generation == _session.signInGeneration;
    bool current() => ownsSignIn() && sessionEpoch == _session.epoch;
    var credentialsAccepted = false;
    var profileLoaded = false;
    var signInStage = 'account_authentication';
    try {
      final session = await authenticate();
      if (!current()) return false;
      credentialsAccepted = true;
      signInStage = 'session_validation';
      final nextProfile = await _api.me(session.accessToken);
      if (!current()) return false;
      profileLoaded = true;
      signInStage = 'local_identity';
      // Under a VPN that stays, only the account that enrolled this computer
      // may sign in: for another one, the request below would replace the
      // identity, and its native refusal ignores a block held by OpenVPN.
      final owner = _session.expired ? await _enrolledDevice() : null;
      if (!current()) return false;
      // Replacing the identity may destroy the only remaining evidence of
      // a withdrawal whose protected write failed before sign-out.
      if (_deviceRegistry.removals.needsWrite) {
        final saved = await _saveDeviceRemovals();
        if (!current()) return false;
        if (!saved) {
          errorMessage = AppController._deviceStorageError;
          _notify();
          return false;
        }
      }
      bool blockedByVpn() =>
          _signInBlockedByVpn ||
          (requiresExplicitDisconnect &&
              owner?.accountId != nextProfile.userId);

      // A local WireGuard identity belongs to one VPN account only. The
      // native runner compares its protected account binding, removes the
      // identity of another account (macOS keeps it aside for its return),
      // then creates a fresh pair. No key material enters Dart here.
      // Authentication may have taken minutes: nothing may have started a
      // tunnel or a command meanwhile, and no await separates this check
      // from the native request.
      if (blockedByVpn()) {
        if (PlatformFeatures.isMacOS) {
          unawaited(_safe(_sessions.discard(session.accessToken)));
        }
        errorMessage = AppController._disconnectBeforeSignInMessage;
        _notify();
        return false;
      }
      final identityClock = Stopwatch()..start();
      _traceControllerPhase('account', 'local_identity', 'begin');
      await _wireguard.prepareIdentityForAccount(nextProfile.userId);
      _traceControllerPhase(
        'account',
        'local_identity',
        'completed',
        durationMs: identityClock.elapsedMilliseconds,
      );
      if (!current()) return false;
      // The identity request may have stopped a tunnel or released a
      // protection this window never recorded: the displayed state is the
      // native one, read again, never the one assumed before the request.
      await _observeNativeStateAfterIdentityChange();
      if (!current()) return false;
      if (blockedByVpn()) {
        errorMessage ??= AppController._disconnectBeforeSignInMessage;
        _notify();
        return false;
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      signInStage = 'saved_session_storage';
      final writing = _sessions.save(session.accessToken);
      _session.tokenWrite = writing;
      try {
        await writing;
      } finally {
        if (identical(_session.tokenWrite, writing)) _session.tokenWrite = null;
      }
      if (!current()) return false;
      profile = nextProfile;
      _dismissEndedLocationChange();
      _pendingSignIn = null;
      _session.finishVerification();
      _bindDiagnosticSession();
      signInStage = 'device_catalogue';
      await _recallDevice(nextProfile.userId);
      if (!current()) return false;
      if (!apiReachable) {
        // The launch could not read the list, and nothing connects without it.
        final savedLocation = await _safe(_store.selectedLocation());
        if (!current()) return false;
        await refreshLocations(savedLocation);
        if (!current()) return false;
      }
      // A list the server returned forgets a binding it no longer contains
      // (see [refreshDevices]). A list that could not be read proves
      // nothing: the binding is kept, so this PC is never enrolled twice.
      await refreshDevices();
      if (!current()) return false;
      // Sign-out cleared migration tracking even if the catalogue stayed
      // loaded. Only a marker for this account and device needs the ordering.
      await _resumeStoredLocationMigration(reloadChoiceIfPresent: true);
      if (!current()) return false;
      errorMessage = null;
      deviceEnrollmentIssue = null;
      _notify();
      // The completed sign-in converts its session into a renewable one.
      unawaited(_safe(_sessions.current(session.accessToken, upgrade: true)));
      return true;
    } on BrowserAuthException catch (error) {
      if (!current()) return false;
      _traceControllerFailure('account', _browserAuthStage, error);
      errorMessage = AppController._browserSignInFailureMessage(error.code);
      _notify();
      return false;
    } on ApiException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      final localMessage = _localApiFailureMessage(error);
      if (localMessage != null) {
        errorMessage = localMessage;
      } else if (browser && error.errorCode == 'desktop_auth_invalid_grant') {
        errorMessage = 'Cette demande de connexion a expiré ou a déjà été utilisée. Recommencez depuis FuzeVPN.';
      } else if (browser && error.errorCode == 'desktop_auth_unavailable') {
        errorMessage = 'La connexion par navigateur est momentanément indisponible. Utilisez votre adresse e-mail et votre mot de passe, ou réessayez plus tard.';
      } else if (browser &&
          !credentialsAccepted &&
          (error.errorCode == 'account_login_required' ||
              error.isUnauthorized)) {
        errorMessage = 'Reconnectez-vous à votre compte dans le navigateur, puis réessayez depuis FuzeVPN.';
      } else if (browser &&
          const {
            'desktop_auth_invalid_request',
            'invalid_json',
            'browser_auth_invalid_response',
          }.contains(error.errorCode)) {
        errorMessage = AppController._browserSignInFailureMessage(
          'browser_auth_invalid_response',
        );
      } else if (!credentialsAccepted &&
          error.statusCode == HttpStatus.unauthorized &&
          error.errorCode == 'invalid_credentials') {
        errorMessage = 'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.';
      } else if (error.isUnauthorized) {
        errorMessage = 'Votre session a expiré. Connectez-vous de nouveau.';
      } else if (error.statusCode == HttpStatus.tooManyRequests &&
          error.errorCode == 'rate_limited') {
        errorMessage = 'Trop de tentatives de connexion. Réessayez dans quelques instants.';
      } else {
        errorMessage = AppController._signInFailureMessage(
          credentialsAccepted: credentialsAccepted,
          profileLoaded: profileLoaded,
          networkFailure:
              (error.statusCode == HttpStatus.requestTimeout &&
                  error.errorCode == 'request_timeout') ||
              (error.statusCode == HttpStatus.serviceUnavailable &&
                  error.errorCode == 'api_resolution_unavailable'),
        );
      }
      _notify();
      return false;
    } on PlatformException catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      if (error.code == AppController._tunnelActiveCode) {
        // The service refused to replace the identity under a live tunnel
        // or protection: show what it holds, which needs a Disconnect.
        await _observeNativeStateAfterIdentityChange();
        if (!current()) return false;
        // The service also refuses while its state is transitional or
        // unknown (stop pending, unreadable status or protection), which
        // the passive reads may report as absent. The refusal itself proves
        // something remains: the state keeps an explicit Disconnect, which
        // stops both engines and releases both protections.
        if (!requiresExplicitDisconnect &&
            _connectionCommand == null &&
            _stopRequest == null &&
            _transitionConnection(null, VpnStatus.error)) {
          _disconnectUnconfirmed = true;
          activeProtocol = null;
          tunnelLocationId = null;
          connectedAt = null;
        }
      }
      errorMessage = error.code == AppController._tunnelActiveCode
          ? AppController._disconnectBeforeSignInMessage
          : error.code.startsWith('storage_') ||
                error.code.startsWith('secure_storage_')
          ? 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.'
          : error.code == 'runtime_owned_by_another_user'
          ? AppController._otherSessionMessage
          : 'Impossible de préparer l’identité VPN sécurisée de cet appareil.';
      _notify();
      return false;
    } catch (error) {
      if (!current()) return false;
      _traceControllerFailure(
        'account',
        browser && !credentialsAccepted ? _browserAuthStage : signInStage,
        error,
      );
      errorMessage = error is HandshakeException && _api.clockLooksWrong
          ? AppController._wrongClockMessage
          : AppController._signInFailureMessage(
              credentialsAccepted: credentialsAccepted,
              profileLoaded: profileLoaded,
              networkFailure:
                  error is SocketException ||
                  error is HttpException ||
                  error is HandshakeException ||
                  error is TimeoutException,
            );
      _notify();
      return false;
    } finally {
      _session.signInInProgress = false;
      _scheduleSavedSessionVerificationRetry();
      // The old poll can no longer publish or schedule its successor. A
      // refused sign-in may leave its original account and device in place.
      if (interruptedPoll != null &&
          previousUser != null &&
          _isCurrentSession(sessionEpoch, previousUser) &&
          identical(interruptedPoll, locationMigration) &&
          interruptedPoll.deviceId == currentDeviceId &&
          !isPollingLocationMigration &&
          !_migration.hasScheduledPoll) {
        _scheduleLocationMigrationPoll(interruptedPoll.retryAfterSeconds);
      }
      final loaded = profile != null && current();
      if (_blockedForRetry && (_accountSessionEnded || loaded)) {
        // The attempts to leave the block, also one with exclusions, go on to
        // the server chosen since: the native ones if the account did not
        // come back, all of them with it, even after a first connection that
        // fails.
        _automaticReconnectIntent ??= pausedReconnect;
        _locationChosenWhileDown ??= chosenLocation;
        _failedLocationChange ??= failedChange;
        if (loaded) {
          _reconnectWithLoadedAccount(signedIn: true);
        } else {
          _scheduleAutomaticReconnect();
        }
      }
      // The first authenticated requests may have ended this very session.
      // Their refusal still belongs to this dialog after the epoch change.
      if (profile == null &&
          ownsSignIn() &&
          (sessionEpoch == _session.epoch || _session.expired)) {
        _signInRefusal = (message: errorMessage, replaced: replaced);
      }
    }
  }

  Future<void> _expireLocalSession({bool resumeConnection = false}) async {
    if (_disposed || _session.isExpiring) return;
    _session.isExpiring = true;
    try {
      _cancelStartupAutoConnect();
      _suspendDiagnostics(purge: false);
      _session.epoch++;
      final expiringEpoch = _session.epoch;
      final runningConnection = _connectionCommand;
      if (runningConnection != null) {
        // An expired account must not accept a configuration or activation still
        // in flight. Native work already sent may finish, so retain uncertainty
        // until a passive observation can confirm the tunnel and filter state.
        _disconnectUnconfirmed = true;
        unawaited(_invalidateConnectionOperation(state: VpnStatus.error));
        unawaited(
          _observeConnectionAfterSessionExpiry(
            runningConnection,
            expiringEpoch,
          ),
        );
      }
      _clearSubscriptionState();
      _clearDnsFilterState();
      _session.finishVerification();
      final reconnecting = _automaticReconnectIntent;
      final attempts = _automaticReconnectAttempts;
      final chosenLocation = _locationChosenWhileDown;
      _cancelAutomaticReconnect();
      _migration.clear();
      currentDeviceId = null;
      profile = null;
      _session.expired = true;
      if (reconnecting != null && _resumesWithoutAccount(reconnecting)) {
        // The native resume needs no account: its attempts go on, until a
        // sign-in reaches the server chosen since.
        _automaticReconnectIntent = reconnecting;
        _locationChosenWhileDown = chosenLocation;
        _automaticReconnectAttempts = attempts;
        _scheduleAutomaticReconnect();
      }
      devices = const [];
      // The old refresh can no longer clear its spinner after the epoch bump.
      isLoadingDevices = false;
      _amneziaWgProfile = null;
      deviceErrorMessage = null;
      section = AppSection.connection;
      _pendingSignIn = resumeConnection
          ? _SignInPrompt.connect
          : _SignInPrompt.account;
      if (_session.signInInProgress && !_session.isSigningOut) {
        // The profile was accepted, but a subsequent request (for example
        // the device list) refused the new session before sign-in completed.
        errorMessage = 'Votre session a expiré. Connectez-vous de nouveau.';
      }
      _notify();
      var cleanupFailed = false;
      try {
        final writing = _session.tokenWrite;
        if (writing != null) await _safe<void>(writing);
        await _sessions.clear();
      } catch (_) {
        cleanupFailed = true;
      }
      try {
        await _store.clearCurrentDeviceId();
      } catch (_) {
        cleanupFailed = true;
      }
      if (cleanupFailed && !_disposed && expiringEpoch == _session.epoch) {
        errorMessage = 'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
        _notify();
      }
    } finally {
      _session.isExpiring = false;
    }
  }

  Future<void> _observeConnectionAfterSessionExpiry(
    Future<void> running,
    int expectedEpoch,
  ) async {
    await _safe<void>(running);
    // An explicit stop in progress disconnects and confirms on its own: the
    // observation reads what it leaves, never a state in the middle of it.
    final stopping = _stopRequest;
    if (stopping != null) await _safe<void>(stopping);
    if (!_isCurrentSessionEpoch(expectedEpoch)) return;
    await _loadTunnelState(observationOnly: true);
    if (_disposed || expectedEpoch != _session.epoch) return;
    // The connection interrupted here came up: no attempt is left to make.
    if (vpnStatus == VpnStatus.connected) _cancelAutomaticReconnect();
    _notify();
  }
}
