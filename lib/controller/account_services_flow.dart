// SPDX-License-Identifier: MPL-2.0
part of '../app_controller.dart';

const _dnsFilterUnconfirmedMessage =
    'Le changement du bloqueur de pub n’a pas pu être confirmé. Réessayez pour vérifier le réglage.';
const _subscriptionLoadFailure =
    'Les informations de votre abonnement ne peuvent pas être chargées pour le moment. Réessayez.';

/// Every request has its own identity, even within the same account session.
/// A new preflight can replace a pending read without orphaning its listeners.
class _AccountRequest {
  _AccountRequest(this.epoch, this.userId);

  final int epoch;
  final String userId;
  final completion = Completer<void>();
}

extension _AccountServicesFlow on AppController {
  bool _ownsAccountRequest(_AccountRequest? active, _AccountRequest request) =>
      identical(active, request) &&
      _isCurrentSession(request.epoch, request.userId);

  void _invalidateSubscriptionRequest() {
    _subscriptionRequest = null;
    isLoadingSubscription = false;
  }

  void _clearSubscriptionState() {
    _invalidateSubscriptionRequest();
    subscription = null;
    subscriptionErrorMessage = null;
  }

  void _invalidateDnsFilterRequest() {
    _dnsFilterRequest = null;
    isLoadingDnsFilter = false;
    _requestedAdBlocking = null;
    if (_dnsFilterUnconfirmed) {
      dnsFilterErrorMessage = _dnsFilterUnconfirmedMessage;
    }
  }

  void _clearDnsFilterState() {
    _dnsFilterUnconfirmed = false;
    _invalidateDnsFilterRequest();
    dnsFilter = null;
    dnsFilterErrorMessage = null;
  }

  // A refused sign-in may leave this account active. Its old responses
  // cannot publish in the new epoch, but a fresh read must still be possible.
  void _invalidateAccountRequests() {
    isLoadingDevices = false;
    _invalidateSubscriptionRequest();
    _invalidateDnsFilterRequest();
  }

  Future<void> _startDnsFilterRequest(bool? adBlocking) {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearDnsFilterState();
      _notify();
      return Future.value();
    }
    final running = _dnsFilterRequest;
    if (running != null) return running.completion.future;
    if (_subscriptionApiBlocked) {
      dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
      _notify();
      return Future.value();
    }
    // Reserve before notifying, so a synchronously opened panel joins us.
    final request = _AccountRequest(_session.epoch, profile!.userId);
    _dnsFilterRequest = request;
    if (adBlocking == null) {
      isLoadingDnsFilter = true;
    } else {
      _requestedAdBlocking = adBlocking;
    }
    dnsFilterErrorMessage = null;
    _notify();
    request.completion.complete(
      _diagnosticTraceSession.run(() => _exchangeDnsFilter(request, adBlocking)),
    );
    return request.completion.future;
  }

  Future<void> _exchangeDnsFilter(
    _AccountRequest request,
    bool? adBlocking,
  ) async {
    bool current() => _ownsAccountRequest(_dnsFilterRequest, request);
    final failure = adBlocking == null
        ? 'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.'
        : 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    try {
      if (!current()) return;
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        dnsFilterErrorMessage = failure;
        return;
      }
      // A VPN transition can occur while the keychain is being read.
      if (_subscriptionApiBlocked) {
        dnsFilterErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      DnsFilterSettings value;
      if (adBlocking == null) {
        value = await _api.dnsFilter(token);
      } else {
        final previouslyUnconfirmed = _dnsFilterUnconfirmed;
        _dnsFilterUnconfirmed = true;
        try {
          value = await _api.setAdBlocking(token: token, enabled: adBlocking);
        } catch (error) {
          if (!current()) return;
          if (!_mayHaveBeenApplied(error)) {
            _dnsFilterUnconfirmed = previouslyUnconfirmed;
            rethrow;
          }
          // The service may hold the new choice, for every device of the
          // account: what it holds is read before anything is claimed.
          if (_subscriptionApiBlocked) return;
          value = await _api.dnsFilter(token);
        }
      }
      if (!current()) return;
      _dnsFilterUnconfirmed = false;
      dnsFilter = value;
      if (adBlocking != null && value.adBlocking != adBlocking) {
        dnsFilterErrorMessage = failure;
      }
    } on ApiException catch (error) {
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        await _safe<void>(_expireLocalSession());
      } else {
        dnsFilterErrorMessage = _localApiFailureMessage(error) ?? failure;
      }
    } catch (_) {
      if (!current()) return;
      dnsFilterErrorMessage = failure;
    } finally {
      if (current()) _invalidateDnsFilterRequest();
      if (!_disposed) _notify();
    }
  }

  /// Whether the service may have carried out a request that failed with
  /// [error]: its answer was lost or unusable. A stated refusal, or a request
  /// that could not leave this computer, changed nothing.
  bool _mayHaveBeenApplied(Object error) {
    if (error is! ApiException) return true;
    if (_hasLocalApiCause(error)) return false;
    final status = error.observedHttpStatus;
    return status == null || status < 400 || status >= 500;
  }

  bool get _subscriptionApiBlocked =>
      runtimeOwnedByAnotherUser ||
      _runtimeVerificationPending ||
      _disconnectUnconfirmed;

  bool _isSubscriptionRefusal(ApiException error) =>
      error.statusCode == HttpStatus.forbidden &&
      error.observedHttpStatus == HttpStatus.forbidden &&
      error.errorCode == 'subscription_required';

  // Recovering an enrollment or giving back a profile is part of the same
  // connection. An account refusal there also ends the attempt.
  bool _isEnrollmentAccountRefusal(ApiException error) =>
      !_hasLocalApiCause(error) &&
      (error.isUnauthorized ||
          _isSubscriptionRefusal(error) ||
          (error.statusCode == HttpStatus.forbidden &&
              error.errorCode == 'email_verification_required'));

  String get _subscriptionApiBlockedMessage => _runtimeVerificationPending
      ? _runtimeVerificationFailureMessage
      : runtimeOwnedByAnotherUser
      ? AppController._otherSessionMessage
      : 'L’état du VPN ne peut pas être confirmé pour le moment. Réessayez dans quelques instants.';

  _AccountRequest _beginSubscriptionRequest(String userId) {
    final request = _AccountRequest(_session.epoch, userId);
    _subscriptionRequest = request;
    isLoadingSubscription = true;
    subscriptionErrorMessage = null;
    return request;
  }

  Future<void> _startSubscriptionRequest() {
    if (_disposed || _session.isSigningOut) return Future.value();
    if (profile == null) {
      _clearSubscriptionState();
      _notify();
      return Future.value();
    }
    final running = _subscriptionRequest;
    if (running != null) return running.completion.future;
    if (_subscriptionApiBlocked) {
      subscriptionErrorMessage = _subscriptionApiBlockedMessage;
      _notify();
      return Future.value();
    }
    final request = _beginSubscriptionRequest(profile!.userId);
    _notify();
    request.completion.complete(
      _diagnosticTraceSession.run(() => _refreshSubscription(request)),
    );
    return request.completion.future;
  }

  Future<void> _refreshSubscription(_AccountRequest request) async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_refresh', 'begin');
    bool current() => _ownsAccountRequest(_subscriptionRequest, request);
    try {
      if (!current()) return;
      final token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'skipped',
          code: 'session_unavailable',
          durationMs: clock.elapsedMilliseconds,
        );
        _clearSubscriptionState();
        _notify();
        return;
      }
      // The native state can change while protected storage is being read.
      if (_subscriptionApiBlocked) {
        _traceControllerPhase(
          'account',
          'subscription_refresh',
          'deferred',
          code: 'runtime_not_ready',
          durationMs: clock.elapsedMilliseconds,
        );
        subscriptionErrorMessage = _subscriptionApiBlockedMessage;
        return;
      }
      final loaded = await _api.subscription(token);
      if (!current()) return;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      if (error.isUnauthorized && !_hasLocalApiCause(error)) {
        // The in-memory cache is invalidated before any protected-store work.
        // Storage failures must not escape into the account dialog's callback.
        await _safe<void>(_expireLocalSession());
        if (!_disposed) _notify();
      } else if (_isSubscriptionRefusal(error)) {
        subscriptionErrorMessage = 'Abonnement requis';
      } else {
        subscriptionErrorMessage =
            _localApiFailureMessage(error) ?? _subscriptionLoadFailure;
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_refresh',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return;
      subscriptionErrorMessage = _subscriptionLoadFailure;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_refresh',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (current()) {
        _invalidateSubscriptionRequest();
        _notify();
      }
    }
  }

  /// Re-read access before preparing WFP. Cached billing cannot decide a new
  /// connection: the user may have subscribed since the previous refusal.
  /// Failed or unrecognized billing responses leave enrollment authoritative.
  Future<bool> _checkSubscriptionBeforeConnection(
    String token, {
    int? operationId,
  }) async {
    final userId = profile?.userId;
    if (userId == null || !_acceptConnectionOperation(operationId)) {
      return false;
    }
    // Supersede older panel responses. A panel opened during the check joins it.
    final request = _beginSubscriptionRequest(userId);
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'subscription_preflight', 'begin');
    bool current() =>
        _ownsAccountRequest(_subscriptionRequest, request) &&
        _acceptConnectionOperation(operationId);
    _notify();
    try {
      if (!current()) return false;
      final loaded = await _api.subscription(token);
      if (!current()) return false;
      subscription = loaded;
      _clearResolvedSubscriptionIssue(loaded);
      final denied =
          loaded.status != SubscriptionStatus.unknown && !loaded.hasAccess;
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'completed',
        code: denied
            ? 'access_denied'
            : loaded.status == SubscriptionStatus.unknown
            ? 'access_unknown'
            : 'access_allowed',
        durationMs: clock.elapsedMilliseconds,
      );
      if (!denied) return true;
      if (!_transitionConnection(operationId, VpnStatus.error)) return false;
      errorMessage = null;
      _setSubscriptionRequiredIssue();
      _diagnosticCandidate = DiagnosticError(
        code: 'subscription_required',
        domain: 'api',
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
      return false;
    } on ApiException catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      if (!_hasLocalApiCause(error) &&
          (error.isUnauthorized || _isSubscriptionRefusal(error))) {
        await _handleDeviceEnrollmentError(
          error,
          identityWasReset: false,
          operationId: operationId,
        );
        return false;
      }
      subscriptionErrorMessage =
          _localApiFailureMessage(error) ?? _subscriptionLoadFailure;
      return true;
    } catch (error) {
      _traceControllerFailure(
        'account',
        'subscription_preflight',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      if (!current()) return false;
      subscriptionErrorMessage = _subscriptionLoadFailure;
      return true;
    } finally {
      _traceControllerPhase(
        'account',
        'subscription_preflight',
        'finished',
        code: current() ? 'current_session' : 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      if (_ownsAccountRequest(_subscriptionRequest, request)) {
        // The account dialog may have joined a connection that was then
        // cancelled. Its ignored reply cannot confirm the previous cache.
        if (!_acceptConnectionOperation(operationId)) {
          subscriptionErrorMessage ??=
              'Les informations d’abonnement sont indisponibles.';
        }
        _invalidateSubscriptionRequest();
        _notify();
      }
      request.completion.complete();
    }
  }

  void _finishAbandonedSubscriptionPreflight(int? operationId) {
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus != VpnStatus.preparing) {
      return;
    }
    if (requiresExplicitDisconnect) {
      _transitionConnection(
        operationId,
        _retainedProtectionBlocksTraffic ? VpnStatus.blocked : VpnStatus.error,
      );
      return;
    }
    _transitionConnection(
      operationId,
      activeProtocol == null &&
              !_runtimeVerificationPending &&
              !runtimeOwnedByAnotherUser
          ? VpnStatus.disconnected
          : VpnStatus.error,
    );
  }
}
