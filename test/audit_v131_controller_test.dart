// SPDX-License-Identifier: MPL-2.0
// Regression tests for the application findings of the v1.3.1 audit
// (sections 3 and 4: account, device and connection robustness).
// Synthetic fixtures only: no network, no Windows change.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/main.dart' show FuzeVpnApp;

import 'support/audit_fixtures.dart' as f;

const _disconnectFirst =
    'Déconnectez le VPN avant de vous connecter à votre compte.';
const _unknownProtection =
    'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

const _otherDevice1 = VpnDevice(
  deviceId: 'other-1',
  name: 'Other 1',
  location: f.source,
  createdAt: null,
);
const _otherDevice2 = VpnDevice(
  deviceId: 'other-2',
  name: 'Other 2',
  location: f.source,
  createdAt: null,
);

class _Api extends f.ProbeApi {
  List<VpnDevice> deviceList = const [f.device];
  Object? devicesFailure;
  Object? subscriptionFailure;
  final revokedIds = <String>[];
  final revokeFailures = <String, Object>{};
  final revokeGates = <String, Completer<void>>{};
  Completer<void>? meGate;
  final meStarted = Completer<void>();
  Completer<void>? locationsGate;
  final locationsStarted = Completer<void>();

  @override
  Future<List<Location>> locations() async {
    if (!locationsStarted.isCompleted) locationsStarted.complete();
    await locationsGate?.future;
    return super.locations();
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (devicesFailure case final failure?) throw failure;
    return DeviceList(limit: 3, devices: deviceList);
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    await revokeGates[deviceId]?.future;
    if (revokeFailures[deviceId] case final failure?) throw failure;
    revokedIds.add(deviceId);
    deviceList = deviceList
        .where((item) => item.deviceId != deviceId)
        .toList(growable: false);
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-account-b');

  @override
  Future<UserProfile> me(String token) async {
    if (!meStarted.isCompleted) meStarted.complete();
    await meGate?.future;
    return super.me(token);
  }

  @override
  Future<Subscription> subscription(String token) async {
    if (subscriptionFailure case final failure?) throw failure;
    return super.subscription(token);
  }
}

class _Store extends f.ProbeStore {
  String? storedToken = 'audit-synthetic-token';
  String? deviceId = f.device.deviceId;
  int deviceClears = 0;

  @override
  Future<String?> token() async => storedToken;
  @override
  Future<void> saveToken(String value) async => storedToken = value;
  @override
  Future<void> clearToken() async => storedToken = null;
  @override
  Future<String?> currentDeviceId() async => deviceId;
  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;
  @override
  Future<void> clearCurrentDeviceId() async {
    deviceClears++;
    deviceId = null;
  }
}

class _WireGuard extends f.ProbeWireGuard {
  int identityPreparations = 0;
  int resets = 0;
  PlatformException? identityFailure;
  // What the runtime reveals when it refuses an identity change.
  bool tunnelRevealedOnRefusal = false;
  bool statusUnavailable = false;
  bool failPrepare = false;
  Completer<void>? identityGate;
  final identityStarted = Completer<void>();

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    identityPreparations++;
    if (!identityStarted.isCompleted) identityStarted.complete();
    await identityGate?.future;
    if (identityFailure case final failure?) {
      if (tunnelRevealedOnRefusal) {
        connected = true;
        protectionActive = true;
      }
      throw failure;
    }
  }

  @override
  Future<void> resetIdentity() async {
    resets++;
    await super.resetIdentity();
  }

  int failedPreparations = 0;
  @override
  Future<void> prepareNetworkProtection() async {
    if (failPrepare) {
      failedPreparations++;
      throw PlatformException(code: 'network_protection_failed');
    }
    await super.prepareNetworkProtection();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (statusUnavailable) throw PlatformException(code: 'broker_unavailable');
    return super.isNetworkProtectionActive();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (statusUnavailable) throw PlatformException(code: 'broker_unavailable');
    return super.networkProtectionStatus();
  }
}

class _NoUpdateChecks extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

/// An update whose installation is abandoned after its VPN cleanup ran.
class _AbandonedUpdate extends _NoUpdateChecks {
  @override
  Future<bool> installPreparedUpdate({
    Future<void> Function()? beforeInstall,
  }) async {
    await beforeInstall?.call();
    return false;
  }
}

class _Clock {
  DateTime value = DateTime.utc(2026, 12, 5, 12);
  DateTime call() => value;
  void advance(Duration duration) => value = value.add(duration);
}

class _Fixture {
  _Fixture({
    String? token = 'audit-synthetic-token',
    bool tunnelUp = false,
    bool autoConnect = false,
    WindowsUpdateController? updates,
  }) {
    store
      ..storedToken = token
      ..autoConnect = autoConnect;
    wireGuard
      ..connected = tunnelUp
      ..protectionActive = tunnelUp;
    app = AppController(
      api: api,
      store: store,
      wireguard: wireGuard,
      openVpn: f.ProbeOpenVpn(),
      window: window,
      updates: updates ?? _NoUpdateChecks(),
      now: clock.call,
    );
  }

  final api = _Api();
  final store = _Store();
  final wireGuard = _WireGuard();
  final window = f.ProbeWindow();
  final clock = _Clock();
  late final AppController app;

  Future<void> emit(WindowsConnectivityEvent event) async =>
      window.listener?.call(event);
}

void main() {
  test('startup enrollment expiry does not replay a user connection', () async {
    final h = _Fixture(autoConnect: true);
    addTearDown(h.app.dispose);
    h.store.killSwitchSetting = false;
    var attempts = 0;
    h.api
      ..onRegister = () {
        attempts++;
      }
      ..registerError = const ApiException(
        statusCode: HttpStatus.unauthorized,
        errorCode: 'unauthorized',
      );
    await h.app.initialize();
    expect(attempts, 1);
    expect(h.app.profile, isNull);
    expect(h.app.takeResumeConnectionAfterSignIn(), isFalse);
    expect(h.app.takeSignInPrompt(), isFalse);
    expect(h.wireGuard.connectCalls, 0);
  });

  testWidgets('AUDIT-C01 reauth after opening billing must not start a VPN', (
    tester,
  ) async {
    final h = _Fixture(autoConnect: false);
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pumpAndSettle();
      expect(h.app.profile, isNotNull);
      expect(h.app.autoConnectOnLaunch, isFalse);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.wireGuard.connectCalls, 0);
      h.api.subscriptionFailure = const ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      expect(h.app.profile, isNull);
      h.api.subscriptionFailure = null;
      final fields = find.byType(TextField);
      await tester.enterText(fields.first, f.account.email);
      await tester.enterText(fields.last, 'synthetic');
      final submit = find.widgetWithText(FilledButton, 'Se connecter');
      await tester.ensureVisible(submit);
      await tester.tap(submit);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(h.app.profile?.userId, f.account.userId);
      expect(h.wireGuard.identityPreparations, 1);
      expect(
        h.wireGuard.connectCalls,
        0,
        reason: 'Opening billing was the only action before reauthentication.',
      );
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      h.app.dispose();
    }
  });

  test(
    'local failures and temporary device errors keep the current account',
    () async {
      final h = _Fixture();
      addTearDown(h.app.dispose);
      h.api.deviceList = const [f.device, _otherDevice1];
      await h.app.initialize();
      for (final failure in const [
        ApiException(
          statusCode: 503,
          observedHttpStatus: 503,
          errorCode: 'unauthorized',
        ),
        ApiException(
          statusCode: 401,
          observedHttpStatus: 401,
          errorCode: 'api_error',
        ),
        ApiException(
          statusCode: 401,
          localErrorCode: 'storage_io_error',
          errorCode: 'unauthorized',
        ),
      ]) {
        h.api.devicesFailure = failure;
        await h.app.refreshDevices();
        expect(h.app.devicesReachable, isFalse);
        expect(h.app.devices, contains(_otherDevice1));
        expect(h.app.profile, isNotNull);
        h.api.revokeFailures[_otherDevice1.deviceId] = failure;
        expect(
          await h.app.revokeDevice(_otherDevice1),
          DeviceRevocationResult.failed,
        );
        expect(h.app.profile, isNotNull);
        expect(h.app.devices, contains(_otherDevice1));
      }
      h.api.devicesFailure = null;
      await h.app.refreshDevices();
      expect(h.app.devicesReachable, isTrue);
      expect(h.app.deviceErrorMessage, isNull);
    },
  );

  test(
    'AUDIT-C03a a definitive account refusal on GET devices needs sign-in',
    () async {
      final h = _Fixture();
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.profile, isNotNull);
      expect(h.app.devices, isNotEmpty);
      h.api.devicesFailure = const ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      await h.app.refreshDevices();
      expect(
        h.app.profile,
        isNull,
        reason: 'A final account refusal is not a transient service outage.',
      );
    },
  );

  test(
    'AUDIT-C03b a definitive account refusal on DELETE device needs sign-in',
    () async {
      final h = _Fixture();
      addTearDown(h.app.dispose);
      h.api.deviceList = const [f.device, _otherDevice1];
      await h.app.initialize();
      expect(h.app.profile, isNotNull);
      expect(h.app.devices, contains(_otherDevice1));
      h.api.revokeFailures[_otherDevice1.deviceId] = const ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      expect(
        await h.app.revokeDevice(_otherDevice1),
        DeviceRevocationResult.failed,
      );
      expect(
        h.app.profile,
        isNull,
        reason: 'A final account refusal is not a transient network failure.',
      );
    },
  );

  test(
    'AUDIT-C05 first connection must be visible when opening Devices',
    () async {
      final h = _Fixture();
      addTearDown(h.app.dispose);
      h.store.deviceId = null;
      h.api.deviceList = const [];
      h.api.onRegister = () {
        h.api.deviceList = const [f.device];
      };
      await h.app.initialize();
      expect(h.app.devices, isEmpty);
      expect(h.app.currentDeviceId, isNull);
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.api.deviceList.single.deviceId, f.device.deviceId);
      expect(h.app.currentDeviceId, f.device.deviceId);
      h.app.selectSection(AppSection.devices);
      await pumpEventQueue();
      final listedOnEntry = h.app.devices.any(h.app.isCurrentDevice);
      await h.app.refreshDevices();
      expect(h.app.devices.any(h.app.isCurrentDevice), isTrue);
      expect(
        listedOnEntry,
        isTrue,
        reason: 'The current PC appeared only after a manual refresh.',
      );
    },
  );

  TestWidgetsFlutterBinding.ensureInitialized();

  group('M2: no account sign-in over a live tunnel', () {
    test('a sign-in is refused while a tunnel is up, before any identity '
        'change', () async {
      final h = _Fixture(token: null, tunnelUp: true);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.profile, isNull);
      expect(h.app.vpnStatus, VpnStatus.connected);

      expect(
        await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(h.app.errorMessage, _disconnectFirst);
      expect(h.wireGuard.identityPreparations, 0);
      expect(h.store.storedToken, isNull);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.connected, isTrue);
    });

    test('the native tunnel_active refusal is explained and the native state '
        'shown, never a stale idle one', () async {
      final h = _Fixture(token: null);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      h.wireGuard
        ..identityFailure = PlatformException(code: 'tunnel_active')
        ..tunnelRevealedOnRefusal = true;

      expect(
        await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(h.wireGuard.identityPreparations, 1);
      expect(h.app.errorMessage, _disconnectFirst);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.app.profile, isNull);
      expect(h.store.storedToken, isNull);
    });

    test('a tunnel_active refusal the passive reads cannot explain keeps an '
        'explicit Disconnect, never a dead end', () async {
      final h = _Fixture(token: null);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      // The service refuses (stop pending, unreadable state) while its
      // tunnel and protection reads both answer "absent".
      h.wireGuard.identityFailure = PlatformException(code: 'tunnel_active');

      expect(
        await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
        isFalse,
      );
      expect(h.app.errorMessage, _disconnectFirst);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);

      // The explicit Disconnect settles the state, then the sign-in works.
      await h.app.disconnectVpn();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      h.wireGuard.identityFailure = null;
      expect(
        await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
        isTrue,
      );
      expect(h.app.profile, isNotNull);
    });

    test('no VPN command starts while the identity changes', () async {
      final h = _Fixture();
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.profile, isNotNull);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      final gate = Completer<void>();
      h.wireGuard.identityGate = gate;

      final signingIn = h.app.signIn(
        email: 'b@example.invalid',
        password: 'synthetic',
      );
      await h.wireGuard.identityStarted.future;
      // A Connect (or any automatic command) would enroll with the previous
      // session's token against the identity being replaced.
      await h.app.quickConnect();
      expect(h.app.isConnectionBusy, isFalse);
      expect(h.wireGuard.prepareCalls, 0);
      gate.complete();

      expect(await signingIn, isTrue);
      expect(h.wireGuard.prepareCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.isConnectionBusy, isFalse);
    });
  });

  test('L: a sign-in keeps the device binding when the device list cannot be '
      'read', () async {
    final h = _Fixture(token: null);
    addTearDown(h.app.dispose);
    await h.app.initialize();
    expect(h.app.currentDeviceId, f.device.deviceId);
    h.api.devicesFailure = const SocketException('Synthetic offline');

    expect(
      await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
      isTrue,
    );
    expect(h.app.devicesReachable, isFalse);
    expect(h.app.currentDeviceId, f.device.deviceId);
    expect(h.store.deviceId, f.device.deviceId);
    expect(h.store.deviceClears, 0);
  });

  group('L: sign out and forget this device', () {
    test('the server removes the device, the local identity is erased and the '
        'session closed', () async {
      final h = _Fixture(tunnelUp: true);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.profile, isNotNull);
      expect(h.app.vpnStatus, VpnStatus.connected);

      expect(
        await h.app.signOutAndForgetDevice(),
        DeviceForgetResult.forgotten,
      );
      expect(h.api.revokedIds, [f.device.deviceId]);
      expect(h.wireGuard.resets, 1);
      expect(h.wireGuard.connected, isFalse);
      expect(h.app.profile, isNull);
      expect(h.app.currentDeviceId, isNull);
      expect(h.store.storedToken, isNull);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.isConnectionBusy, isFalse);
    });

    test('a refused removal changes nothing and keeps the session', () async {
      final h = _Fixture(tunnelUp: true);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      h.api.revokeFailures[f.device.deviceId] = const SocketException(
        'Synthetic offline',
      );

      expect(await h.app.signOutAndForgetDevice(), DeviceForgetResult.failed);
      expect(h.wireGuard.resets, 0);
      expect(h.app.profile, isNotNull);
      expect(h.store.storedToken, isNotNull);
      expect(h.app.currentDeviceId, f.device.deviceId);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.deviceErrorMessage, isNotNull);
    });

    test(
      'without a known binding, only the local identity is erased',
      () async {
        final h = _Fixture();
        h.store.deviceId = null;
        addTearDown(h.app.dispose);
        await h.app.initialize();
        expect(h.app.currentDeviceId, isNull);

        expect(
          await h.app.signOutAndForgetDevice(),
          DeviceForgetResult.forgottenLocallyOnly,
        );
        expect(h.api.revokedIds, isEmpty);
        expect(h.wireGuard.resets, 1);
        expect(h.app.profile, isNull);
        expect(h.store.storedToken, isNull);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
      },
    );
  });

  group('A: device revocation', () {
    test('each request returns the result of its own device', () async {
      final h = _Fixture();
      h.api.deviceList = const [f.device, _otherDevice1, _otherDevice2];
      addTearDown(h.app.dispose);
      await h.app.initialize();
      final gate = Completer<void>();
      h.api.revokeGates[_otherDevice1.deviceId] = gate;
      h.api.revokeFailures[_otherDevice1.deviceId] = const SocketException(
        'Synthetic offline',
      );

      final first = h.app.revokeDevice(_otherDevice1);
      final second = h.app.revokeDevice(_otherDevice2);
      // The same device joins the request in flight.
      expect(identical(h.app.revokeDevice(_otherDevice1), first), isTrue);
      gate.complete();
      expect(await first, DeviceRevocationResult.failed);
      expect(await second, DeviceRevocationResult.revoked);
      expect(h.api.revokedIds, [_otherDevice2.deviceId]);
    });

    test('this device removed while the session expires still stops its '
        'tunnel and settles the state', () async {
      final h = _Fixture(tunnelUp: true);
      addTearDown(h.app.dispose);
      await h.app.initialize();
      expect(h.app.vpnStatus, VpnStatus.connected);
      final gate = Completer<void>();
      h.api.revokeGates[f.device.deviceId] = gate;

      final revocation = h.app.revokeDevice(f.device);
      await Future<void>.delayed(Duration.zero);
      // The session expires while the DELETE is in flight.
      h.api.subscriptionFailure = const ApiException(
        statusCode: 401,
        observedHttpStatus: 401,
        errorCode: 'unauthorized',
      );
      await h.app.refreshSubscription();
      expect(h.app.profile, isNull);
      gate.complete();

      expect(await revocation, DeviceRevocationResult.revoked);
      expect(h.wireGuard.resets, 1);
      expect(h.wireGuard.connected, isFalse);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.isConnectionBusy, isFalse);
      expect(h.app.currentDeviceId, isNull);
    });
  });

  test('A: an unknown protection after a tunnel drop keeps its explicit '
      'Disconnect', () async {
    final h = _Fixture(tunnelUp: true);
    addTearDown(h.app.dispose);
    await h.app.initialize();
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.wireGuard
      ..connected = false
      ..statusUnavailable = true;

    await h.app.checkTunnelHealthNow();
    await h.app.checkTunnelHealthNow();
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.app.errorMessage, _unknownProtection);
    expect(h.app.requiresExplicitDisconnect, isTrue);
    expect(h.app.canDisconnectVpn, isTrue);
  });

  testWidgets('A: a protection that cannot be prepared while a healthy tunnel '
      'resumes leaves it connected', (tester) async {
    final h = _Fixture(tunnelUp: true);
    await h.app.initialize();
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.clock.advance(const Duration(seconds: 13));
    h.wireGuard.failPrepare = true;

    await h.emit(WindowsConnectivityEvent.systemResumed);
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(h.wireGuard.failedPreparations, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.retainsBlockingProtection, isFalse);
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.wireGuard.connected, isTrue);
    expect(
      h.app.errorMessage,
      'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
    );
    h.app.dispose();
  });

  test('A: an explicit stop made while the saved session is verified wins '
      'over the launch connection', () async {
    final h = _Fixture(tunnelUp: true, autoConnect: true);
    addTearDown(h.app.dispose);
    h.api.offline = true;
    await h.app.initialize();
    expect(h.app.savedSessionVerificationPending, isTrue);
    expect(h.app.vpnStatus, VpnStatus.connected);

    h.api.offline = false;
    final gate = Completer<void>();
    h.api.meGate = gate;
    final hint = h.emit(WindowsConnectivityEvent.networkAvailable);
    await Future<void>.delayed(Duration.zero);
    expect(h.app.isVerifyingSavedSession, isTrue);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    gate.complete();
    await hint;

    expect(h.app.profile, isNotNull);
    expect(h.wireGuard.connectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
  });

  testWidgets('A: the launch connection survives a network hint received '
      'during initialization', (tester) async {
    final h = _Fixture(autoConnect: true);
    final gate = Completer<void>();
    h.api.meGate = gate;
    final initialization = h.app.initialize();
    await h.api.meStarted.future;
    // The network comes up while the startup session check is in flight;
    // that check then fails.
    await h.emit(WindowsConnectivityEvent.networkAvailable);
    h.api.offline = true;
    gate.complete();
    await initialization;
    expect(h.app.savedSessionVerificationPending, isTrue);
    expect(h.wireGuard.connectCalls, 0);

    h.api
      ..offline = false
      ..meGate = null;
    for (var step = 0; step < 10 && h.app.vpnStatus != VpnStatus.connected;
        step++) {
      await tester.pump(const Duration(milliseconds: 300));
    }
    expect(h.app.profile, isNotNull);
    expect(h.wireGuard.connectCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
    await tester.pump(const Duration(seconds: 1));
  });

  testWidgets('A: a network hint during a startup without saved session '
      'never connects after a later manual sign-in', (tester) async {
    final h = _Fixture(token: null, autoConnect: true);
    final gate = Completer<void>();
    h.api.locationsGate = gate;
    final initialization = h.app.initialize();
    await h.api.locationsStarted.future;
    // The hint arrives after the saved session was found absent, while the
    // catalogue request is in flight; that request then fails.
    await h.emit(WindowsConnectivityEvent.networkAvailable);
    h.api.offline = true;
    gate.complete();
    await initialization;
    expect(h.app.profile, isNull);
    expect(h.app.apiReachable, isFalse);

    h.api
      ..offline = false
      ..locationsGate = null;
    expect(
      await h.app.signIn(email: 'b@example.invalid', password: 'synthetic'),
      isTrue,
    );
    for (var step = 0; step < 10; step++) {
      await tester.pump(const Duration(milliseconds: 300));
    }
    expect(h.wireGuard.connectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
    await tester.pump(const Duration(seconds: 1));
  });

  testWidgets('A: an abandoned update gives back the tunnel its cleanup '
      'stopped', (tester) async {
    final h = _Fixture(tunnelUp: true, updates: _AbandonedUpdate());
    await h.app.initialize();
    expect(h.app.vpnStatus, VpnStatus.connected);

    await h.app.installPreparedUpdate();
    expect(h.app.isInstallingUpdate, isFalse);
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));

    await tester.pump(const Duration(seconds: 4));
    await tester.pump();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    h.app.dispose();
    await tester.pump(const Duration(seconds: 1));
  });
}
