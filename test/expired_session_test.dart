// SPDX-License-Identifier: MPL-2.0
// The service ends the account session while a tunnel or a kill switch stays
// in place: the window and a notification say so, the runtime still resumes
// the tunnel by itself, and on macOS the same account signs in again without
// opening the traffic.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/app_exit.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

const _otherAccount = UserProfile(
  userId: 'other-user',
  email: 'other@example.invalid',
  firstName: 'Other',
  emailVerified: true,
);

const _refused = ApiException(
  statusCode: 401,
  errorCode: 'unauthorized',
  observedHttpStatus: 401,
);

class _Api extends fixtures.ProbeApi {
  /// The service no longer accepts the session.
  bool rejected = false;
  UserProfile signsInAs = fixtures.account;
  int logins = 0;
  Object? loginError;
  String loginToken = 'new-synthetic-token';

  /// The sessions ended on the service, by the token of their sign-in.
  final ended = <String>[];

  /// Holds a sign-in until it completes.
  Completer<void>? loginGate;

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    logins++;
    await loginGate?.future;
    if (loginError case final error?) throw error;
    rejected = false;
    return AuthSession(accessToken: loginToken);
  }

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async => SessionTokens(
    accessToken: 'a' * 43,
    expiresAt: DateTime.utc(2099),
    refreshToken: 'refresh-of-$token',
    refreshExpiresAt: DateTime.utc(2099),
  );

  @override
  Future<void> logout(String refreshToken) async =>
      ended.add(refreshToken.replaceFirst('refresh-of-', ''));

  @override
  Future<UserProfile> me(String token) async {
    meCalls++;
    if (rejected) throw _refused;
    return token == loginToken ? signsInAs : fixtures.account;
  }

  @override
  Future<DeviceList> devices(String token) async =>
      rejected ? throw _refused : super.devices(token);

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) => rejected
      ? throw _refused
      : super.registerDevice(
          token: token,
          name: name,
          publicKey: publicKey,
          locationId: locationId,
          ipFamilies: ipFamilies,
        );
}

class _Store extends fixtures.ProbeStore {
  _Store() {
    owner = (
      accountId: fixtures.account.userId,
      deviceId: fixtures.device.deviceId,
    );
  }

  String? saved = 'audit-synthetic-token';

  @override
  Future<String?> token() async => saved;
  @override
  Future<void> saveToken(String value) async => saved = value;
  @override
  Future<void> clearToken() async => saved = null;
  @override
  Future<String?> windowsNotifications() async => 'true';
  // Read on macOS only. An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

enum _Scope { full, excluded, ipv4Only, unknown }

class _WireGuard extends fixtures.ProbeWireGuard {
  _Scope scope = _Scope.full;
  bool outage = false;
  bool cacheAvailable = true;
  final identities = <String>[];

  /// Holds the running resume until it completes.
  Completer<void>? reconnectGate;

  /// macOS stops the session but does not save its kill switch off.
  bool releaseRefused = false;

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    if (releaseRefused) {
      throw PlatformException(
        code: 'network_protection_failed',
        details: {'stage': 'on_demand_disable', 'os_error': 5},
      );
    }
  }

  @override
  Future<void> prepareIdentityForAccount(String accountId) async =>
      identities.add(accountId);

  // The phases that the runner reports, which the idle observer reads.
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: connected || protectionActive,
        killSwitch: appliedKillSwitch && scope != _Scope.ipv4Only,
        killSwitchVerified:
            (connected || protectionActive) &&
            appliedKillSwitch &&
            scope != _Scope.ipv4Only &&
            scope != _Scope.unknown,
        sessionGeneration: 'session-${scope.name}',
        appliedSplitMode: switch (scope) {
          _Scope.unknown => null,
          _Scope.excluded => 'exclude',
          _ => 'off',
        },
        appliedIpv4Only: scope == _Scope.unknown
            ? null
            : scope == _Scope.ipv4Only,
        hasRouteExceptions: scope == _Scope.unknown
            ? null
            : scope == _Scope.excluded,
        phase: connected
            ? 'tunnel'
            : protectionActive
            ? 'prepared'
            : 'inactive',
      );

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    await reconnectGate?.future;
    if (outage) throw PlatformException(code: 'wireguard_connection_timeout');
    if (!cacheAvailable) return false;
    return connected = true;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _TrayWindow extends WindowBridge {
  final notifications = <String>[];
  int clears = 0;
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> clearNotification() async => clears++;
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
}

typedef _Harness = ({
  AppController app,
  _Api api,
  _Store store,
  _WireGuard wireGuard,
});

Future<_Harness> _start({
  _Scope scope = _Scope.full,
  bool connected = false,
  bool blocked = false,
  bool rejected = false,
  bool signedOut = false,
  bool outage = false,
  bool cacheAvailable = true,
  bool killSwitch = true,
}) async {
  final api = _Api()..rejected = rejected;
  final store = _Store()..killSwitchSetting = killSwitch;
  if (signedOut) store.saved = null;
  final wireGuard = _WireGuard()
    ..scope = scope
    ..connected = connected
    ..protectionActive = connected || blocked
    ..outage = outage
    ..cacheAvailable = cacheAvailable
    ..appliedKillSwitch = killSwitch;
  final app = AppController(
    api: api,
    store: store,
    wireguard: wireGuard,
    openVpn: fixtures.ProbeOpenVpn(),
    window: fixtures.ProbeWindow(),
    updates: _NoUpdates(),
  );
  await app.initialize();
  return (app: app, api: api, store: store, wireGuard: wireGuard);
}

const _second = Duration(seconds: 1);

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds; i++) {
    await tester.pump(_second);
  }
}

/// A Disconnect that fails reads the native state several times.
Future<void> _failDisconnect(WidgetTester tester, _Harness h) async {
  h.wireGuard.failDisconnect = true;
  var done = false;
  unawaited(h.app.disconnectVpn().whenComplete(() => done = true));
  for (var i = 0; i < 60 && !done; i++) {
    await tester.pump(_second);
  }
  expect(done, isTrue);
  expect(h.app.vpnStatus, VpnStatus.blocked);
}

/// Two monitor ticks confirm that the tunnel is gone.
Future<void> _dropTunnel(WidgetTester tester, _Harness h) async {
  h.wireGuard.connected = false;
  await _elapse(tester, 9);
}

Future<bool> _signIn(_Harness h) =>
    h.app.signIn(email: 'audit@example.invalid', password: 'synthetic');

const _sessionNotice =
    'Session expirée|Votre session a expiré. Connectez-vous de nouveau.';

void main() {
  desktopPlatforms(_tests);
  _macOSTests();
}

void _tests() {
  testWidgets('a session refused under a running tunnel is told, and the '
      'runtime still resumes that tunnel', (tester) async {
    final h = await _start(connected: true);
    expect(h.app.accountSessionExpired, isFalse);
    h.api.rejected = true;
    await h.app.refreshDevices();
    expect(h.app.profile, isNull);
    expect(h.store.saved, isNull);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.accountSessionExpired, isTrue);

    h.wireGuard.outage = true;
    await _dropTunnel(tester, h);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(h.app.accountSessionExpired, isTrue);
    await _elapse(tester, 20);
    expect(h.wireGuard.reconnectCalls, greaterThanOrEqualTo(2));
    expect(h.app.vpnStatus, VpnStatus.blocked);

    h.wireGuard.outage = false;
    await _elapse(tester, 60);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.accountSessionExpired, isTrue);
    expect(h.wireGuard.connectCalls, 0);
    expect(h.wireGuard.disconnectCalls, 0);
    h.app.dispose();
  });

  // macOS also answers so when the extension could not reach the VPN server
  // from its restore record.
  testWidgets('with nothing resumed, the traffic stays blocked and only macOS '
      'goes on trying', (tester) async {
    final h = await _start(connected: true, cacheAvailable: false);
    h.api.rejected = true;
    await h.app.refreshDevices();
    await _dropTunnel(tester, h);
    await _elapse(tester, 600);
    expect(
      h.wireGuard.reconnectCalls,
      PlatformFeatures.isMacOS ? greaterThan(5) : 1,
    );
    expect(h.wireGuard.connectCalls, 0);
    expect(h.wireGuard.disconnectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(h.app.accountSessionExpired, isTrue);
    expect(
      h.app.errorMessage,
      PlatformFeatures.apiUnderKillSwitch
          ? startsWith('La reconnexion automatique a échoué.')
          : contains('Déconnectez-vous avant de réessayer.'),
    );

    h.wireGuard.cacheAvailable = true;
    await _elapse(tester, 300);
    expect(
      h.app.vpnStatus,
      PlatformFeatures.isMacOS ? VpnStatus.connected : VpnStatus.blocked,
    );
    expect(h.wireGuard.disconnectCalls, 0);
    h.app.dispose();
  });

  for (final killSwitch in [true, false]) {
    testWidgets('the end of the session during a full automatic connection '
        'leaves no failure over its tunnel (kill switch: $killSwitch)', (
      tester,
    ) async {
      if (killSwitch && PlatformFeatures.isWindows) {
        markTestSkipped('Windows only resumes its previous tunnel here.');
        return;
      }
      final h = await _start(
        connected: true,
        cacheAvailable: false,
        killSwitch: killSwitch,
      );
      h.wireGuard
        ..connectGate = Completer<void>()
        ..protectionActive = killSwitch;
      await _dropTunnel(tester, h);
      for (var i = 0; i < 20 && h.app.vpnStatus != VpnStatus.connecting; i++) {
        await tester.pump(_second);
      }
      expect(h.app.vpnStatus, VpnStatus.connecting);

      h.api.rejected = true;
      await h.app.refreshDevices();
      expect(h.app.profile, isNull);
      h.wireGuard.connectGate!.complete();
      await _elapse(tester, 60);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.accountSessionExpired, isTrue);
      expect(h.app.errorMessage, isNull);
      expect(h.wireGuard.connectCalls, 1);
      h.app.dispose();
    });
  }

  testWidgets('a window opened on a VPN whose account is gone says so and '
      'resumes the tunnel', (tester) async {
    final h = await _start(blocked: true, signedOut: true);
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.accountSessionExpired, isTrue);
    h.app.dispose();
  });

  testWidgets('a Disconnect ends the notice and every attempt', (tester) async {
    final h = await _start(connected: true, outage: true);
    h.api.rejected = true;
    await h.app.refreshDevices();
    await _dropTunnel(tester, h);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.accountSessionExpired, isFalse);
    final attempts = h.wireGuard.reconnectCalls;
    await _elapse(tester, 400);
    expect(h.wireGuard.reconnectCalls, attempts);
    expect(h.wireGuard.protectionActive, isFalse);
    h.app.dispose();
  });

  testWidgets('one notification tells the end of the session', (tester) async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    const channel = MethodChannel('tray_manager');
    messenger.setMockMethodCallHandler(channel, (_) async => null);
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final h = await _start(connected: true, outage: true);
    h.app.language = AppLanguage.french;
    final window = _TrayWindow();
    final tray = TrayController(h.app, window: window);
    await tray.initialize();
    h.api.rejected = true;
    await h.app.refreshDevices();
    await tester.pump();
    expect(window.notifications, [_sessionNotice]);
    await _dropTunnel(tester, h);
    await _elapse(tester, 30);
    expect(
      window.notifications.where((n) => n == _sessionNotice),
      hasLength(1),
    );
    tray.dispose();
    h.app.dispose();
  });
}

void _macOSTests() {
  group('macOS sign-in under the VPN', () {
    setUp(() => withHostPlatform(HostPlatform.macos));

    for (final drop in [false, true]) {
      testWidgets('sign-in retires only an outstanding expiry notification '
          '(intervening drop: $drop)', (tester) async {
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        const channel = MethodChannel('tray_manager');
        messenger.setMockMethodCallHandler(channel, (_) async => null);
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final h = await _start(connected: true, outage: true);
        h.app.language = AppLanguage.french;
        final window = _TrayWindow();
        final tray = TrayController(h.app, window: window);
        await tray.initialize();
        h.api.rejected = true;
        await h.app.refreshDevices();
        await tester.pump();
        expect(window.notifications, [_sessionNotice]);
        if (drop) {
          await _dropTunnel(tester, h);
          expect(window.notifications.last, isNot(_sessionNotice));
        }
        expect(window.clears, 0);
        expect(await _signIn(h), isTrue);
        await tester.pump();
        expect(h.app.accountSessionExpired, isFalse);
        expect(h.app.vpnStatus, drop ? VpnStatus.blocked : VpnStatus.connected);
        expect(window.clears, drop ? 0 : 1);
        expect(h.wireGuard.disconnectCalls, 0);
        tray.dispose();
        h.app.dispose();
      });
    }

    testWidgets('a session refused at launch under the kill switch is told, '
        'and the same account comes back without opening it', (tester) async {
      final h = await _start(blocked: true, rejected: true, outage: true);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.profile, isNull);
      expect(h.app.accountSessionExpired, isTrue);
      expect(h.app.signInKeepsVpn, isTrue);

      expect(await _signIn(h), isTrue);
      expect(h.app.profile, fixtures.account);
      expect(h.store.saved, 'new-synthetic-token');
      expect(h.app.currentDeviceId, fixtures.device.deviceId);
      expect(h.app.accountSessionExpired, isFalse);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.protectionActive, isTrue);

      await h.app.retryConnection();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });

    // The runtime has something to resume from, or needs the account.
    for (final cacheAvailable in [true, false]) {
      testWidgets(
        'an attempt that fails after the sign-in leaves the next ones '
        '(${cacheAvailable ? 'resume' : 'account'} needed)',
        (tester) async {
          final h = await _start(
            connected: true,
            outage: true,
            cacheAvailable: cacheAvailable,
          );
          if (!cacheAvailable) h.wireGuard.outage = false;
          h.api.rejected = true;
          await h.app.refreshDevices();
          await _dropTunnel(tester, h);
          await _elapse(tester, 30);
          expect(h.app.vpnStatus, VpnStatus.blocked);

          h.wireGuard.failConnect = true;
          expect(await _signIn(h), isTrue);
          expect(h.app.vpnStatus, VpnStatus.blocked);
          final retry = h.app.retryConnection();
          await _elapse(tester, 10);
          await retry;
          expect(h.wireGuard.connectCalls, greaterThanOrEqualTo(1));
          expect(h.app.vpnStatus, VpnStatus.blocked);

          h.wireGuard
            ..outage = false
            ..failConnect = false;
          await _elapse(tester, 60);
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.wireGuard.disconnectCalls, 0);
          h.app.dispose();
        },
      );
    }

    for (final dismissed in [false, true]) {
      testWidgets('the attempts go on after the sign-in when '
          '${dismissed ? 'its window connects nothing' : 'the first '
                    'connection fails'}', (tester) async {
        final h = await _start(connected: true, outage: true);
        h.wireGuard.failConnect = true;
        h.api.rejected = true;
        await h.app.refreshDevices();
        await _dropTunnel(tester, h);
        await _elapse(tester, 400);
        expect(h.app.vpnStatus, VpnStatus.blocked);

        expect(await _signIn(h), isTrue);
        if (!dismissed) {
          final retrying = h.app.retryConnection();
          await _elapse(tester, 3);
          await retrying;
          expect(h.wireGuard.connectCalls, 1);
        }
        expect(h.app.vpnStatus, VpnStatus.blocked);
        h.wireGuard
          ..outage = false
          ..failConnect = false;
        await _elapse(tester, 10);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.wireGuard.disconnectCalls, 0);
        h.app.dispose();
      });
    }

    testWidgets('the sign-in starts no attempt after a Disconnect that '
        'failed', (tester) async {
      final h = await _start(connected: true, outage: true);
      h.api.rejected = true;
      await h.app.refreshDevices();
      await _dropTunnel(tester, h);
      await _failDisconnect(tester, h);
      final attempts = h.wireGuard.reconnectCalls;

      expect(await _signIn(h), isTrue);
      h.wireGuard.outage = false;
      await _elapse(tester, 400);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.reconnectCalls, attempts);
      expect(h.wireGuard.connectCalls, 0);
      h.app.dispose();
    });

    testWidgets('a window opened before the network is back resumes the tunnel '
        'without the account', (tester) async {
      final h = await _start(
        blocked: true,
        signedOut: true,
        cacheAvailable: false,
      );
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.accountSessionExpired, isTrue);
      expect(h.app.signInKeepsVpn, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);

      h.wireGuard.cacheAvailable = true;
      await _elapse(tester, 10);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });

    testWidgets('the tunnel stays up during the sign-in', (tester) async {
      final h = await _start(connected: true);
      h.api.rejected = true;
      await h.app.refreshDevices();
      expect(await _signIn(h), isTrue);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.profile, fixtures.account);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });

    testWidgets('another account must disconnect first', (tester) async {
      final h = await _start(blocked: true, rejected: true, outage: true);
      h.api.signsInAs = _otherAccount;
      expect(await _signIn(h), isFalse);
      expect(
        h.app.errorMessage,
        'Déconnectez le VPN avant de vous connecter à votre compte.',
      );
      expect(h.wireGuard.identities, isEmpty);
      expect(h.store.saved, isNull);
      expect(h.app.profile, isNull);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.protectionActive, isTrue);
      h.app.dispose();
    });

    testWidgets('the session that the service opened for another account is '
        'ended', (tester) async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      const channel = MethodChannel('com.fuzevpn/secure_store');
      final writes = <Object?>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'write') writes.add(call.arguments);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final h = await _start(blocked: true, rejected: true, outage: true);
      final refused = 'r' * 43;
      h.api
        ..signsInAs = _otherAccount
        ..loginToken = refused;
      expect(await _signIn(h), isFalse);
      await tester.pump();
      expect(h.api.ended, [refused]);
      expect(writes, isEmpty, reason: 'its token is never stored');
      expect(h.store.saved, isNull);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.wireGuard.protectionActive, isTrue);

      await h.app.disconnectVpn();
      h.api.loginToken = 's' * 43;
      expect(await _signIn(h), isTrue);
      await tester.pump();
      expect(h.api.ended, [refused], reason: 'the session in use stays open');
      expect(h.app.profile, _otherAccount);
      h.app.dispose();
    });

    for (final (name, signedOut) in [
      ('refused at launch', false),
      ('already gone at launch', true),
    ]) {
      testWidgets('the next account inherits no diagnostic of one $name', (
        tester,
      ) async {
        final h = await _start(
          blocked: true,
          rejected: !signedOut,
          signedOut: signedOut,
          outage: true,
        );
        Object? events() =>
            h.app.diagnostics.prepareManualReport()!.json['events'];
        if (!signedOut) expect(events(), isNull);
        // The VPN of the first account is still there, and leaves its own.
        await h.app.disconnectVpn();
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(events(), isNotNull);

        h.api.signsInAs = _otherAccount;
        expect(await _signIn(h), isTrue);
        expect(h.app.profile, _otherAccount);
        expect(events(), isNull);
        h.app.dispose();
      });
    }

    testWidgets('an account that this Mac cannot tell must disconnect first', (
      tester,
    ) async {
      final h = await _start(blocked: true, rejected: true, outage: true);
      h.store.owner = null;
      expect(await _signIn(h), isFalse);
      expect(h.wireGuard.identities, isEmpty);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      h.app.dispose();
    });

    for (final scope in [_Scope.full, _Scope.excluded]) {
      for (final refused in [false, true]) {
        testWidgets('a tunnel lost during a sign-in comes back after it '
            '(${scope.name}, credentials ${refused ? 'refused' : 'accepted'})',
            (tester) async {
          final h = await _start(connected: true, scope: scope);
          h.api.rejected = true;
          await h.app.refreshDevices();
          h.api.loginGate = Completer();
          if (refused) {
            h.api.loginError = const ApiException(
              statusCode: 401,
              errorCode: 'invalid_credentials',
              observedHttpStatus: 401,
            );
          }
          final signingIn = _signIn(h);
          await _dropTunnel(tester, h);
          // The attempt that comes due meanwhile waits for the sign-in.
          await _elapse(tester, 10);
          expect(h.wireGuard.reconnectCalls, 0);

          h.api.loginGate!.complete();
          // With exclusions, signing in asks for a Disconnect first.
          expect(await signingIn, scope == _Scope.full && !refused);
          await _elapse(tester, 15);
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.wireGuard.reconnectCalls, 1);
          expect(h.wireGuard.disconnectCalls, 0);
          h.app.dispose();
        });
      }
    }

    for (final scope in [_Scope.full, _Scope.excluded]) {
      testWidgets('a tunnel lost as a sign-in ends comes back (${scope.name})', (
        tester,
      ) async {
        final h = await _start(connected: true, scope: scope);
        h.api.rejected = true;
        await h.app.refreshDevices();
        h.api.loginGate = Completer();
        final signingIn = _signIn(h);
        await tester.pump();
        // The sign-in reads the loss before the monitor does.
        h.wireGuard.connected = false;
        h.api.loginGate!.complete();
        expect(await signingIn, scope == _Scope.full);
        expect(h.app.vpnStatus, isNot(VpnStatus.connected));
        await _elapse(tester, scope == _Scope.full ? 5 : 310);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.wireGuard.reconnectCalls, 1);
        expect(h.wireGuard.disconnectCalls, 0);
        h.app.dispose();
      });
    }

    testWidgets('a sign-in that lasts does not slow the next attempts', (
      tester,
    ) async {
      final h = await _start(connected: true, outage: true);
      h.api.rejected = true;
      await h.app.refreshDevices();
      await _dropTunnel(tester, h);
      await _elapse(tester, 10);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      h.api
        ..loginGate = Completer()
        ..loginError = const ApiException(
          statusCode: 401,
          errorCode: 'invalid_credentials',
          observedHttpStatus: 401,
        );
      final signingIn = _signIn(h);
      await _elapse(tester, 30);
      h.wireGuard.outage = false;
      h.api.loginGate!.complete();
      expect(await signingIn, isFalse);
      await _elapse(tester, 5);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    testWidgets('a sign-in waits for a running resume, and a refused one '
        'leaves the next attempts', (tester) async {
      final h = await _start(connected: true, outage: true);
      h.api.rejected = true;
      await h.app.refreshDevices();
      h.wireGuard.reconnectGate = Completer();
      await _dropTunnel(tester, h);
      await _elapse(tester, 4);
      expect(h.wireGuard.reconnectCalls, 1);
      h.api.loginError = const ApiException(
        statusCode: 401,
        errorCode: 'invalid_credentials',
        observedHttpStatus: 401,
      );
      final signingIn = _signIn(h);
      await tester.pump();
      expect(h.api.logins, 0);
      h.wireGuard.reconnectGate!.complete();
      h.wireGuard.reconnectGate = null;
      expect(await signingIn, isFalse);
      expect(h.api.logins, 1);
      expect(h.app.errorMessage, contains('mot de passe'));
      expect(h.app.vpnStatus, VpnStatus.blocked);

      h.wireGuard.outage = false;
      await _elapse(tester, 10);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });
  });

  group('window', () {
    Future<_Harness> pump(
      WidgetTester tester,
      HostPlatform host, {
      bool connected = false,
      _Scope scope = _Scope.full,
    }) async {
      withHostPlatform(host);
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final h = await _start(
        scope: scope,
        connected: connected,
        blocked: !connected,
        signedOut: true,
        outage: true,
      );
      h.app.language = AppLanguage.french;
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pump();
      await tester.pump(_second);
      expect(
        h.app.vpnStatus,
        connected
            ? VpnStatus.connected
            : scope == _Scope.full
            ? VpnStatus.blocked
            : VpnStatus.error,
      );
      expect(find.text('Session expirée'), findsOneWidget);
      return h;
    }

    /// A window with an account and no tunnel, or with no account.
    Future<_Harness> pumpIdle(
      WidgetTester tester,
      HostPlatform host, {
      bool signedOut = false,
      bool killSwitch = true,
    }) async {
      withHostPlatform(host);
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final h = await _start(signedOut: signedOut, killSwitch: killSwitch);
      h.app.language = AppLanguage.french;
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pump();
      await tester.pump(_second);
      return h;
    }

    Future<void> close(WidgetTester tester, _Harness h) async {
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(_second);
      h.app.dispose();
    }

    Future<void> openSignIn(WidgetTester tester) async {
      await tester.tap(find.widgetWithText(OutlinedButton, 'Se connecter'));
      await tester.pump();
      await tester.pump(_second);
    }

    Future<void> submit(WidgetTester tester) async {
      await tester.enterText(
        find.byType(TextField).first,
        'audit@example.invalid',
      );
      await tester.enterText(find.byType(TextField).last, 'synthetic');
      await tester.tap(find.widgetWithText(FilledButton, 'Se connecter'));
      await _elapse(tester, 3);
    }

    const disconnectFirst =
        'Déconnectez le VPN avant de vous connecter à votre compte.';
    const protectionRemains =
        'La protection du VPN reste en place pendant ce temps.';
    for (final scope in [_Scope.excluded, _Scope.ipv4Only, _Scope.unknown]) {
      testWidgets(
        'macOS requires Disconnect before sign-in in $scope standby',
        (tester) async {
          final h = await pump(tester, HostPlatform.macos, scope: scope);
          try {
            expect(h.app.accountSessionExpired, isTrue);
            expect(h.app.confirmedBlockingProtection, isFalse);
            expect(h.app.signInKeepsVpn, isFalse);
            expect(h.app.signInRequiresDisconnect, isTrue);
            expect(find.text(protectionRemains), findsNothing);
            expect(find.text(disconnectFirst), findsOneWidget);
            expect(find.text('Se connecter'), findsNothing);
            expect(find.text('Déconnecter').hitTestable(), findsWidgets);
            h.app.selectSection(AppSection.devices);
            await tester.pump();
            await tester.pump(const Duration(milliseconds: 500));
            await tester.pump();
            expect(
              find.text('Connectez-vous pour gérer vos appareils'),
              findsOneWidget,
            );
            expect(find.text(disconnectFirst), findsOneWidget);
            expect(find.text('Se connecter'), findsNothing);
            expect(await _signIn(h), isFalse);
            expect(await h.app.signInWithBrowser(), isFalse);
            expect(h.api.logins, 0);
            expect(h.wireGuard.identities, isEmpty);
            expect(h.wireGuard.disconnectCalls, 0);
          } finally {
            await close(tester, h);
          }
        },
      );

      testWidgets('macOS rechecks a change to $scope while typing', (
        tester,
      ) async {
        final h = await pump(tester, HostPlatform.macos);
        try {
          await openSignIn(tester);
          await tester.enterText(
            find.byType(TextField).first,
            'audit@example.invalid',
          );
          await tester.enterText(find.byType(TextField).last, 'synthetic');
          final button = find.widgetWithText(FilledButton, 'Se connecter');
          final previousSubmit = tester.widget<FilledButton>(button).onPressed!;
          final previousDone = tester
              .widget<TextField>(find.byType(TextField).last)
              .onSubmitted!;
          h.wireGuard.scope = scope;
          await h.app.checkTunnelHealthNow();
          await tester.pump();
          expect(h.app.signInRequiresDisconnect, isTrue);
          expect(
            find.byKey(const ValueKey('sign-in-browser-blocked')),
            findsNothing,
          );
          expect(find.text(protectionRemains), findsNothing);
          expect(
            find.byKey(const ValueKey('sign-in-disconnect-first')),
            findsOneWidget,
          );
          expect(tester.widget<FilledButton>(button).onPressed, isNull);
          expect(
            tester
                .widget<OutlinedButton>(
                  find.byKey(const ValueKey('sign-in-browser')),
                )
                .onPressed,
            isNull,
          );
          expect(
            tester.widget<TextField>(find.byType(TextField).last).onSubmitted,
            isNull,
          );
          previousSubmit();
          previousDone('synthetic');
          await tester.pump();
          expect(h.api.logins, 0);
          expect(h.wireGuard.identities, isEmpty);
          await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
          await _elapse(tester, 3);
          expect(
            find.byKey(const ValueKey('sign-in-disconnect-first')),
            findsNothing,
          );
          expect(find.text(disconnectFirst), findsOneWidget);
          expect(find.text('Déconnecter').hitTestable(), findsWidgets);
        } finally {
          await close(tester, h);
        }
      });
    }

    testWidgets(
      'macOS refreshes email and browser actions over a live tunnel',
      (tester) async {
        final h = await pump(
          tester,
          HostPlatform.macos,
          connected: true,
          scope: _Scope.excluded,
        );
        try {
          expect(h.app.signInKeepsVpn, isTrue);
          expect(find.text(protectionRemains), findsNothing);
          await openSignIn(tester);
          final browser = find.byKey(const ValueKey('sign-in-browser'));
          final email = find.widgetWithText(FilledButton, 'Se connecter');
          expect(tester.widget<OutlinedButton>(browser).onPressed, isNotNull);
          expect(tester.widget<FilledButton>(email).onPressed, isNotNull);
          h.wireGuard.scope = _Scope.unknown;
          await h.app.checkTunnelHealthNow();
          await tester.pump();
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.app.signInKeepsVpn, isFalse);
          expect(tester.widget<OutlinedButton>(browser).onPressed, isNull);
          expect(tester.widget<FilledButton>(email).onPressed, isNull);
          expect(
            find.byKey(const ValueKey('sign-in-browser-blocked')),
            findsNothing,
          );
          expect(
            find.byKey(const ValueKey('sign-in-disconnect-first')),
            findsOneWidget,
          );
          h.wireGuard.scope = _Scope.full;
          await h.app.checkTunnelHealthNow();
          await tester.pump();
          expect(tester.widget<OutlinedButton>(browser).onPressed, isNotNull);
          expect(tester.widget<FilledButton>(email).onPressed, isNotNull);
          expect(
            find.byKey(const ValueKey('sign-in-disconnect-first')),
            findsNothing,
          );
          await submit(tester);
          expect(h.api.logins, 1);
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.wireGuard.disconnectCalls, 0);
        } finally {
          await close(tester, h);
        }
      },
    );

    testWidgets('macOS signs in under the block, then connects', (
      tester,
    ) async {
      final h = await pump(tester, HostPlatform.macos);
      await openSignIn(tester);
      // The browser has no way through the kill switch.
      expect(
        tester
            .widget<OutlinedButton>(
              find.byKey(const ValueKey('sign-in-browser')),
            )
            .onPressed,
        isNull,
      );
      expect(
        find.byKey(const ValueKey('sign-in-browser-blocked')),
        findsOneWidget,
      );
      await submit(tester);
      expect(h.app.profile, fixtures.account);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      expect(find.text('Session expirée'), findsNothing);
      await close(tester, h);
    });

    testWidgets('a refused sign-in leaves no error once it is given up', (
      tester,
    ) async {
      final h = await pump(tester, HostPlatform.macos, connected: true);
      const notice = 'Le changement de serveur n’a pas pu être effectué.';
      h.app.errorMessage = notice;
      h.api.loginError = const ApiException(
        statusCode: 401,
        errorCode: 'invalid_credentials',
        observedHttpStatus: 401,
      );
      await openSignIn(tester);
      await submit(tester);
      await submit(tester);
      expect(h.api.logins, 2);
      expect(find.textContaining('mot de passe.'), findsWidgets);
      await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
      await _elapse(tester, 3);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(find.textContaining('mot de passe.'), findsNothing);
      expect(h.app.errorMessage, notice);
      await close(tester, h);
    });

    testWidgets('a sign-in after a Disconnect that failed starts nothing', (
      tester,
    ) async {
      final h = await pump(tester, HostPlatform.macos);
      h.wireGuard.failDisconnect = true;
      final stopping = h.app.disconnectVpn();
      await _elapse(tester, 10);
      await stopping;
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.signInKeepsVpn, isTrue);
      await openSignIn(tester);
      await submit(tester);
      expect(h.app.profile, fixtures.account);
      await _elapse(tester, 60);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.canDisconnectVpn, isTrue);
      await close(tester, h);
    });

    for (final host in HostPlatform.values) {
      testWidgets('another server asks for a sign-in over the tunnel, not for '
          'a change (${host.name})', (tester) async {
        withHostPlatform(host);
        tester.view.physicalSize = const Size(1280, 1000);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.reset);
        final h = await _start(connected: true);
        h.api.rejected = true;
        await h.app.refreshDevices();
        h.app.language = AppLanguage.french;
        h.app.selectSection(AppSection.locations);
        await tester.pumpWidget(FuzeVpnApp(controller: h.app));
        await tester.pump(_second);
        await tester.enterText(
          find.byKey(const ValueKey('location-search')),
          'Target',
        );
        await tester.pump(_second);
        await tester.tap(find.byKey(const ValueKey('location-server-target')));
        await tester.pump();
        await tester.pump(_second);

        expect(find.text('Changer de serveur ?'), findsNothing);
        expect(
          find.byKey(const ValueKey('sign-in-browser')),
          host == HostPlatform.macos ? findsOneWidget : findsNothing,
        );
        expect(
          find.descendant(
            of: find.byType(SnackBar),
            matching: find.text(
              'Déconnectez le VPN avant de vous connecter à votre compte.',
            ),
          ),
          host == HostPlatform.macos ? findsNothing : findsOneWidget,
        );
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.wireGuard.connected, isTrue);
        await close(tester, h);
      });
    }

    // Windows asks for that Disconnect before the sign-in: the connection
    // that the service refused still follows.
    for (final host in HostPlatform.values) {
      final resumes = host == HostPlatform.windows;
      testWidgets('${host.name}: a sign-in after a Disconnect '
          '${resumes ? 'resumes the refused connection' : 'connects nothing'}', (
        tester,
      ) async {
        final h = await pumpIdle(tester, host);
        h.api.rejected = true;
        await h.app.quickConnect();
        await _elapse(tester, 2);
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.app.profile, isNull);

        await h.app.disconnectVpn();
        await _elapse(tester, 2);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
        await submit(tester);
        expect(h.app.profile, fixtures.account);
        expect(
          h.app.vpnStatus,
          resumes ? VpnStatus.connected : VpnStatus.disconnected,
        );
        expect(h.wireGuard.connectCalls, resumes ? 1 : 0);
        await close(tester, h);
      });
    }

    testWidgets('macOS: a Disconnect while the sign-in window waits to '
        'connect ends that connection', (tester) async {
      for (final stopped in [false, true]) {
        final h = await pumpIdle(tester, HostPlatform.macos, signedOut: true);
        // As the menu bar does.
        await h.app.quickConnect();
        await _elapse(tester, 1);
        if (stopped) {
          // macOS starts the last session by itself meanwhile.
          h.wireGuard.connected = h.wireGuard.protectionActive = true;
          await _elapse(tester, 5);
          expect(h.app.vpnStatus, VpnStatus.connected);
          await h.app.disconnectVpn();
          await _elapse(tester, 1);
        }
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        await submit(tester);
        expect(h.app.profile, fixtures.account);
        expect(h.wireGuard.connectCalls, stopped ? 0 : 1);
        await close(tester, h);
      }
    });

    for (final (stopped, askedAgain, connections) in [
      (false, false, 1),
      (true, false, 0),
      (true, true, 1),
    ]) {
      testWidgets('macOS: a sign-in that waited for the Quit dialog '
          '${connections == 0 ? 'connects nothing' : 'connects'} '
          '(Disconnect meanwhile: $stopped, asked again: $askedAgain)', (
        tester,
      ) async {
        final h = await pumpIdle(tester, HostPlatform.macos, killSwitch: false);
        final page = tester.element(find.byType(Scaffold).first);
        unawaited(requestAppExit(page, h.app));
        await _elapse(tester, 1);
        h.api.rejected = true;
        await h.app.quickConnect();
        await _elapse(tester, 2);
        expect(h.app.profile, isNull);
        if (stopped) {
          // macOS starts the last session by itself meanwhile.
          h.wireGuard.connected = h.wireGuard.protectionActive = true;
          await _elapse(tester, 5);
          expect(h.app.vpnStatus, VpnStatus.connected);
          await h.app.disconnectVpn();
          await _elapse(tester, 1);
        }
        if (askedAgain) await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(find.byKey(const ValueKey('sign-in-browser')), findsNothing);

        await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
        await _elapse(tester, 1);
        await submit(tester);
        expect(h.app.profile, fixtures.account);
        expect(h.wireGuard.connectCalls, connections);
        await close(tester, h);
      });
    }

    for (final refused in [false, true]) {
      testWidgets('macOS: the sign-in window after a sign-out '
          '${refused ? 'says' : 'does not say'} that the kill switch may still '
          'block', (tester) async {
        final h = await pumpIdle(tester, HostPlatform.macos);
        await h.app.quickConnect();
        await _elapse(tester, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        h.wireGuard.releaseRefused = refused;
        await h.app.signOut();
        await _elapse(tester, 2);
        expect(find.byKey(const ValueKey('sign-in-browser')), findsOneWidget);
        expect(
          find.byKey(const ValueKey('sign-in-kill-switch-release')),
          refused ? findsOneWidget : findsNothing,
        );
        await close(tester, h);
      });
    }

    testWidgets('Windows asks to disconnect first', (tester) async {
      final h = await pump(tester, HostPlatform.windows);
      expect(
        find.text('Déconnectez le VPN avant de vous connecter à votre compte.'),
        findsOneWidget,
      );
      expect(find.widgetWithText(OutlinedButton, 'Se connecter'), findsNothing);
      expect(await _signIn(h), isFalse);
      expect(h.api.logins, 0);
      await close(tester, h);
    });
  });
}
