// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Api extends fixtures.ProbeApi {
  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-new-session');
}

class _LoopbackProfile extends _Api {
  _LoopbackProfile(this.client);
  final ApiClient client;
  @override
  Future<UserProfile> me(String token) {
    meCalls++;
    return client.me(token);
  }
}

class _Identity extends fixtures.ProbeWireGuard {
  int resets = 0;
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
  @override
  Future<void> resetIdentity() async => resets++;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.fuzevpn/secure_store');
  const window = MethodChannel('fuzevpn/window');
  late Map<String, String> disk;
  late List<String> deleted;
  late _Identity identity;
  String? readError;
  String? failedDeletion;

  setUp(() {
    withHostPlatform(HostPlatform.macos);
    identity = _Identity();
    deleted = [];
    readError = failedDeletion = null;
    disk = {
      'access_token': 'synthetic-fallback',
      'renewable_session': '{"version":1,"access_token":"incomplete"}',
      'security_settings': 'v3|1|1|1|1',
      'current_device_id': fixtures.device.deviceId,
      'vpn_protocol': 'wireguard',
      'app_language': 'fr',
    };
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(window, (_) async => null);
    messenger.setMockMethodCallHandler(channel, (call) async {
      final args = call.arguments as Map;
      final key = args['key'] as String;
      switch (call.method) {
        case 'read':
          if (key == 'renewable_session' && readError != null) {
            throw PlatformException(code: readError!);
          }
          return disk[key];
        case 'delete':
          if (key == failedDeletion) {
            throw PlatformException(code: 'storage_io_error');
          }
          deleted.add(key);
          disk.remove(key);
        case 'write':
          disk[key] = args['value'] as String;
      }
      return null;
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
      messenger.setMockMethodCallHandler(window, null);
    });
  });

  AppController launch({bool disposeOnTearDown = true, _Api? api}) {
    final app = AppController(
      store: SecureStore(),
      api: api ?? _Api(),
      window: fixtures.ProbeWindow(),
      wireguard: identity,
      openVpn: fixtures.ProbeOpenVpn(),
    );
    if (disposeOnTearDown) addTearDown(app.dispose);
    return app;
  }

  test(
    'invalid classic bearer can be reset and a legacy token still works',
    () async {
      final overrides = HttpOverrides.current;
      HttpOverrides.global = null;
      addTearDown(() => HttpOverrides.global = overrides);
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      final requests = <String?>[];
      server.listen((request) async {
        requests.add(request.headers.value(HttpHeaders.authorizationHeader));
        request.response.headers.contentType = ContentType.json;
        request.response.write(
          '{"user_id":"audit-user","email":"audit@example.invalid"}',
        );
        await request.response.close();
      });
      final client = ApiClient(
        client: HttpClient()..findProxy = (_) => 'DIRECT',
        baseUri: Uri.parse('http://127.0.0.1:${server.port}'),
      );
      addTearDown(client.close);
      disk.remove('renewable_session');
      disk['access_token'] = 'corrupt☀';
      final api = _LoopbackProfile(client);
      final app = launch(disposeOnTearDown: false, api: api);
      try {
        await app.initialize();
        await app.retrySavedSessionVerification();
        expect(app.canClearCorruptSession, isTrue);
        expect(api.meCalls, 0);
        expect(requests, isEmpty);
        expect(deleted, isEmpty);
        await app.clearCorruptSession();
        expect(app.savedSessionVerificationPending, isFalse);
        expect(disk.containsKey('access_token'), isFalse);
        expect(disk['current_device_id'], fixtures.device.deviceId);
      } finally {
        app.dispose();
      }

      disk['access_token'] = 'legacy.token-v0';
      final reopened = launch(api: _LoopbackProfile(client));
      await reopened.initialize();
      expect(reopened.profile?.userId, fixtures.account.userId);
      expect(requests, ['Bearer legacy.token-v0']);
      expect(reopened.canClearCorruptSession, isFalse);
    },
  );

  test('an invalid classic token cannot replace a stored session', () async {
    final store = SecureStore();
    final original = {...disk};
    for (final invalid in ['', 'bad token', 'bad\n', 'x' * 8193]) {
      await expectLater(store.saveToken(invalid), throwsFormatException);
      expect(disk, original);
    }
    expect(deleted, isEmpty);
  });

  testWidgets('a malformed v1 session survives restart until confirmed reset', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final first = launch(disposeOnTearDown: false);
    await tester.pumpWidget(FuzeVpnApp(controller: first));
    await tester.pumpAndSettle();
    expect(first.canClearCorruptSession, isTrue);
    await tester.pumpWidget(const SizedBox.shrink());
    first.dispose();
    final app = launch(disposeOnTearDown: false);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final reset = find.byKey(const ValueKey('clear-corrupt-session'));
    await tester.tap(reset);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
    await tester.pumpAndSettle();
    expect(deleted, isEmpty);
    expect(app.savedSessionVerificationPending, isTrue);
    await tester.tap(reset);
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('confirm-clear-corrupt-session')),
    );
    await tester.pumpAndSettle();
    expect(deleted, ['access_token', 'renewable_session']);
    expect(app.savedSessionVerificationPending, isFalse);
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(identity.resets, 0);
    expect(disk['current_device_id'], fixtures.device.deviceId);
    expect(disk['security_settings'], 'v3|1|1|1|1');
    expect(
      await app.signIn(email: fixtures.account.email, password: 'test'),
      isTrue,
    );
    expect(app.profile, fixtures.account);
    expect(await SecureStore().token(), 'synthetic-new-session');
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
    await tester.pumpAndSettle();
  });

  test('a locked store never authorizes a local reset', () async {
    readError = 'storage_access_denied';
    final app = launch();
    await app.initialize();
    expect(app.canClearCorruptSession, isFalse);
    await app.clearCorruptSession();
    expect(deleted, isEmpty);
    expect(app.savedSessionVerificationPending, isTrue);
  });

  test('a session recovered during confirmation is preserved', () async {
    final app = launch();
    await app.initialize();
    expect(app.canClearCorruptSession, isTrue);
    disk.remove('renewable_session');
    await app.clearCorruptSession();
    expect(deleted, isEmpty);
    expect(app.profile, fixtures.account);
  });

  test('a store locked during confirmation stays untouched', () async {
    final app = launch();
    await app.initialize();
    expect(app.canClearCorruptSession, isTrue);
    readError = 'storage_access_denied';
    await app.clearCorruptSession();
    expect(deleted, isEmpty);
    expect(app.canClearCorruptSession, isFalse);
    expect(app.savedSessionVerificationPending, isTrue);
    readError = null;
    await app.retrySavedSessionVerification();
    expect(app.canClearCorruptSession, isTrue);
  });

  test('failed reset cannot reactivate a stale classic token', () async {
    final app = launch();
    await app.initialize();
    failedDeletion = 'renewable_session';
    await app.clearCorruptSession();
    expect(app.savedSessionVerificationPending, isTrue);
    expect(disk.containsKey('access_token'), isFalse);
    expect(disk.containsKey('renewable_session'), isTrue);
    failedDeletion = null;
    await app.clearCorruptSession();
    expect(app.savedSessionVerificationPending, isFalse);
  });
}
