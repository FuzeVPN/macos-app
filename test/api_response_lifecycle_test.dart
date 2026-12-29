// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'amneziawg_api_test.dart' as amnezia;
import 'device_enrollment_error_test.dart' as enrollment;
import 'location_migration_test.dart' as migration;
import 'openvpn_contract_test.dart' as openvpn;
import 'support/audit_fixtures.dart' as fixture;
import 'support/desktop_platforms.dart';

// Use dart:io for the local server even with the widget binding installed.
class _Loopback extends HttpOverrides {}

ApiClient _client(
  int port, {
  DateTime Function()? clock,
  Duration timeout = const Duration(seconds: 5),
  int maxBytes = 1024 * 1024,
}) {
  final api = ApiClient(
    client: _Loopback().createHttpClient(null)..findProxy = (_) => 'DIRECT',
    baseUri: Uri.parse('http://127.0.0.1:$port'),
    retryAfterClock: clock,
    maxResponseBytes: maxBytes,
    requestTimeout: timeout,
  );
  addTearDown(api.close);
  return api;
}

Future<ApiClient> _serve(
  void Function(HttpRequest) answer, {
  DateTime Function()? clock,
  int maxBytes = 1024 * 1024,
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  addTearDown(() => server.close(force: true));
  server.listen((request) async {
    await request.drain<void>();
    answer(request);
    await request.response.close();
  });
  return _client(server.port, clock: clock, maxBytes: maxBytes);
}

class _ProfileApi extends fixture.ProbeApi {
  _ProfileApi(this.transport);
  final ApiClient transport;

  @override
  Future<UserProfile> me(String token) => transport.me(token);
}

class _ProfileStore extends fixture.ProbeStore {
  int writes = 0;

  @override
  Future<void> saveDeviceOwner({
    required String accountId,
    required String deviceId,
  }) {
    writes++;
    return super.saveDeviceOwner(accountId: accountId, deviceId: deviceId);
  }
}

class _DelayedProfileApi extends fixture.ProbeApi {
  _DelayedProfileApi(this.firstFailure);
  final ApiException firstFailure;

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    if (password == 'invalid') {
      throw const ApiException(statusCode: 401, errorCode: 'unauthorized');
    }
    return const AuthSession(accessToken: 'replacement');
  }

  @override
  Future<UserProfile> me(String token) async {
    meCalls++;
    if (meCalls == 1) throw firstFailure;
    if (token == 'replacement') {
      return const UserProfile(
        userId: 'replacement-account',
        email: 'new@example.invalid',
        firstName: 'New',
        emailVerified: true,
      );
    }
    return fixture.account;
  }
}

class _QuotaStore extends fixture.ProbeStore {
  String saved = 'original';

  @override
  Future<String?> menuBarIcon() async => null;

  @override
  Future<String?> token() async => saved;

  @override
  Future<void> saveToken(String value) async => saved = value;
}

class _QuotaWireGuard extends fixture.ProbeWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

const _migration = {
  'migration_id': 'move',
  'device_id': 'device-1',
  'source_location_id': 'frankfurt-01',
  'target_location_id': 'frankfurt-02',
  'status': 'draining',
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final expired in [false, true]) {
    final error = expired ? 'request_timeout' : 'response_too_large';
    test(
      'a rejection before the first read closes the socket ($error)',
      () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        final closed = Completer<void>();
        server.listen((peer) {
          addTearDown(peer.destroy);
          var sent = false;
          peer.listen(
            (_) {
              if (sent) return;
              sent = true;
              peer.write('HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n');
            },
            onDone: () => closed.complete(),
            onError: (Object _) => closed.complete(),
            cancelOnError: true,
          );
        });
        final api = _client(
          server.port,
          maxBytes: expired ? 2048 : 64,
          timeout: const Duration(milliseconds: 500),
        );
        var sawHeaders = false;
        await expectLater(
          api.diagnosticLocations((_) {
            sawHeaders = true;
            // Exhaust the deadline between receiving headers and reading.
            if (expired) sleep(const Duration(milliseconds: 510));
          }),
          throwsA(
            isA<ApiException>().having((e) => e.errorCode, 'code', error),
          ),
        );
        expect(sawHeaders, isTrue);
        await closed.future.timeout(const Duration(seconds: 3));
      },
    );
  }

  for (final split in [true, false]) {
    test('Cache-Control list on ${split ? "two lines" : "one line"}', () async {
      final api = await _serve((request) {
        if (split) {
          request.response.headers
            ..noFolding(HttpHeaders.cacheControlHeader)
            ..add(HttpHeaders.cacheControlHeader, 'private')
            ..add(HttpHeaders.cacheControlHeader, 'no-store');
        } else {
          request.response.headers.set(
            HttpHeaders.cacheControlHeader,
            'private, no-store',
          );
        }
        switch (request.uri.pathSegments.last) {
          case 'openvpn':
            request.response.statusCode = HttpStatus.created;
            request.response.write(jsonEncode(openvpn.activation()));
          case 'amneziawg':
            if (request.method == 'DELETE') {
              request.response.statusCode = HttpStatus.noContent;
            } else {
              request.response.write(
                jsonEncode(amnezia.amneziaWgProfileJson()),
              );
            }
          case 'stealth':
            request.response.write('{"available":false}');
          case 'location-migrations':
            request.response.statusCode = HttpStatus.accepted;
            request.response.write(jsonEncode(_migration));
          default:
            fail('Unexpected route');
        }
      });
      final moved = await api.startLocationMigration(
        token: 'token',
        deviceId: 'device-1',
        locationId: 'frankfurt-02',
      );
      expect(moved.migrationId, 'move');
      final profile = await api.createOpenVpnProfile(
        token: 'token',
        deviceId: 'device-123',
        csrPem: 'csr',
      );
      expect(profile.protocol, 'openvpn');
      final awg = await api.getAmneziaWgProfile(
        token: 'token',
        deviceId: 'dev-test-01',
      );
      expect(awg.ready, isTrue);
      await api.revokeAmneziaWgProfile(token: 'token', deviceId: 'dev-test-01');
      expect((await api.getStealth('token')).available, isFalse);
    });
  }

  test('a quoted field called no-store is not a cache directive', () async {
    final api = await _serve((request) {
      request.response.headers.set(
        HttpHeaders.cacheControlHeader,
        'private="name,no-store,other"',
      );
      request.response.write('{"available":false}');
    });
    await expectLater(api.getStealth('token'), throwsA(isA<ApiException>()));
  });

  for (final large in [false, true]) {
    test('a 429 survives an unreadable body (oversized: $large)', () async {
      final api = await _serve((request) {
        request.response.statusCode = HttpStatus.tooManyRequests;
        request.response.headers.set(HttpHeaders.retryAfterHeader, '600');
        request.response.add(large ? List<int>.filled(65, 0) : [255]);
      }, maxBytes: 64);
      await expectLater(
        api.getLocationMigration(
          token: 'token',
          deviceId: 'device-1',
          migrationId: 'move',
        ),
        throwsA(
          isA<ApiException>()
              .having((e) => e.retryAfterSeconds, 'seconds', 600)
              .having((e) => e.statusCode, 'status', 429),
        ),
      );
    });
  }

  test('a migration can be deferred beyond the report lifetime', () async {
    var rateLimited = false;
    final api = await _serve((request) {
      request.response.headers
        ..set(HttpHeaders.cacheControlHeader, 'no-store')
        ..set(HttpHeaders.retryAfterHeader, '172800');
      if (rateLimited) request.response.statusCode = 429;
      request.response.write(jsonEncode(_migration));
    });
    Future<LocationMigration> read() => api.getLocationMigration(
      token: 'token',
      deviceId: 'device-1',
      migrationId: 'move',
    );
    expect((await read()).retryAfterSeconds, 172800);
    rateLimited = true;
    await expectLater(
      read(),
      throwsA(
        isA<ApiException>().having(
          (e) => e.retryAfterSeconds,
          'seconds',
          172800,
        ),
      ),
    );
  });

  for (final offset in [-10, 10]) {
    test('Retry-After uses server time with $offset minutes of skew', () async {
      final served = DateTime.utc(2026, 12, 12, 12);
      var numeric = false;
      final api = await _serve((request) {
        request.response.headers
          ..date = served
          ..set(HttpHeaders.cacheControlHeader, 'no-store')
          ..set(
            HttpHeaders.retryAfterHeader,
            numeric
                ? '600'
                : HttpDate.format(served.add(const Duration(seconds: 120))),
          );
        if (request.uri.path.endsWith('move')) {
          request.response.write(jsonEncode(_migration));
        } else {
          request.response.statusCode = HttpStatus.tooManyRequests;
          request.response.write('{"error":"rate_limited"}');
        }
      }, clock: () => served.add(Duration(minutes: offset)));
      for (final expected in [120, 600]) {
        numeric = expected == 600;
        await expectLater(
          api.locations(),
          throwsA(
            isA<ApiException>().having(
              (e) => e.retryAfterSeconds,
              'seconds',
              expected,
            ),
          ),
        );
        final move = await api.getLocationMigration(
          token: 'token',
          deviceId: 'device-1',
          migrationId: 'move',
        );
        expect(move.retryAfterSeconds, expected);
        expect(move.hasRetryAfterHeader, isTrue);
      }
    });
  }

  test('a cached Date cannot replace the last server time', () async {
    final served = DateTime.utc(2026, 12, 12, 12);
    var local = served.add(const Duration(minutes: 10));
    var cached = false;
    final api = await _serve((request) {
      request.response.statusCode = HttpStatus.tooManyRequests;
      request.response.headers
        ..date = cached ? served.subtract(const Duration(hours: 1)) : served
        ..set(
          HttpHeaders.retryAfterHeader,
          HttpDate.format(served.add(const Duration(seconds: 120))),
        );
      if (cached) request.response.headers.set(HttpHeaders.ageHeader, '3600');
      request.response.write('{"error":"rate_limited"}');
    }, clock: () => local);
    for (final second in [false, true]) {
      cached = second;
      if (cached) local = served.subtract(const Duration(minutes: 10));
      await expectLater(
        api.locations(),
        throwsA(
          isA<ApiException>().having(
            (e) => e.retryAfterSeconds,
            'seconds',
            inInclusiveRange(115, 120),
          ),
        ),
      );
    }
  });

  for (final status in [
    HttpStatus.tooManyRequests,
    HttpStatus.serviceUnavailable,
  ]) {
    ApiException delayed(int seconds) => ApiException.fromResponse(
      statusCode: status,
      body: status == HttpStatus.tooManyRequests
          ? '{"error":"rate_limited"}'
          : '',
      retryAfterHeader: '$seconds',
    );

    for (final seconds in [1, 600]) {
      testWidgets(
        'a saved profile waits for HTTP $status across retries and resume ($seconds s)',
        (tester) async {
          withHostPlatform(HostPlatform.macos);
          final api = _DelayedProfileApi(delayed(seconds));
          final window = fixture.ProbeWindow();
          final controller = fixture.makeController(
            api: api,
            window: window,
            store: _QuotaStore(),
          );
          await controller.initialize();
          expect(api.meCalls, 1);
          expect(controller.savedSessionVerificationPending, isTrue);
          expect(controller.canRetrySavedSessionVerification, isFalse);
          const lastMillisecond = Duration(milliseconds: 1);
          final elapsed = Duration(seconds: seconds) ~/ 2;
          await tester.pump(elapsed);
          await controller.retrySavedSessionVerification();
          await window.listener!(WindowsConnectivityEvent.systemResumed);
          expect(
            await controller.signIn(
              email: 'new@example.invalid',
              password: 'invalid',
            ),
            isFalse,
          );
          await tester.pump(
            Duration(seconds: seconds) - elapsed - lastMillisecond,
          );
          await controller.retrySavedSessionVerification();
          expect(api.meCalls, 1);
          await tester.pump(lastMillisecond);
          await tester.pump();
          expect(api.meCalls, 2);
          expect(controller.profile, fixture.account);
          expect(controller.savedSessionVerificationPending, isFalse);
          await tester.pump(const Duration(seconds: 5));
          expect(api.meCalls, 2);
          controller.dispose();
        },
      );
    }

    testWidgets('a replacement account does not inherit the saved $status', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final api = _DelayedProfileApi(delayed(600));
      final controller = fixture.makeController(
        api: api,
        store: _QuotaStore(),
        wg: _QuotaWireGuard(),
      );
      await controller.initialize();
      expect(api.meCalls, 1);
      expect(
        await controller.signIn(email: 'new@example.invalid', password: 'x'),
        isTrue,
      );
      expect(controller.profile?.userId, 'replacement-account');
      expect(api.meCalls, 2);
      await tester.pump(const Duration(seconds: 601));
      expect(api.meCalls, 2);
      expect(controller.profile?.userId, 'replacement-account');
      controller.dispose();
    });
  }

  for (final header in [null, '0', 'invalid']) {
    testWidgets(
      'a saved profile uses local retries for 503 with Retry-After $header',
      (tester) async {
        withHostPlatform(HostPlatform.macos);
        final api = _DelayedProfileApi(
          ApiException.fromResponse(
            statusCode: HttpStatus.serviceUnavailable,
            body: '{}',
            retryAfterHeader: header,
          ),
        );
        final controller = fixture.makeController(
          api: api,
          store: _QuotaStore(),
        );
        await controller.initialize();
        expect(controller.canRetrySavedSessionVerification, isTrue);
        await tester.pump(const Duration(milliseconds: 499));
        expect(api.meCalls, 1);
        await tester.pump(const Duration(milliseconds: 1));
        expect(api.meCalls, 2);
        expect(controller.profile, fixture.account);
        controller.dispose();
      },
    );
  }

  testWidgets('a saved profile respects a 429 delay supplied in JSON', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final api = _DelayedProfileApi(
      ApiException.fromResponse(
        statusCode: HttpStatus.tooManyRequests,
        body: '{"error":"rate_limited","retry_after_seconds":2}',
      ),
    );
    final controller = fixture.makeController(api: api, store: _QuotaStore());
    await controller.initialize();
    await tester.pump(const Duration(milliseconds: 1999));
    await controller.retrySavedSessionVerification();
    expect(api.meCalls, 1);
    await tester.pump(const Duration(milliseconds: 1));
    expect(api.meCalls, 2);
    expect(controller.profile, fixture.account);
    controller.dispose();
  });

  test('an empty profile cannot overwrite the saved device owner', () async {
    var valid = false;
    final transport = await _serve((request) {
      expect(request.uri.path, '/v1/me');
      request.response.write(valid ? '{"user_id":"audit-user"}' : '{}');
    });
    final owner = (
      accountId: fixture.account.userId,
      deviceId: fixture.device.deviceId,
    );
    final store = _ProfileStore()..owner = owner;
    final controller = fixture.makeController(
      api: _ProfileApi(transport),
      store: store,
    );
    addTearDown(controller.dispose);
    await controller.initialize();
    expect(controller.savedSessionVerificationPending, isTrue);
    expect(controller.profile, isNull);
    expect(store.writes, 0);
    expect(store.owner, owner);
    valid = true;
    await controller.retrySavedSessionVerification();
    expect(controller.savedSessionVerificationPending, isFalse);
    expect(controller.profile?.userId, owner.accountId);
    expect(store.owner, owner);
  });

  test('the native account identifier bounds apply to /me', () async {
    Object? id;
    final api = await _serve((request) {
      request.response.write(jsonEncode({'user_id': id}));
    });
    for (final invalid in [null, 1, '', 'bad id', 'a' * 129]) {
      id = invalid;
      await expectLater(api.me('token'), throwsA(isA<ApiException>()));
    }
    id = 'x' * 128;
    expect((await api.me('token')).userId, id);
  });

  test('session tokens reject impossible expiry dates', () {
    final tokens = {
      'access_token': 'x' * 43,
      'refresh_token': 'y' * 43,
      'expires_at': '2028-02-29T12:00:00+01:00',
      'refresh_expires_at': '2028-03-20T12:00:00Z',
    };
    for (final key in ['expires_at', 'refresh_expires_at']) {
      expect(
        () => SessionTokens.fromJson({...tokens, key: '2027-02-31T12:00:00Z'}),
        throwsFormatException,
      );
    }
    expect(
      SessionTokens.fromJson(tokens).expiresAt,
      DateTime.utc(2028, 2, 29, 11),
    );
  });

  test('OpenVPN accepts a canonical IPv4 prefix only', () {
    withHostPlatform(HostPlatform.macos);
    OpenVpnActivation parse(String prefix) => OpenVpnActivation.fromJson({
      ...openvpn.activation(),
      'address': '10.10.0.2/$prefix',
    }, expectedDeviceId: 'device-123');
    for (final invalid in ['024', '+24', ' 24', '0x18']) {
      expect(() => parse(invalid), throwsFormatException, reason: invalid);
    }
    expect(parse('24').address, '10.10.0.2/24');
  });

  test('OpenVPN expiry requires a real date and an explicit zone', () {
    OpenVpnActivation parse(String value) => OpenVpnActivation.fromJson({
      ...openvpn.activation(),
      'not_after': value,
    }, expectedDeviceId: 'device-123');
    for (final invalid in [
      '2026-02-31T12:00:00Z',
      '2027-02-29T12:00:00+01:00',
      '2026-12-01T12:00:00',
      '2026-12-01T24:00:00Z',
      '2026-12-01T12:00:00+01:60',
    ]) {
      expect(() => parse(invalid), throwsFormatException, reason: invalid);
    }
    expect(
      parse('2028-02-29T23:59:59Z').notAfter,
      DateTime.utc(2028, 2, 29, 23, 59, 59),
    );
    expect(
      parse('2028-03-01T00:00:00.050+01:30').notAfter,
      DateTime.utc(2028, 2, 29, 22, 30, 0, 50),
    );
  });

  desktopPlatforms(() {
    test('OpenVPN cipher count matches the native engine', () {
      OpenVpnActivation parse(int n) => OpenVpnActivation.fromJson(
        openvpn.activation(ciphers: List.filled(n, 'AES-256-GCM')),
        expectedDeviceId: 'device-123',
      );
      expect(parse(16).ciphers, hasLength(16));
      if (PlatformFeatures.isMacOS) {
        expect(() => parse(17), throwsFormatException);
      } else {
        expect(parse(17).ciphers, hasLength(17));
      }
    });
  });

  testWidgets('a 429 delays migration polling for the full ten minutes', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final api = migration.MigrationApi()
      ..migrationPollFailure = ApiException.fromResponse(
        statusCode: HttpStatus.tooManyRequests,
        body: '{"error":"rate_limited"}',
        retryAfterHeader: '600',
      );
    final controller =
        AppController(
            api: api,
            store: migration.MigrationStore(),
            wireguard: migration.MigrationWireGuard(),
            openVpn: migration.MigrationOpenVpn(),
            now: tester.binding.clock.now,
          )
          ..profile = migration.testProfile
          ..currentDeviceId = 'device-1'
          ..locationMigration = LocationMigration.fromJson(
            _migration,
            expectedDeviceId: 'device-1',
          );
    await controller.pollLocationMigrationNow();
    expect(api.pollCalls, 1);
    await tester.pump(const Duration(seconds: 120));
    expect(api.pollCalls, 1);
    await tester.pump(const Duration(seconds: 479));
    expect(controller.canPollLocationMigration, isFalse);
    await controller.pollLocationMigrationNow();
    expect(api.pollCalls, 1);
    await tester.pump(const Duration(seconds: 1));
    expect(api.pollCalls, 2);
    controller.dispose();
  });

  for (final delay in [30, 60]) {
    testWidgets('macOS respects OpenVPN pending for $delay seconds', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final api = enrollment.FakeApiClient()
        ..deviceList = const DeviceList(
          limit: 2,
          devices: [
            VpnDevice(
              deviceId: 'device-existing',
              name: 'Mac',
              location: migration.frankfurt1,
              createdAt: null,
            ),
          ],
        )
        ..openVpnResults = [
          ApiException(
            statusCode: HttpStatus.conflict,
            errorCode: 'openvpn_operation_pending',
            observedHttpStatus: HttpStatus.conflict,
            retryAfterSeconds: delay,
          ),
          enrollment.fakeOpenVpnActivation,
        ];
      final started = tester.binding.clock.now();
      var skew = Duration.zero;
      final controller =
          AppController(
              api: api,
              store: enrollment.FakeSecureStore(),
              wireguard: enrollment.FakeWireGuardBridge(),
              openVpn: enrollment.FakeOpenVpnBridge(),
              now: () => tester.binding.clock.now().add(skew),
              elapsed: () => tester.binding.clock.now().difference(started),
            )
            ..profile = fixture.account
            ..locations = const [migration.frankfurt1]
            ..selectedLocation = migration.frankfurt1
            ..isLoadingLocations = false
            ..currentDeviceId = 'device-existing'
            ..protocolPreference = VpnProtocolPreference.openVpn
            ..vpnProtocol = VpnProtocol.openVpn
            ..openVpnRuntimeAvailable = true;
      final connecting = controller.toggleConnection();
      await tester.pump();
      expect(api.createOpenVpnCalls, 1);
      await tester.pump(const Duration(seconds: 10));
      expect(api.createOpenVpnCalls, 1);
      skew = const Duration(minutes: 10);
      await tester.pump(Duration(seconds: delay - 11));
      if (delay > 45) {
        expect(controller.isConnectionBusy, isFalse);
        await controller.retryConnection();
      }
      expect(api.createOpenVpnCalls, 1);
      await tester.pump(const Duration(seconds: 1));
      if (delay > 45) await controller.retryConnection();
      await connecting;
      expect(api.createOpenVpnCalls, 2);
      expect(controller.vpnStatus, VpnStatus.connected);
      controller.dispose();
    });
  }
}
