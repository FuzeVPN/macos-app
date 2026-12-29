// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _DelayedRequest implements HttpClient {
  final opening = Completer<HttpClientRequest>();
  final started = Completer<void>();

  @override
  set connectionTimeout(Duration? value) {}
  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) {
    started.complete();
    return opening.future;
  }

  @override
  void close({bool force = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Api extends fixtures.ProbeApi {
  ApiClient? delayed;
  void Function()? duringProbe;
  @override
  Future<DeviceList> devices(String token) {
    final client = delayed;
    delayed = null;
    return client == null ? super.devices(token) : client.devices(token);
  }

  @override
  Future<List<Location>> locations() {
    duringProbe?.call();
    return super.locations();
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-new-token');

  @override
  Future<UserProfile> me(String token) async => const UserProfile(
    userId: 'other-account',
    email: 'other@example.invalid',
    firstName: 'Other',
    emailVerified: true,
  );
}

class _Store extends fixtures.ProbeStore {
  @override
  Future<void> saveToken(String value) async {}
}

class _WireGuard extends fixtures.ProbeWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

class _Bridge extends DiagnosticsBridge {
  String? extraCheck;
  final nativeEvents = <Map<String, Object?>>[];
  String? origin;
  bool sessionAcknowledged = true;
  int nativeStart = 0;
  @override
  Future<bool> beginDiagnosticSession() async {
    if (sessionAcknowledged) nativeStart = nativeEvents.length;
    return sessionAcknowledged;
  }

  Completer<void>? gate;
  final started = Completer<void>();
  String? copied;

  @override
  Future<void> copyDiagnostic(String text) async => copied = text;

  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {'presence': 'present', 'owned_by_another_user': false},
    'snapshot': {
      'kill_switch_requested': true,
      'kill_switch_verified': true,
      'traffic_blocked': true,
    },
    'checks': [
      if (extraCheck != null)
        {'id': 'dns', 'result': extraCheck, 'age_ms': 450},
      {'id': 'kill_switch', 'result': 'passed', 'age_ms': 450},
      {'id': 'tunnel_connection', 'result': 'skipped', 'age_ms': 450},
    ],
  };

  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async {
    if (!started.isCompleted) started.complete();
    await gate?.future;
    return DiagnosticSupport.nativeObservation({
      'schema_version': 1,
      'environment': {'installation_mode': 'installed'},
      'runtime': {'presence': 'present', 'detection_failed': false},
      'native_log': {
        'status': 'ok',
        'truncated': false,
        'discarded_lines': 0,
        if (origin != null) ...{
          'origin': origin,
          'refresh': origin == 'live' ? 'updated' : 'no_session',
          'age_ms': 60000,
        },
        'events': nativeEvents.skip(nativeStart).toList(),
      },
    });
  }
}

class _App extends AppController {
  _App(_Api api, _Bridge bridge, DateTime Function() now)
    : super(
        api: api,
        store: _Store(),
        window: fixtures.ProbeWindow(),
        wireguard: _WireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        diagnosticsBridge: bridge,
        now: now,
      );

  bool busy = false;
  @override
  Future<void> initialize() async {}

  @override
  bool get isConnectionBusy => busy || super.isConnectionBusy;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(() {
    late DateTime now;
    late _Api api;
    late _Bridge bridge;
    late _App app;

    setUp(() {
      now = DateTime.utc(2026, 12, 21, 12);
      bridge = _Bridge();
      api = _Api();
      app = _App(api, bridge, () => now);
      addTearDown(app.dispose);
    });

    Future<void> signIn() async {
      expect(
        await app.signIn(email: 'other@example.invalid', password: 'synthetic'),
        isTrue,
      );
      expect(app.profile?.userId, 'other-account');
    }

    Map support() {
      final json = jsonDecode(app.diagnosticLocalExport) as Map;
      return (json['windows'] as Map)['support'] as Map;
    }

    Future<void> record(int id) async {
      await DiagnosticLog.record(
        area: 'api_request',
        event: 'started',
        requestId: id,
      );
      bridge.nativeEvents.add({
        'timestamp': now.toIso8601String(),
        'area': 'broker',
        'event': 'connection_failed',
        'code': id,
      });
    }

    test(
      'J04 isolates memory, disk, mirror and copy across accounts',
      () async {
        app.profile = fixtures.account;
        await record(1001);
        await DiagnosticLog.flush();
        final current = File(DiagnosticLog.filePath!);
        final previous = await current.copy('${current.path}.previous');
        expect(await previous.readAsString(), contains('request_id=1001'));
        await app.runCompleteDiagnostic();
        expect(
          support()['timeline'],
          contains(containsPair('request_id', 1001)),
        );
        expect(support()['timeline'], contains(containsPair('code', 1001)));
        await app.signOut();
        expect(app.diagnosticCopyId, isNull);
        now = now.add(const Duration(seconds: 1));
        await record(1002);
        await app.runCompleteDiagnostic();
        expect(
          support()['timeline'],
          contains(containsPair('request_id', 1002)),
        );
        expect(support()['timeline'], contains(containsPair('code', 1002)));
        expect(
          support()['timeline'],
          isNot(contains(containsPair('code', 1001))),
        );
        expect(
          support()['timeline'],
          isNot(contains(containsPair('request_id', 1001))),
        );
        await signIn();
        expect(app.diagnosticCopyId, isNull);
        expect(app.diagnostics.preparedReport, isNull);
        expect(app.diagnosticResults, isNull);
        expect(app.diagnosticLocalExport, isNot(contains('timeline')));
        now = now.add(const Duration(seconds: 1));
        await record(1003);
        await app.runCompleteDiagnostic();
        final events = support()['timeline'] as List;
        for (final id in [1001, 1002]) {
          expect(events, isNot(contains(containsPair('request_id', id))));
          expect(events, isNot(contains(containsPair('code', id))));
        }
        expect(events, contains(containsPair('request_id', 1003)));
        expect(events, contains(containsPair('code', 1003)));
      },
    );

    test(
      'J04 login invalidates a signed-out collection still reading',
      () async {
        bridge.gate = Completer<void>();
        final collecting = app.runCompleteDiagnostic();
        await bridge.started.future;
        await signIn();
        bridge.gate!.complete();
        await collecting;
        expect(app.diagnosticCopyId, isNull);
        expect(app.diagnosticResults, isNull);
        expect(app.diagnosticMessage, isNull);
      },
    );

    test(
      'J04 does not replay a mirror when the session clock recovers',
      () async {
        await record(1004);
        app.profile = fixtures.account;
        now = DateTime.utc(1970);
        await app.signOut();
        now = DateTime.utc(2026, 12, 21, 13);
        await app.runCompleteDiagnostic();
        expect(
          support()['timeline'],
          isNot(contains(containsPair('code', 1004))),
        );
        now = now.add(const Duration(seconds: 1));
        await record(1005);
        await app.runCompleteDiagnostic();
        expect(support()['timeline'], contains(containsPair('code', 1005)));
        expect(
          support()['timeline'],
          isNot(contains(containsPair('code', 1004))),
        );
      },
    );

    test('J04 a clock rollback cannot reopen the previous mirror', () async {
      app.profile = fixtures.account;
      await app.runCompleteDiagnostic();
      now = now.add(const Duration(hours: 1));
      await record(1001);
      now = now.subtract(const Duration(minutes: 2));
      await app.signOut();
      await signIn();
      now = now.add(const Duration(minutes: 3));
      await record(1003);
      await app.runCompleteDiagnostic();
      final events = support()['timeline'] as List;
      expect(events, contains(containsPair('code', 1003)));
      expect(events, isNot(contains(containsPair('code', 1001))));
      expect(events, isNot(contains(containsPair('request_id', 1001))));
    });

    test('J04 late API and controller errors remain outside B', () async {
      final http = _DelayedRequest();
      final client = ApiClient(
        client: http,
        baseUri: Uri.parse('https://localhost.invalid/'),
      );
      addTearDown(client.close);
      api.delayed = client;
      app.profile = fixtures.account;
      final refresh = app.refreshDevices();
      await http.started.future.timeout(const Duration(seconds: 2));
      await app.signOut();
      await signIn();
      http.opening.completeError(
        const SocketException(
          'synthetic',
          osError: OSError('synthetic', 19123),
        ),
      );
      await refresh;
      expect(DiagnosticLog.recentLines, contains(contains('19123')));
      expect(app.diagnosticLocalTrace, isNot(contains(contains('19123'))));
      await app.runCompleteDiagnostic();
      expect(support()['timeline'].toString(), isNot(contains('19123')));
    });

    test('J04 old transport callbacks cannot enter a fresh trace', () async {
      final http = _DelayedRequest();
      final client = ApiClient(
        client: http,
        baseUri: Uri.parse('https://localhost.invalid/'),
      );
      addTearDown(client.close);
      app.profile = fixtures.account;
      final stale = client.getStealth('synthetic-token');
      await http.started.future.timeout(const Duration(seconds: 2));
      await app.signOut();
      await signIn();
      http.opening.completeError(
        const SocketException(
          'synthetic',
          osError: OSError('synthetic', 19124),
        ),
      );
      await expectLater(stale, throwsA(isA<SocketException>()));
      expect(DiagnosticLog.recentLines, contains(contains('19124')));
      expect(app.diagnosticLocalTrace, isNot(contains(contains('19124'))));
      await app.runCompleteDiagnostic();
      expect(support()['timeline'].toString(), isNot(contains('19124')));
    });

    test('J04 cache and live mirror share a boot-relative boundary', () async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Native session history is only available on macOS.');
        return;
      }
      bridge.origin = 'cache';
      bridge.nativeEvents.add({
        'timestamp': now.add(const Duration(minutes: 2)).toIso8601String(),
        'area': 'broker',
        'event': 'restore_started',
      });
      await signIn();
      now = now.add(const Duration(minutes: 3));
      await app.runCompleteDiagnostic();
      expect(
        (support()['collection'] as Map)['native_log'],
        containsPair('origin', 'cache'),
      );
      expect(
        support()['timeline'],
        isNot(contains(containsPair('event', 'restore_started'))),
      );
      bridge.nativeEvents.add({
        'timestamp': now.toIso8601String(),
        'area': 'wireguard',
        'event': 'native_error',
        'code': 'tunnel_handshake_timeout',
      });
      await app.runCompleteDiagnostic();
      expect(app.diagnosticLocalExport, contains('tunnel_handshake_timeout'));
      bridge.origin = 'live';
      await record(1007);
      await app.runCompleteDiagnostic();
      expect(support()['timeline'], contains(containsPair('code', 1007)));
      expect(
        support()['timeline'],
        isNot(contains(containsPair('event', 'restore_started'))),
      );
      bridge.origin = 'cache';
      await app.runCompleteDiagnostic();
      expect(support()['timeline'], contains(containsPair('code', 1007)));
    });

    test(
      'J04 no native session confirmation means no native history',
      () async {
        if (!PlatformFeatures.isMacOS) {
          markTestSkipped('Native session history is only available on macOS.');
          return;
        }
        bridge
          ..sessionAcknowledged = false
          ..origin = 'live';
        await signIn();
        now = now.add(const Duration(minutes: 1));
        await record(1008);
        await app.runCompleteDiagnostic();
        expect(
          support()['timeline'],
          isNot(contains(containsPair('code', 1008))),
        );
        expect(
          support()['timeline'],
          contains(containsPair('request_id', 1008)),
        );
      },
    );

    test('J07 the API probe does not reset native ages or policy', () async {
      app
        ..vpnStatus = VpnStatus.blocked
        ..killSwitchEnabled = true;
      final initialTime = now;
      api.duringProbe = () {
        now = now.add(const Duration(seconds: 12));
        app
          ..vpnStatus = VpnStatus.disconnected
          ..killSwitchEnabled = false;
      };
      await app.runCompleteDiagnostic();
      final checks = {
        for (final value in app.diagnosticChecks) value.id: value,
      };
      expect(checks['kill_switch']!.ageMs, 12450);
      expect(checks['connectivity']!.note, 'Trafic bloqué par le kill switch');
      expect(checks['api_reachability']!.ageMs, 0);
      expect(app.diagnosticMeasuredAt, initialTime);
    });

    test('J07 checks age but retain the observed protection policy', () async {
      app
        ..vpnStatus = VpnStatus.blocked
        ..killSwitchEnabled = true;
      await app.runCompleteDiagnostic();
      final original = app.diagnosticLocalExport;
      DiagnosticCheckView check(String id) =>
          app.diagnosticChecks.singleWhere((c) => c.id == id);
      expect(check('connectivity').note, 'Trafic bloqué par le kill switch');
      expect(check('kill_switch').ageMs, 450);
      final collectedAt = now;
      now = now.add(const Duration(hours: 1));
      app
        ..vpnStatus = VpnStatus.disconnected
        ..killSwitchEnabled = false;
      expect(app.diagnosticMeasuredAt, collectedAt);
      expect(check('kill_switch').ageMs, 3600450);
      expect(check('connectivity').note, 'Trafic bloqué par le kill switch');
      expect(app.diagnosticLocalExport, original);
      now = collectedAt.subtract(const Duration(minutes: 1));
      expect(check('kill_switch').ageMs, isNull);
    });

    for (final outcome in ['failed', 'unknown']) {
      testWidgets('J07 $outcome ages advance before and after scrolling', (
        tester,
      ) async {
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = const Size(680, 520);
        addTearDown(tester.view.reset);
        bridge.extraCheck = outcome;
        app
          ..profile = fixtures.account
          ..isInitialized = true
          ..language = AppLanguage.french
          ..section = AppSection.help;
        await tester.runAsync(app.runCompleteDiagnostic);
        final original = app.diagnosticLocalExport;
        final measuredAt = now;
        final root = FuzeVpnApp(controller: app);
        await tester.pumpWidget(TickerMode(enabled: true, child: root));
        await tester.pumpAndSettle();
        final age = find.textContaining('Ancienneté de la mesure');
        expect(age, findsOneWidget);
        expect(age.hitTestable(), findsNothing);
        const hour = Duration(hours: 1);
        now = now.add(hour);
        await tester.pump(hour);
        await tester.ensureVisible(age);
        await tester.pumpAndSettle();
        expect(age.hitTestable(), findsOneWidget);
        expect(find.text('Ancienneté de la mesure : 3601 s'), findsOneWidget);

        Future<void> showWindow(bool visible) async {
          await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
            'fuzevpn/window',
            const StandardMethodCodec().encodeMethodCall(
              MethodCall('windowPresentation', {'visible': visible}),
            ),
            (_) {},
          );
          await tester.pumpAndSettle();
          expect(WindowBridge.presentation.value.visible, visible);
        }

        if (PlatformFeatures.isMacOS) {
          await showWindow(false);
          now = now.add(hour);
          await tester.pump(hour);
          expect(find.text('Ancienneté de la mesure : 3601 s'), findsOneWidget);
          await showWindow(true);
          expect(find.text('Ancienneté de la mesure : 7201 s'), findsOneWidget);
        }
        now = DateTime.utc(1970);
        await tester.pump(const Duration(seconds: 1));
        expect(age, findsNothing);
        now = measuredAt.add(const Duration(hours: 3));
        await tester.pump(const Duration(seconds: 1));
        expect(find.text('Ancienneté de la mesure : 10801 s'), findsOneWidget);
        await tester.pumpWidget(TickerMode(enabled: false, child: root));
        now = now.add(hour);
        await tester.pump(hour);
        expect(find.text('Ancienneté de la mesure : 10801 s'), findsOneWidget);
        await tester.pumpWidget(TickerMode(enabled: true, child: root));
        expect(find.text('Ancienneté de la mesure : 14401 s'), findsOneWidget);
        expect(app.diagnosticLocalExport, original);
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump(hour);
        expect(tester.takeException(), isNull);
      });
    }

    testWidgets('J07 ages refresh on first expansion and window resume', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1700);
      addTearDown(tester.view.reset);
      app
        ..profile = fixtures.account
        ..isInitialized = true
        ..language = AppLanguage.french
        ..section = AppSection.help;
      await tester.runAsync(app.runCompleteDiagnostic);
      final original = app.diagnosticLocalExport;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(find.textContaining('Ancienneté de la mesure'), findsNothing);

      Future<void> revealAfterOneHour(String title) async {
        const hour = Duration(hours: 1);
        now = now.add(hour);
        await tester.pump(hour);
        final group = find.textContaining(title);
        await tester.ensureVisible(group);
        await tester.tap(group);
        await tester.pumpAndSettle();
      }

      await revealAfterOneHour('Vérifications réussies');
      expect(find.text('Ancienneté de la mesure : 3600 s'), findsOneWidget);
      expect(find.text('Ancienneté de la mesure : 3601 s'), findsOneWidget);
      await revealAfterOneHour('Vérifications non exécutées');
      expect(find.text('Ancienneté de la mesure : 7200 s'), findsOneWidget);
      expect(find.text('Ancienneté de la mesure : 7201 s'), findsNWidgets(2));
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      now = now.add(const Duration(seconds: 10));
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.text('Ancienneté de la mesure : 7210 s'), findsOneWidget);
      expect(find.text('Ancienneté de la mesure : 7211 s'), findsNWidgets(2));
      expect(app.diagnosticLocalExport, original);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('J07 clock correction between the native and API checks', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1700);
      addTearDown(tester.view.reset);
      app
        ..profile = fixtures.account
        ..isInitialized = true
        ..language = AppLanguage.french
        ..section = AppSection.help;
      now = DateTime.utc(1970);
      api.duringProbe = () => now = DateTime.utc(2026);
      await tester.runAsync(app.runCompleteDiagnostic);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      final group = find.textContaining('Vérifications réussies');
      await tester.ensureVisible(group);
      await tester.tap(group);
      await tester.pumpAndSettle();
      expect(find.textContaining('1970-01-01'), findsNothing);
      expect(find.textContaining('Ancienneté de la mesure'), findsOneWidget);
      expect(find.text('Ancienneté de la mesure : 0 s'), findsOneWidget);
      expect(app.diagnosticMeasuredAt, isNull);
      expect(support()['collected_at'], now.toIso8601String());
      final checks = app.preparedDiagnosticReport!.json['checks'] as List;
      expect(checks, contains(containsPair('age_ms', 450)));
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    test('J07 ages stay unknown across an invalid clock interval', () async {
      now = DateTime.utc(1970);
      await app.runCompleteDiagnostic();
      now = DateTime.utc(2026);
      expect(app.diagnosticChecks.map((c) => c.ageMs), everyElement(isNull));
      await app.runCompleteDiagnostic();
      now = DateTime.utc(2100);
      expect(app.diagnosticChecks.map((c) => c.ageMs), everyElement(isNull));
    });

    for (final busy in [true, false]) {
      test('J08 wrong clock keeps relative evidence (busy=$busy)', () async {
        app.busy = busy;
        now = DateTime.utc(1970);
        final failure = DiagnosticError(
          code: 'network_protection_failed',
          domain: 'tunnel',
          operation: 'connect',
          stage: 'tunnel_start',
        );
        app.diagnostics.recordTerminalError(failure);
        await app.runCompleteDiagnostic();
        final document = jsonDecode(app.diagnosticLocalExport) as Map;
        expect(document['status'], 'unreliable_clock');
        if (PlatformFeatures.isMacOS) {
          expect(document['environment'], containsPair('os_family', 'macos'));
        }
        expect(document['error'], failure.toJson());
        expect(
          document['events'],
          contains(
            allOf(
              containsPair('event', 'error'),
              containsPair('code', failure.code),
              containsPair('offset_ms', inInclusiveRange(0, 600000)),
            ),
          ),
        );
        expect(document['truncated'], isFalse);
        expect(document['dropped_events'], 0);
        expect(app.preparedDiagnosticReport, isNull);
        expect(app.canSendCompleteDiagnostic, isFalse);
        now = now.add(const Duration(hours: 2));
        await app.runCompleteDiagnostic();
        expect(jsonDecode(app.diagnosticLocalExport), isNot(contains('error')));
      });

      test('J08 wrong clock keeps a local copy (busy=$busy)', () async {
        app
          ..profile = fixtures.account
          ..busy = busy;
        for (final year in [1970, 2100, 12000]) {
          now = DateTime.utc(year);
          await app.runCompleteDiagnostic();
          expect(app.diagnosticCopyId, isNotNull);
          expect(app.preparedDiagnosticReport, isNull);
          expect(app.canSendCompleteDiagnostic, isFalse);
          expect(app.canSendPreparedDiagnostic, isFalse);
          expect(app.diagnosticMessage, contains('date'));
          expect(app.diagnosticMeasuredAt, isNull);
          expect(support()['collected_at'], isNull);
          expect(support()['clock_unreliable'], isTrue);
          expect(support()['runtime'], containsPair('presence', 'present'));
          expect(
            support()['collection'],
            containsPair('report', busy ? 'busy' : 'ok'),
          );
          if (!busy) {
            final exported = jsonDecode(app.diagnosticLocalExport) as Map;
            expect(exported['checks'], isNotEmpty);
          }
          expect(
            () => DiagnosticSupport.validate(support()),
            throwsFormatException,
          );
          await app.copyDiagnostic();
          expect(bridge.copied, app.diagnosticLocalExport);
        }
        now = DateTime.utc(2026);
        await app.runCompleteDiagnostic();
        expect(app.preparedDiagnosticReport, isNotNull);
        expect(support()['collected_at'], now.toIso8601String());
        expect(support(), isNot(contains('clock_unreliable')));
        expect(DiagnosticSupport.validate(support()), support());
      });
    }

    testWidgets('J08 the busy button keeps Copy available with a bad clock', (
      tester,
    ) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1280, 1200);
      addTearDown(tester.view.reset);
      now = DateTime.utc(1970);
      app
        ..profile = fixtures.account
        ..busy = true
        ..isInitialized = true
        ..language = AppLanguage.french
        ..section = AppSection.help;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      final button = find.widgetWithText(FilledButton, 'Diagnostic');
      await tester.ensureVisible(button);
      await tester.runAsync(() async {
        await tester.tap(button);
        final deadline = Stopwatch()..start();
        while (app.diagnosticExportRunning) {
          if (deadline.elapsed > const Duration(seconds: 10)) {
            throw StateError('The busy diagnostic did not complete.');
          }
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
      });
      await tester.pumpAndSettle();
      final copy = find.byKey(const ValueKey('diagnostic-copy'));
      expect(copy, findsOneWidget);
      expect(find.byKey(const ValueKey('diagnostic-send')), findsNothing);
      await tester.ensureVisible(copy);
      await tester.tap(copy);
      await tester.pumpAndSettle();
      expect(bridge.copied, contains('unreliable_clock'));
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  });

  test(
    'J06 verifies private mode after refusal, rotation and replacement',
    () async {
      final directory = await Directory.systemTemp.createTemp('fuzevpn-perms-');
      addTearDown(() => directory.delete(recursive: true));
      final file = File('${directory.path}/diagnostic.log');
      final previous = File('${file.path}.previous');
      final checks = <String>[];
      var refuse = true;
      Future<void> append(String line) => DiagnosticLog.appendToFile(
        file.path,
        line,
        private: true,
        restrictMode: (path, mode) async {
          checks.add('$path $mode');
          if (path == file.path && refuse) {
            throw const FileSystemException('simulated chmod refusal');
          }
        },
      );
      await expectLater(append('denied'), throwsA(isA<FileSystemException>()));
      expect(await file.length(), 0);
      checks.clear();
      refuse = false;
      await append('second');
      expect(checks, ['${file.parent.path} 700', '${file.path} 600']);
      expect(await file.readAsString(), contains('second'));
      await file.writeAsBytes(List.filled(1024 * 1024, 65));
      checks.clear();
      await append('rotated');
      expect(checks.where((c) => c == '${file.path} 600'), hasLength(2));
      expect(await previous.length(), 1024 * 1024);
      expect(await file.readAsString(), contains('rotated'));
      await file.delete();
      await file.writeAsString('replacement');
      refuse = true;
      await expectLater(append('fourth'), throwsA(isA<FileSystemException>()));
      expect(await file.readAsString(), 'replacement');
      refuse = false;
      checks.clear();
      await append('fifth');
      expect(checks, contains('${previous.path} 600'));
      expect(await file.readAsString(), contains('fifth'));
    },
  );
}
