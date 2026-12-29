// SPDX-License-Identifier: MPL-2.0
// The local diagnostic of macOS: nothing can be sent, the document names its
// host, belongs to one account, keeps the exact words of the local trace and
// is copied on this Mac only.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/brand_config.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Bridge extends DiagnosticsBridge {
  /// The last answer of the runner, as received on its channel.
  Map<String, Object?> observation = {
    'schema_version': 1,
    'environment': {'installation_mode': 'installed'},
    'runtime': {'presence': 'absent', 'detection_failed': false},
    'native_log': {
      'status': 'ok',
      'truncated': false,
      'discarded_lines': 0,
      'events': <Object?>[],
    },
  };

  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {'presence': 'absent'},
    'checks': [
      {'id': 'service_availability', 'result': 'unknown'},
    ],
  };

  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async =>
      DiagnosticSupport.nativeObservation(observation);
}

class _App extends AppController {
  _App({DateTime Function()? now, this.busy = false, _Bridge? bridge})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        window: fixtures.ProbeWindow(),
        diagnosticsBridge: bridge ?? _Bridge(),
        now: now ?? () => DateTime.utc(2026, 12, 23, 10),
      );
  final bool busy;
  @override
  bool get isConnectionBusy => busy || super.isConnectionBusy;
}

final _failure = DiagnosticError(
  code: 'network_protection_failed',
  domain: 'tunnel',
  operation: 'connect',
  stage: 'tunnel_start',
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  _App app({bool busy = false, bool signedIn = true, _Bridge? bridge}) {
    final result = _App(busy: busy, bridge: bridge);
    if (signedIn) result.profile = fixtures.account;
    addTearDown(result.dispose);
    return result;
  }

  desktopPlatforms(() {
    test('a report names its host and refuses the other one', () {
      final report = FrozenDiagnosticReport.create(
        appVersion: '1.2.3',
        createdAt: DateTime.utc(2026, 12, 23),
        manual: true,
        full: true,
        state: 'unknown',
      );
      final macOS = PlatformFeatures.isMacOS;
      expect(report.json['platform'], macOS ? 'macos' : 'windows');
      expect(
        () => validateDiagnosticReport({
          ...report.json,
          'platform': macOS ? 'windows' : 'macos',
        }),
        throwsFormatException,
      );
    });

    test('an old error no longer explains a new report', () {
      var now = DateTime.utc(2026, 12, 23, 10);
      final diagnostics = DiagnosticsController(now: () => now);
      addTearDown(diagnostics.dispose);
      Object? error() => diagnostics.prepareManualReport()!.json['error'];
      diagnostics.recordTerminalError(_failure);
      now = now.add(const Duration(minutes: 59));
      expect(error(), containsPair('code', 'network_protection_failed'));
      now = now.add(const Duration(minutes: 2));
      expect(error(), isNull);
      diagnostics.recordTerminalError(_failure);
      expect(error(), isNotNull);
      // A clock set back leaves the age unknown.
      now = now.subtract(const Duration(days: 1));
      expect(error(), isNull);
    });
  });

  group('macOS', () {
    setUp(() async {
      withHostPlatform(HostPlatform.macos);
      // A fresh file for each report, independent of previous tests here.
      await DiagnosticLog.flush();
      final directory = await Directory.systemTemp.createTemp('fuzevpn-log-');
      final previous = DiagnosticLog.debugFilePathOverride;
      DiagnosticLog.debugFilePathOverride =
          '${directory.path}${Platform.pathSeparator}diagnostic.log';
      addTearDown(() async {
        try {
          await DiagnosticLog.flush();
        } finally {
          DiagnosticLog.debugFilePathOverride = previous;
          await directory.delete(recursive: true);
        }
      });
    });

    for (final busy in [false, true]) {
      test('the document says macOS (${busy ? 'busy' : 'idle'})', () async {
        final controller = app(busy: busy);
        await controller.runCompleteDiagnostic();
        final json = controller.preparedDiagnosticReport!.json;
        expect(json['platform'], 'macos');
        expect(json['app_version'], BrandConfig.appVersion);
        expect(json['environment'], containsPair('os_family', 'macos'));
        expect(
          ((json['windows'] as Map)['support'] as Map)['collection'],
          containsPair('report', busy ? 'busy' : 'ok'),
        );
      });
    }

    for (final signedIn in [false, true]) {
      test(
        'nothing offers to send it (${signedIn ? 'signed in' : 'signed out'})',
        () async {
          final controller = app(signedIn: signedIn);
          await controller.runCompleteDiagnostic();
          expect(controller.preparedDiagnosticReport, isNotNull);
          expect(
            controller.diagnosticMessage,
            'Diagnostic terminé. Consultez les résultats ci-dessous.',
          );
          expect(controller.hasUnsentCompleteDiagnostic, isFalse);
          expect(controller.canSendCompleteDiagnostic, isFalse);
          controller.diagnostics.lastFailure = const DiagnosticsFailure(
            'diagnostic_preparation_failed',
          );
          expect(controller.diagnosticDeliveryError, isNot(contains('envoyé')));
          expect(
            controller.diagnosticDeliveryCode,
            'diagnostic_preparation_failed',
          );
        },
      );
    }

    test('it keeps the exact code, step and error number of macOS', () async {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: PlatformException(
          code: 'vpn_permission_denied',
          message: 'private message',
          details: {'stage': 'vpn_configuration', 'os_error': 5},
        ),
      );
      await DiagnosticLog.recordFailure(
        area: 'app',
        event: 'uncaught_error',
        stage: 'flutter_framework',
        error: StateError('private message'),
      );
      final controller = app();
      await controller.runCompleteDiagnostic();
      final json = controller.preparedDiagnosticReport!.json;
      final support = (json['windows'] as Map)['support'] as Map;
      expect(
        (support['collection'] as Map)['application_log'],
        allOf(
          containsPair('status', isNot('rejected')),
          containsPair('discarded_lines', 0),
        ),
      );
      expect(
        support['timeline'],
        containsAll([
          allOf(
            containsPair('code', 'vpn_permission_denied'),
            containsPair('stage', 'vpn_configuration'),
            containsPair('os_error', 5),
          ),
          allOf(
            containsPair('area', 'app'),
            containsPair('event', 'uncaught_error'),
          ),
        ]),
      );
      expect(controller.diagnosticLocalExport, isNot(contains('private')));
    });

    /// `support` of the document made from the [changes] of an observation.
    Future<Map<Object?, Object?>> support(Map<String, Object?> changes) async {
      final bridge = _Bridge();
      bridge.observation = {...bridge.observation, ...changes};
      final controller = app(bridge: bridge);
      await controller.runCompleteDiagnostic();
      expect(controller.diagnosticLocalExport, isNot(contains('private')));
      return (controller.preparedDiagnosticReport!.json['windows']
              as Map)['support']
          as Map;
    }

    test(
      'it keeps the code of a failure the application did not see',
      () async {
        const time = '2026-12-23T09:00:00.000Z';
        final failure = {
          'timestamp': time,
          'area': 'wireguard',
          'event': 'native_error',
          'code': 'wireguard_ipv4_unavailable',
        };
        final restore = {
          'timestamp': time,
          'area': 'wireguard',
          'event': 'connectAmneziaWg_failed',
        };
        final document = await support({
          'native_log': {
            'status': 'ok',
            'truncated': true,
            'discarded_lines': 0,
            'events': [failure, restore],
          },
        });
        expect(
          document['timeline'],
          containsAll([
            {'source': 'native', ...failure},
            {'source': 'native', ...restore},
          ]),
        );
        expect((document['collection'] as Map)['native_log'], {
          'status': 'ok',
          // The extension had dropped older lines.
          'truncated': true,
          'discarded_lines': 0,
        });
      },
    );

    group('it says why the network extension cannot connect', () {
      final activator = File('macos/Runner/VPN/SystemExtensionActivator.swift')
          .readAsStringSync();
      final start = activator.indexOf('enum State: String {');
      final states = {
        for (final match in RegExp(
          r'case (\w+)(?: = "(\w+)")?',
        ).allMatches(activator.substring(start, activator.indexOf('}', start))))
          match[2] ?? match[1]!,
      };
      final codes = {
        for (final match in RegExp(
          r'"((?:extension|application)_\w+)"',
        ).allMatches(activator))
          match[1]!,
      };

      test('the runner uses the words that Dart knows', () {
        expect(states, hasLength(6));
        expect(states, containsAll(['awaiting_approval', 'reboot_required']));
        expect(
          codes,
          {...macOSExtensionTraceCodes}..remove('vpn_permission_denied'),
        );
      });

      for (final state in states) {
        test('$state, without any connection', () async {
          for (final code in [null, ...codes]) {
            final report = {
              'state': state,
              'last_error': ?code,
              'removed': false,
              'configured': false,
              'on_demand': false,
              'stopped_outside_app': false,
            };
            final document = await support({'network_extension': report});
            expect(document['network_extension'], report);
            expect(
              (document['collection'] as Map)['native'],
              containsPair('status', 'ok'),
            );
          }
        });
      }

      test('no other word enters, and Windows knows none of them', () async {
        for (final report in [
          {'state': 'private'},
          {'state': 'failed', 'last_error': 'private'},
          {'state': 'failed', 'path': '/Users/private'},
        ]) {
          final document = await support({'network_extension': report});
          expect(document.containsKey('network_extension'), isFalse);
          expect(
            (document['collection'] as Map)['native'],
            containsPair('status', 'rejected'),
          );
        }
        final document = await support({
          'network_extension': {'state': 'activated'},
        });
        withHostPlatform(HostPlatform.windows);
        expect(
          () => DiagnosticSupport.validate(document),
          throwsFormatException,
        );
        expect(
          DiagnosticSupport.nativeObservation({
            ..._Bridge().observation,
            'network_extension': {'state': 'activated'},
          }).containsKey('network_extension'),
          isFalse,
        );
      });
    });

    test('a sign-out forgets the errors and events of the account', () async {
      final controller = app();
      controller.diagnostics.recordTerminalError(_failure);
      await controller.runCompleteDiagnostic();
      expect(controller.preparedDiagnosticReport!.json['error'], isNotNull);
      await controller.signOut();
      expect(controller.diagnostics.preparedReport, isNull);
      final next = controller.diagnostics.prepareManualReport()!.json;
      expect(next['error'], isNull);
      expect(next['events'], isNull);
    });

    test('another account inherits nothing, the same one keeps its own', () {
      final diagnostics = DiagnosticsController();
      addTearDown(diagnostics.dispose);
      Object? error() => diagnostics.prepareManualReport()!.json['error'];
      // What precedes the first sign-in belongs to nobody else.
      diagnostics.recordTerminalError(_failure);
      diagnostics.followLocalAccount('a');
      expect(error(), isNotNull);
      diagnostics.followLocalAccount('a');
      expect(error(), isNotNull);
      diagnostics.followLocalAccount(null);
      expect(error(), isNull);
      // The end of the session of A may still fail.
      diagnostics.recordTerminalError(_failure);
      diagnostics.followLocalAccount('b');
      expect(error(), isNull);
    });

    test('nor from an account that left before it was known', () {
      final diagnostics = DiagnosticsController();
      addTearDown(diagnostics.dispose);
      Object? error() => diagnostics.prepareManualReport()!.json['error'];
      diagnostics.recordTerminalError(_failure);
      diagnostics.followLocalAccount(null);
      expect(error(), isNull);
      diagnostics.recordTerminalError(_failure);
      diagnostics.followLocalAccount('b');
      expect(error(), isNull);
      diagnostics.recordTerminalError(_failure);
      diagnostics.followLocalAccount('b');
      expect(error(), isNotNull);
    });
  });

  group('copy', () {
    const text = '{"schema_version": 1}';

    test('macOS keeps it on this Mac', () async {
      withHostPlatform(HostPlatform.macos);
      final calls = <MethodCall>[];
      const channel = MethodChannel('com.fuzevpn/diagnostics');
      messenger
        ..setMockMethodCallHandler(channel, (call) async {
          calls.add(call);
          return null;
        })
        ..setMockMethodCallHandler(SystemChannels.platform, (call) async {
          fail('the general clipboard is shared: ${call.method}');
        });
      addTearDown(() {
        messenger
          ..setMockMethodCallHandler(channel, null)
          ..setMockMethodCallHandler(SystemChannels.platform, null);
      });
      await DiagnosticsBridge().copyDiagnostic(text);
      expect(calls.single.method, 'copyDiagnostic');
      expect(calls.single.arguments, text);
    });

    test('Windows uses its clipboard', () async {
      withHostPlatform(HostPlatform.windows);
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        calls.add(call);
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      await DiagnosticsBridge().copyDiagnostic(text);
      expect(calls.single.method, 'Clipboard.setData');
      expect(calls.single.arguments, containsPair('text', text));
    });
  });

  test('the application asks for no access to files it never opens', () {
    final sources = Directory('macos/Runner')
        .listSync(recursive: true)
        .whereType<File>();
    final panels = sources
        .where((file) => file.path.endsWith('.swift'))
        .where(
          (file) =>
              RegExp(r'NS(?:Save|Open)Panel').hasMatch(file.readAsStringSync()),
        );
    expect(panels, isEmpty, reason: 'a panel needs the entitlement below');
    final entitlements = sources
        .where((file) => file.path.endsWith('.entitlements'))
        .toList();
    expect(entitlements, hasLength(4));
    for (final file in entitlements) {
      expect(
        file.readAsStringSync(),
        isNot(contains('com.apple.security.files.')),
        reason: file.path,
      );
    }
  });
}
