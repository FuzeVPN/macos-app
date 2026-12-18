// SPDX-License-Identifier: MPL-2.0
// Audit 1.3.1, interface group: API proxy handling, global error logging,
// session end in a portable copy, full-tunnel AllowedIPs, server
// authorization diagnostics, administrator release and the session-end
// native handshake. Synthetic values only; no network or Windows changes.
import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/main.dart';

class _ProxyCapturingClient implements HttpClient {
  String Function(Uri url)? capturedFindProxy;
  @override
  set findProxy(String Function(Uri url)? value) => capturedFindProxy = value;
  @override
  set connectionTimeout(Duration? value) {}
  @override
  set connectionFactory(
    Future<ConnectionTask<Socket>> Function(
      Uri url,
      String? proxyHost,
      int? proxyPort,
    )?
    value,
  ) {}
  @override
  void close({bool force = false}) {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Updates extends WindowsUpdateController {
  _Updates({required this.installed});
  final bool installed;
  @override
  bool get canUseInstaller => installed;
}

class _SessionEndController extends AppController {
  _SessionEndController({required bool installed, required this.engaged})
    : super(updates: _Updates(installed: installed));
  final bool engaged;
  int stops = 0;
  @override
  bool get requiresExplicitDisconnect => engaged;
  @override
  Future<void> disconnectVpn() async => stops++;
}

class _Window extends WindowBridge {
  final calls = <String>[];
  @override
  Future<void> beginSessionEndCleanup(String reason) async =>
      calls.add('begin:$reason');
  @override
  Future<void> endSessionEndCleanup() async => calls.add('end');
}

Map<String, dynamic> _wireGuard({Object? allowedIps}) => {
  'device_id': 'device-123',
  'address': '10.10.0.2/24',
  'dns': ['10.10.0.1'],
  'server_public_key': 'public-key',
  'endpoint': '198.51.100.10:51820',
  'allowed_ips': allowedIps ?? ['0.0.0.0/0'],
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'the pinned API ignores proxy variables instead of becoming unreachable',
    () {
      final client = _ProxyCapturingClient();
      ApiClient(
        client: client,
        resolveApiAddresses: () async => ['127.0.0.1'],
      ).close();
      final findProxy = client.capturedFindProxy;
      expect(findProxy, isNotNull);
      // Whatever HTTPS_PROXY says, the API is reached directly through the
      // native resolver and the pinned connection factory.
      expect(findProxy!(Uri.parse(ApiClient.baseUrl)), 'DIRECT');
    },
  );

  test('uncaught errors are logged by category and the app keeps running', () {
    final previousFlutter = FlutterError.onError;
    final previousPlatform = PlatformDispatcher.instance.onError;
    addTearDown(() {
      FlutterError.onError = previousFlutter;
      PlatformDispatcher.instance.onError = previousPlatform;
    });
    installGlobalErrorHandlers();
    final first = DiagnosticLog.recentLines.length;
    FlutterError.onError!(
      FlutterErrorDetails(
        exception: const FormatException('secret-value-1'),
        silent: true,
      ),
    );
    final handled = PlatformDispatcher.instance.onError!(
      StateError('secret-value-2'),
      StackTrace.empty,
    );
    expect(handled, isTrue);
    final lines = DiagnosticLog.recentLines.skip(first).join('\n');
    expect(lines, contains('event=uncaught_error'));
    expect(lines, contains('stage=flutter_framework'));
    expect(lines, contains('stage=platform_dispatcher'));
    expect(lines, isNot(contains('secret-value')));
  });

  group('the end of the Windows session', () {
    test('a portable copy stops the VPN under a block reason', () async {
      final controller = _SessionEndController(installed: false, engaged: true);
      addTearDown(controller.dispose);
      final window = _Window();
      await cleanUpForSessionEnd(controller, window: window);
      await pumpEventQueue();
      expect(controller.stops, 1);
      expect(window.calls.first, startsWith('begin:'));
      expect(window.calls.first, contains('FuzeVPN'));
      expect(window.calls.last, 'end');
    });

    test('an installed copy leaves the VPN to its service', () async {
      final controller = _SessionEndController(installed: true, engaged: true);
      addTearDown(controller.dispose);
      final window = _Window();
      await cleanUpForSessionEnd(controller, window: window);
      await pumpEventQueue();
      expect(controller.stops, 0);
      expect(window.calls, isEmpty);
    });

    test('nothing engaged needs no cleanup', () async {
      final controller = _SessionEndController(
        installed: false,
        engaged: false,
      );
      addTearDown(controller.dispose);
      final window = _Window();
      await cleanUpForSessionEnd(controller, window: window);
      expect(controller.stops, 0);
      expect(window.calls, isEmpty);
    });

    test('the native side is answered once the handler has decided', () async {
      final order = <String>[];
      const window = WindowBridge();
      window.setSessionEndingHandler(() async {
        order.add('handler');
      });
      addTearDown(() => window.setSessionEndingHandler(null));
      final reply = Completer<void>();
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            'fuzevpn/window',
            const StandardMethodCodec().encodeMethodCall(
              const MethodCall('sessionEnding'),
            ),
            (_) {
              order.add('answered');
              reply.complete();
            },
          );
      await reply.future;
      expect(order, ['handler', 'answered']);
    });
  });

  test('WireGuard AllowedIPs must be a full tunnel in every form', () {
    expect(DeviceConfiguration.fromJson(_wireGuard()).allowedIps, [
      '0.0.0.0/0',
    ]);
    expect(
      DeviceConfiguration.fromJson(
        _wireGuard(allowedIps: ['0.0.0.0/0', '::/0']),
      ).allowedIps,
      ['0.0.0.0/0'],
    );
    for (final partial in [
      <String>[],
      ['10.0.0.0/8'],
      ['0.0.0.0/1', '128.0.0.0/1'],
      ['::/0'],
      ['::/0', '0.0.0.0/0'],
      ['0.0.0.0/0', '10.0.0.0/8'],
    ]) {
      expect(
        () => DeviceConfiguration.fromJson(_wireGuard(allowedIps: partial)),
        throwsFormatException,
        reason: '$partial',
      );
    }
  });

  test('a server authorization refusal keeps its stage and reason', () {
    final first = DiagnosticLog.recentLines.length;
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'connect',
        error: PlatformException(
          code: 'invalid_configuration',
          details: {'stage': 'server_authorization', 'reason': 'hostile_dns'},
        ),
      ),
    );
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'connect',
        error: PlatformException(
          code: 'invalid_configuration',
          details: {'stage': 'server_authorization', 'reason': 'free text'},
        ),
      ),
    );
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'account',
        event: 'sign_in',
        error: PlatformException(code: 'tunnel_active'),
      ),
    );
    final lines = DiagnosticLog.recentLines.skip(first).toList();
    expect(lines[0], contains('stage=server_authorization'));
    expect(lines[0], contains('reason=hostile_dns'));
    expect(lines[1], contains('stage=server_authorization'));
    expect(lines[1], isNot(contains('reason=')));
    expect(lines[2], contains('code=tunnel_active'));
  });

  test('a support report keeps tunnel_active within the version-1 codes', () {
    // The report catalogue is frozen: the refusal keeps its meaning (the
    // user must disconnect first) instead of becoming unknown_error, and is
    // never reported automatically as an incident.
    expect(diagnosticCode('tunnel_active'), 'login_requires_disconnect');
    expect(diagnosticCodes, isNot(contains('tunnel_active')));
  });

  group('administrator release of another account’s runtime', () {
    const windowChannel = MethodChannel('fuzevpn/window');
    const wireGuardChannel = MethodChannel('com.fuzevpn/windows_wireguard');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    tearDown(() {
      messenger.setMockMethodCallHandler(windowChannel, null);
      messenger.setMockMethodCallHandler(wireGuardChannel, null);
    });

    test('every service outcome is mapped', () async {
      for (final (status, expected) in [
        ('released', RuntimeReleaseStatus.released),
        ('cancelled', RuntimeReleaseStatus.cancelled),
        ('refused', RuntimeReleaseStatus.refused),
        ('unsupported', RuntimeReleaseStatus.unsupported),
        ('failed', RuntimeReleaseStatus.failed),
        ('unexpected', RuntimeReleaseStatus.failed),
      ]) {
        messenger.setMockMethodCallHandler(windowChannel, (call) async {
          expect(call.method, 'releaseRuntimeAsAdministrator');
          return {'status': status, 'win32_error': 170};
        });
        final outcome = await const RuntimeReleaseBridge()
            .releaseRuntimeAsAdministrator();
        expect(outcome.status, expected, reason: status);
        expect(outcome.windowsError, 170);
      }
    });

    test(
      'the window channel asks once; the WireGuard route is the fallback',
      () async {
        var windowCalls = 0;
        var wireGuardCalls = 0;
        messenger.setMockMethodCallHandler(windowChannel, (call) async {
          windowCalls++;
          return {'status': 'released', 'win32_error': 0};
        });
        messenger.setMockMethodCallHandler(wireGuardChannel, (call) async {
          wireGuardCalls++;
          return {'status': 'released', 'win32_error': 0};
        });
        await const RuntimeReleaseBridge().releaseRuntimeAsAdministrator();
        expect((windowCalls, wireGuardCalls), (1, 0));

        // A window channel without the route: the WireGuard channel answers.
        messenger.setMockMethodCallHandler(
          windowChannel,
          (call) async => throw MissingPluginException(),
        );
        final outcome = await const RuntimeReleaseBridge()
            .releaseRuntimeAsAdministrator();
        expect(outcome.status, RuntimeReleaseStatus.released);
        expect(wireGuardCalls, 1);
      },
    );

    test(
      'a refusal by the native side is a failure, never a release',
      () async {
        messenger.setMockMethodCallHandler(
          windowChannel,
          (call) async => throw PlatformException(
            code: 'operation_cancelled',
            details: {'win32_error': 1223},
          ),
        );
        final outcome = await const RuntimeReleaseBridge()
            .releaseRuntimeAsAdministrator();
        expect(outcome.status, RuntimeReleaseStatus.failed);
        expect(outcome.windowsError, 1223);
      },
    );

    test('an interface without the native route changes nothing', () async {
      final outcome = await const RuntimeReleaseBridge()
          .releaseRuntimeAsAdministrator();
      expect(outcome.status, RuntimeReleaseStatus.unsupported);
    });
  });
}
