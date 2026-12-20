// SPDX-License-Identifier: MPL-2.0
// The macOS adaptations of the shared Dart code, with the platform mode
// switched on: feature gates, channel names, wording, the update and
// diagnostic environments, the API loopback relay, the diagnostic log and
// the error codes of the network extension. Synthetic values only.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_theme.dart';
import 'package:fuzevpn_macos/brand_config.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_models.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

const _fixtureDirectory = 'test/fixtures/api-bootstrap';

SecurityContext _clientContext() =>
    SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificates('$_fixtureDirectory/certificate.pem');

Future<HttpServer> _server() => HttpServer.bindSecure(
  InternetAddress.loopbackIPv4,
  0,
  SecurityContext()
    ..useCertificateChain('$_fixtureDirectory/certificate.pem')
    ..usePrivateKey('$_fixtureDirectory/private-key.pem'),
);

/// Real sockets, in place of the test binding's HTTP client that answers
/// every request with 400.
class _RealHttp extends HttpOverrides {}

class _TrayWindow extends WindowBridge {
  final calls = <String>[];
  @override
  Future<void> show() async => calls.add('show');
  @override
  Future<void> setTrayAvailable(bool available) async =>
      calls.add('trayAvailable $available');
}

/// Records the methods called on [names] and answers each with [reply].
List<String> _recordChannels(
  List<String> names, {
  Object? Function(MethodCall call)? reply,
}) {
  final calls = <String>[];
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  for (final name in names) {
    final channel = MethodChannel(name);
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add('$name.${call.method}');
      return reply?.call(call);
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }
  return calls;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('feature gates', () {
    test('macOS turns off the Windows-only features', () {
      withHostPlatform(HostPlatform.macos);
      expect(PlatformFeatures.isMacOS, isTrue);
      expect(PlatformFeatures.systemName, 'macOS');
      expect(PlatformFeatures.desktopShell, isTrue);
      expect(PlatformFeatures.inAppUpdates, isFalse);
      expect(PlatformFeatures.diagnosticReports, isFalse);
      expect(PlatformFeatures.portableDistribution, isFalse);
      expect(PlatformFeatures.administratorRelease, isFalse);
      expect(PlatformFeatures.sessionEndCleanup, isFalse);
      expect(PlatformFeatures.nativeTlsTrustRecovery, isFalse);
      expect(PlatformFeatures.networkExtension, isTrue);
      expect(PlatformFeatures.trayClickOpensMenu, isTrue);
      expect(PlatformFeatures.trayVisibilitySetting, isTrue);
      expect(PlatformFeatures.routeBasedLeakProtection, isTrue);
      expect(PlatformFeatures.commandShortcuts, isTrue);
      expect(PlatformFeatures.nativeApiResolver, isTrue);
      expect(PlatformFeatures.systemVpnControls, isTrue);
      expect(PlatformFeatures.apiUnderKillSwitch, isTrue);
    });

    test('Windows keeps every Windows feature', () {
      withHostPlatform(HostPlatform.windows);
      expect(PlatformFeatures.systemName, 'Windows');
      expect(PlatformFeatures.inAppUpdates, isTrue);
      expect(PlatformFeatures.diagnosticReports, isTrue);
      expect(PlatformFeatures.portableDistribution, isTrue);
      expect(PlatformFeatures.administratorRelease, isTrue);
      expect(PlatformFeatures.sessionEndCleanup, isTrue);
      expect(PlatformFeatures.nativeTlsTrustRecovery, isTrue);
      expect(PlatformFeatures.networkExtension, isFalse);
      expect(PlatformFeatures.trayClickOpensMenu, isFalse);
      expect(PlatformFeatures.trayVisibilitySetting, isFalse);
      expect(PlatformFeatures.routeBasedLeakProtection, isFalse);
      expect(PlatformFeatures.commandShortcuts, isFalse);
      expect(PlatformFeatures.systemVpnControls, isFalse);
      expect(PlatformFeatures.apiUnderKillSwitch, isFalse);
    });
  });

  group('channels', () {
    test('the bridges use the unprefixed macOS channel names', () async {
      withHostPlatform(HostPlatform.macos);
      expect(
        PlatformFeatures.nativeChannel('wireguard'),
        'com.fuzevpn/wireguard',
      );
      final calls = _recordChannels(
        [
          'com.fuzevpn/wireguard',
          'com.fuzevpn/openvpn',
          'com.fuzevpn/secure_store',
          'com.fuzevpn/diagnostics',
          'com.fuzevpn/windows_wireguard',
          'com.fuzevpn/windows_openvpn',
          'com.fuzevpn/windows_secure_store',
          'com.fuzevpn/windows_diagnostics',
        ],
        reply: (call) => switch (call.method) {
          'isConnected' => false,
          'collectSnapshot' => <String, Object?>{},
          _ => null,
        },
      );
      await WireGuardBridge().isConnected();
      await OpenVpnBridge().isConnected();
      await SecureStore().windowsNotifications();
      try {
        await DiagnosticsBridge().collectSnapshot();
      } on Object {
        // Only the channel it reached matters here.
      }
      expect(calls, [
        'com.fuzevpn/wireguard.isConnected',
        'com.fuzevpn/openvpn.isConnected',
        'com.fuzevpn/secure_store.read',
        'com.fuzevpn/diagnostics.collectSnapshot',
      ]);
    });

    test('Windows keeps its com.fuzevpn/windows_* names', () async {
      withHostPlatform(HostPlatform.windows);
      final calls = _recordChannels([
        'com.fuzevpn/wireguard',
        'com.fuzevpn/windows_wireguard',
      ], reply: (_) => false);
      await WireGuardBridge().isConnected();
      expect(calls, ['com.fuzevpn/windows_wireguard.isConnected']);
    });

    test('no administrator release is ever requested on macOS', () async {
      withHostPlatform(HostPlatform.macos);
      final calls = _recordChannels([
        'fuzevpn/window',
        'com.fuzevpn/wireguard',
      ]);
      final outcome = await const RuntimeReleaseBridge()
          .releaseRuntimeAsAdministrator();
      expect(outcome.status, RuntimeReleaseStatus.unsupported);
      expect(calls, isEmpty);
    });

    test('the session-end cleanup is never registered on macOS', () async {
      withHostPlatform(HostPlatform.macos);
      var cleanups = 0;
      const window = WindowBridge();
      window.setSessionEndingHandler(() async => cleanups++);
      addTearDown(() => window.setSessionEndingHandler(null));
      final answered = Completer<void>();
      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            'fuzevpn/window',
            const StandardMethodCodec().encodeMethodCall(
              const MethodCall('sessionEnding'),
            ),
            (_) => answered.complete(),
          );
      await answered.future;
      expect(cleanups, 0);
    });

    test(
      'the network extension is removed through the window channel',
      () async {
        withHostPlatform(HostPlatform.macos);
        final calls = _recordChannels(['fuzevpn/window']);
        expect(
          await const WindowBridge().uninstallNetworkExtension(),
          NetworkExtensionUninstallStatus.uninstalled,
        );
        expect(calls, ['fuzevpn/window.uninstallNetworkExtension']);

        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          const MethodChannel('fuzevpn/window'),
          (call) async => throw PlatformException(code: 'extension_busy'),
        );
        expect(
          await const WindowBridge().uninstallNetworkExtension(),
          NetworkExtensionUninstallStatus.failed,
        );

        withHostPlatform(HostPlatform.windows);
        expect(
          await const WindowBridge().uninstallNetworkExtension(),
          NetworkExtensionUninstallStatus.unsupported,
        );
      },
    );

    test('a new device is named after the system', () {
      withHostPlatform(HostPlatform.macos);
      expect(WindowBridge.fallbackDeviceName, 'FuzeVPN -- macOS');
      withHostPlatform(HostPlatform.windows);
      expect(WindowBridge.fallbackDeviceName, 'FuzeVPN -- Windows');
    });
  });

  group('updates', () {
    test('macOS knows its environment without asking the runner', () async {
      withHostPlatform(HostPlatform.macos);
      final calls = _recordChannels(['fuzevpn/update']);
      final environment = await const WindowsUpdateBridge().getEnvironment();
      expect(calls, isEmpty);
      expect(environment.installationMode, WindowsInstallationMode.installed);
      expect(
        environment.version,
        WindowsUpdateVersion.parse(BrandConfig.appVersion),
      );
      expect(environment.arch, anyOf('arm64', 'x64'));
    });

    test('the releases page and the browser client have defaults', () {
      expect(BrandConfig.macOSReleases.scheme, 'https');
      expect(BrandConfig.desktopBrowserClientId, 'fuzevpn-windows');
      expect(
        () => WindowsUpdateVersion.parse(BrandConfig.appVersion),
        returnsNormally,
        reason: 'FUZEVPN_VERSION must be a dotted version',
      );
    });
  });

  group('wording', () {
    test('Windows becomes macOS at rendering, in every language', () {
      withHostPlatform(HostPlatform.macos);
      expect(
        AppStrings.forLanguage(AppLanguage.french)
            .text('Code Windows : {code}'),
        'Code macOS : {code}',
      );
      expect(
        AppStrings.forLanguage(AppLanguage.english)
            .text('Code Windows : {code}'),
        'macOS code: {code}',
      );
      expect(
        AppStrings.forLanguage(AppLanguage.french)
            .text('Notifications Windows'),
        'Notifications macOS',
      );
    });

    test('"this PC" names the Mac only where the source says "ce PC"', () {
      withHostPlatform(HostPlatform.macos);
      const key =
          'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.';
      expect(
        AppStrings.forLanguage(AppLanguage.french).text(key),
        contains('sur ce Mac est illisible'),
      );
      final english = AppStrings.forLanguage(AppLanguage.english).text(key);
      expect(english, contains('this Mac'));
      expect(english, isNot(contains('PC')));
      expect(
        PlatformFeatures.adaptWording('PCs and PC-like', source: 'ce PC'),
        'Macs and Mac-like',
      );
      expect(
        PlatformFeatures.adaptWording('PCI and PC', source: 'other'),
        'PCI and PC',
      );
    });

    test('Windows mode renders the catalogues unchanged', () {
      withHostPlatform(HostPlatform.windows);
      expect(
        AppStrings.forLanguage(AppLanguage.french)
            .text('Code Windows : {code}'),
        'Code Windows : {code}',
      );
    });

    test('the theme falls back to fonts shipped with macOS', () {
      withHostPlatform(HostPlatform.macos);
      List<String> fallback(Locale locale) =>
          AppTheme.light(locale: locale)
              .textTheme
              .bodyMedium!
              .fontFamilyFallback!;
      for (final (locale, face) in [
        (const Locale('ja'), 'Hiragino Sans'),
        (const Locale('ko'), 'Apple SD Gothic Neo'),
        (
          const Locale.fromSubtags(languageCode: 'zh', scriptCode: 'Hans'),
          'PingFang SC',
        ),
        (
          const Locale.fromSubtags(languageCode: 'zh', scriptCode: 'Hant'),
          'PingFang TC',
        ),
        (const Locale('hi'), 'Kohinoor Devanagari'),
        (const Locale('th'), 'Thonburi'),
        (const Locale('ar'), 'Geeza Pro'),
      ]) {
        final faces = fallback(locale);
        expect(faces.first, '.AppleSystemUIFont', reason: '$locale');
        expect(faces, contains(face), reason: '$locale');
        expect(faces, isNot(contains('Segoe UI')), reason: '$locale');
      }
      withHostPlatform(HostPlatform.windows);
      expect(fallback(const Locale('ja')).first, 'Segoe UI');
    });
  });

  group('network extension errors', () {
    const messages = {
      'extension_approval_required': 'Autorisez l’extension réseau FuzeVPN dans Réglages Système > Général > Ouverture et extensions, puis réessayez.',
      'extension_install_failed': 'L’installation de l’extension réseau FuzeVPN a échoué. Réinstallez FuzeVPN puis réessayez.',
      'application_location_required':
          'Déplacez FuzeVPN dans le dossier Applications, puis rouvrez-le.',
      'vpn_permission_denied': 'Autorisez FuzeVPN à ajouter une configuration VPN lorsque macOS le demande, puis réessayez.',
    };

    test('each code has its own message on both protocols', () {
      for (final entry in messages.entries) {
        expect(wireGuardPlatformErrorMessage(entry.key), entry.value);
        expect(openVpnPlatformErrorMessage(entry.key), entry.value);
      }
    });

    test('reports keep the version-1 categories', () {
      for (final code in messages.keys) {
        expect(diagnosticCodes, isNot(contains(code)));
      }
      expect(
        diagnosticCode('extension_approval_required'),
        'installation_required',
      );
      expect(
        diagnosticCode('extension_install_failed'),
        'installation_required',
      );
      expect(
        diagnosticCode('application_location_required'),
        'installation_required',
      );
      expect(diagnosticCode('vpn_permission_denied'), 'permission_denied');
    });

    test('the local trace records the reportable category', () async {
      final first = DiagnosticLog.recentLines.length;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'connect',
        error: PlatformException(code: 'vpn_permission_denied'),
      );
      final line = DiagnosticLog.recentLines.skip(first).single;
      expect(line, contains('code=permission_denied'));
      expect(line, isNot(contains('native_operation_failed')));
    });
  });

  group('API relay of the network extension', () {
    setUp(() {
      final previous = HttpOverrides.current;
      HttpOverrides.global = _RealHttp();
      addTearDown(() => HttpOverrides.global = previous);
    });

    test('a loopback relay carries its port; TLS keeps the API host', () async {
      withHostPlatform(HostPlatform.macos);
      final server = await _server();
      addTearDown(() => server.close(force: true));
      final hosts = <String>[];
      server.listen((request) async {
        hosts.add(request.headers.value(HttpHeaders.hostHeader)!);
        request.response.persistentConnection = false;
        request.response.write(
          '{"user_id":"test","email":"test@example.invalid"}',
        );
        await request.response.close();
      });
      final api = ApiClient(
        // The API's own port is 443: only the relay knows the loopback port.
        baseUri: Uri.parse('https://api-bootstrap.invalid'),
        resolveApiAddresses: () async => ['127.0.0.1:${server.port}'],
        securityContext: _clientContext(),
      );
      addTearDown(api.close);
      expect((await api.me('synthetic')).userId, 'test');
      expect(hosts, ['api-bootstrap.invalid']);
    });

    for (final value in [
      '127.0.0.1:0',
      '127.0.0.1:65536',
      '127.0.0.1:',
      '127.0.0.1:44x',
      '127.0.0.1:+443',
      '10.0.0.1:443',
      '[::1]:443',
      'localhost:443',
    ]) {
      test('rejects $value', () async {
        final api = ApiClient(
          baseUri: Uri.parse('https://api-bootstrap.invalid'),
          resolveApiAddresses: () async => [value],
          securityContext: _clientContext(),
          requestTimeout: const Duration(seconds: 2),
        );
        addTearDown(api.close);
        await expectLater(
          api.me('synthetic'),
          throwsA(
            isA<ApiException>().having(
              (error) => error.localErrorCode,
              'local code',
              'api_resolver_invalid_response',
            ),
          ),
        );
      });
    }
  });

  group('diagnostic log', () {
    test('macOS keeps the log in ~/Library/Logs/FuzeVPN', () {
      withHostPlatform(HostPlatform.macos);
      final path = DiagnosticLog.filePath;
      final home = Platform.environment['HOME'];
      if (home == null || !home.startsWith('/')) {
        expect(path, isNull);
      } else {
        expect(path, endsWith('/Library/Logs/FuzeVPN/diagnostic.log'));
        expect(path, startsWith(home));
      }
    });

    test('macOS writes plain LF lines', () async {
      withHostPlatform(HostPlatform.macos);
      final directory = await Directory.systemTemp.createTemp('fuzevpn-log');
      addTearDown(() => directory.delete(recursive: true));
      final path = '${directory.path}/diagnostic.log';
      await DiagnosticLog.appendToFile(path, 'first');
      await DiagnosticLog.appendToFile(path, 'second');
      expect(utf8.decode(await File(path).readAsBytes()), 'first\nsecond\n');
    });

    test('the log directory and files are private to the account', () async {
      withHostPlatform(HostPlatform.macos);
      final directory = await Directory.systemTemp.createTemp('fuzevpn-log');
      addTearDown(() => directory.delete(recursive: true));
      final path = '${directory.path}/Logs/diagnostic.log';
      await DiagnosticLog.appendToFile(path, 'line', private: true);
      final folder = await FileStat.stat('${directory.path}/Logs');
      final file = await FileStat.stat(path);
      expect(folder.mode & 0x1ff, 0x1c0, reason: 'directory 0700');
      expect(file.mode & 0x1ff, 0x180, reason: 'file 0600');
    }, skip: Platform.isWindows ? 'POSIX permissions only' : false);
  });

  group('diagnostics', () {
    test('a missing service fragment is absent on macOS, not rejected', () {
      Map<String, Object?> observation() => {
        'schema_version': 1,
        'environment': {
          'installation_mode': 'installed',
          'binary_version': '1.4.7',
          'service_executable_present': true,
          'tunnel_executable_present': true,
        },
        'runtime': {'presence': 'absent', 'detection_failed': false},
        'native_log': {
          'status': 'absent',
          'truncated': false,
          'discarded_lines': 0,
          'events': <Object?>[],
        },
      };
      withHostPlatform(HostPlatform.macos);
      final macOS = DiagnosticSupport.nativeObservation(observation());
      expect((macOS['collection']! as Map)['status'], 'ok');
      expect(macOS.containsKey('service'), isFalse);
      withHostPlatform(HostPlatform.windows);
      final windows = DiagnosticSupport.nativeObservation(observation());
      expect((windows['collection']! as Map)['status'], 'rejected');
    });
  });

  group('menu bar extra', () {
    late List<MethodCall> trayCalls;

    setUp(() {
      trayCalls = [];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(const MethodChannel('tray_manager'), (
        call,
      ) async {
        trayCalls.add(call);
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          const MethodChannel('tray_manager'),
          null,
        ),
      );
    });

    test('macOS shows the template icon; a click opens the menu', () async {
      withHostPlatform(HostPlatform.macos);
      final app = fixtures.makeController()..isInitialized = true;
      addTearDown(app.dispose);
      final window = _TrayWindow();
      final controller = TrayController(app, window: window);
      addTearDown(controller.dispose);
      await controller.initialize();
      final icon = trayCalls.firstWhere((call) => call.method == 'setIcon');
      final arguments = icon.arguments as Map;
      expect(
        (arguments['iconPath'] as String).replaceAll(r'\', '/'),
        endsWith(TrayController.macOSIconAsset),
      );
      expect(arguments['isTemplate'], isTrue);
      expect(window.calls, contains('trayAvailable true'));

      trayCalls.clear();
      controller.onTrayIconMouseDown();
      await Future<void>.delayed(Duration.zero);
      expect(trayCalls.map((call) => call.method), ['popUpContextMenu']);
      expect(window.calls, isNot(contains('show')));
    });

    test('a hidden menu bar icon is never created', () async {
      withHostPlatform(HostPlatform.macos);
      final app = fixtures.makeController()..isInitialized = true;
      addTearDown(app.dispose);
      await app.setMenuBarIconVisible(false);
      final window = _TrayWindow();
      final controller = TrayController(app, window: window);
      addTearDown(controller.dispose);
      await controller.initialize();
      expect(trayCalls.where((call) => call.method == 'setIcon'), isEmpty);
      expect(window.calls, ['trayAvailable false']);
    });

    test('hiding the icon removes it; showing it again restores it', () async {
      withHostPlatform(HostPlatform.macos);
      final app = fixtures.makeController()..isInitialized = true;
      addTearDown(app.dispose);
      final window = _TrayWindow();
      final controller = TrayController(app, window: window);
      addTearDown(controller.dispose);
      await controller.initialize();
      trayCalls.clear();
      window.calls.clear();
      await app.setMenuBarIconVisible(false);
      await pumpEventQueue();
      expect(trayCalls.map((call) => call.method), contains('destroy'));
      expect(window.calls, ['trayAvailable false']);
      trayCalls.clear();
      window.calls.clear();
      await app.setMenuBarIconVisible(true);
      await pumpEventQueue();
      expect(trayCalls.map((call) => call.method), contains('setIcon'));
      expect(window.calls, ['trayAvailable true']);
    });
  });
}
