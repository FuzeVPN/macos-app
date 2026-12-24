// SPDX-License-Identifier: MPL-2.0
// A connection that fails says what prevented it, with every protocol and
// whether or not its kill switch blocks the traffic.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _offline =
    'Impossible de joindre le service de connexion. Vérifiez votre connexion Internet puis réessayez.';

const _extensionSteps = {
  'extension_approval_required': extensionApprovalRequiredMessage,
  'extension_restart_required': extensionRestartRequiredMessage,
  'extension_install_failed': extensionInstallFailedMessage,
  'extension_blocked_by_policy': extensionBlockedByPolicyMessage,
  applicationLocationRequiredCode: applicationLocationRequiredMessage,
};

/// The runtime of [DeviceBridge], which can refuse to prepare or to connect.
class _Bridge extends DeviceBridge {
  _Bridge(super.server);

  String? prepareError;
  String? connectError;

  void _refuse(String? code) {
    if (code != null) throw PlatformException(code: code);
  }

  @override
  Future<void> prepareNetworkProtection() async {
    _refuse(prepareError);
    await super.prepareNetworkProtection();
  }

  @override
  Future<bool> reconnect() async {
    _refuse(prepareError);
    return super.reconnect();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    _refuse(connectError);
    await super.connect(configuration);
  }

  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    _refuse(connectError);
    await super.connectStealth(
      configuration,
      accountId: accountId,
      clientPublicKey: clientPublicKey,
      attempt: attempt,
    );
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    _refuse(connectError);
    await super.connectAmneziaWg(configuration, accountId: accountId);
  }
}

class _Lab extends DeviceLab {
  late final _bridge = _Bridge(server);

  @override
  _Bridge get bridge => _bridge;
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

Future<void> _run(WidgetTester tester, Future<void> command) async {
  var done = false;
  unawaited(command.whenComplete(() => done = true));
  for (var tick = 0; tick < 200 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(done, isTrue);
  await tester.pump(const Duration(milliseconds: 100));
}

/// One computer that was connected to [serverA] once, and is disconnected.
Future<_Lab> _enrolled(
  WidgetTester tester, {
  required String preference,
  bool killSwitch = true,
}) async {
  final lab = _Lab();
  lab.store
    ..preference = preference
    ..killSwitchSetting = killSwitch;
  final app = lab.open();
  await _run(tester, app.initialize());
  await _run(tester, app.selectLocation(serverA));
  await _run(tester, app.quickConnect());
  expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
  // The profile of the device is prepared in the background.
  await _elapse(tester, const Duration(seconds: 13));
  await _run(tester, app.disconnectVpn());
  expect(app.vpnStatus, VpnStatus.disconnected);
  return lab;
}

void main() {
  desktopPlatforms(() {
    for (final preference in ['auto', 'wireguard', 'stealth']) {
      for (final (code, cause) in [
        ('endpoint_resolution_failed', 'nom du serveur WireGuard'),
        ('wireguard_ipv4_unavailable', 'serveur ou DNS IPv4 indisponible'),
      ]) {
        testWidgets('a block keeps the cause of a stored activation that '
            'cannot connect ($preference, $code)', (tester) async {
          final lab = await _enrolled(tester, preference: preference);
          lab.bridge.connectError = code;
          await _run(tester, lab.app.quickConnect());
          expect(lab.app.vpnStatus, VpnStatus.blocked);
          expect(lab.app.errorMessage, contains(cause));
          expect(lab.bridge.protectionActive, isTrue);
          lab.close();
        });
      }
    }

    for (final preference in ['wireguard', 'stealth', 'amneziawg']) {
      testWidgets('$preference names a failure that has nothing to do with '
          'the network', (tester) async {
        final code = PlatformFeatures.networkExtension
            ? 'extension_approval_required'
            : 'installation_required';
        final lab = await _enrolled(
          tester,
          preference: preference,
          killSwitch: false,
        );
        lab.bridge.connectError = code;
        await _run(tester, lab.app.quickConnect());
        expect(lab.app.vpnStatus, VpnStatus.error);
        expect(lab.app.errorMessage, sharedRuntimeErrorMessage(code));
        lab.close();
      });
    }

    for (final preference in ['wireguard', 'openvpn', 'amneziawg']) {
      for (final enrolled in [true, false]) {
        testWidgets('$preference offline says that the service cannot be '
            'reached (${enrolled ? 'known' : 'new'} device)', (tester) async {
          final lab = _Lab();
          // Nothing is prepared in the background.
          lab.bridge.stealthVersion = null;
          lab.openVpn.available = true;
          lab.store
            ..preference = 'wireguard'
            ..killSwitchSetting = false;
          if (enrolled) {
            final app = lab.open();
            await _run(tester, app.initialize());
            await _run(tester, app.quickConnect());
            expect(app.vpnStatus, VpnStatus.connected);
            await _run(tester, app.disconnectVpn());
          }
          lab.store.preference = preference;
          final app = lab.open();
          await _run(tester, app.initialize());
          await _elapse(tester, const Duration(seconds: 1));
          lab.server.offline = true;
          await _run(tester, app.quickConnect());
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(app.isConnectionBusy, isFalse);
          expect(app.errorMessage, _offline);
          expect(app.deviceEnrollmentIssue, isNull);
          lab.close();
        });
      }
    }
  });

  group('macOS', () {
    setUp(() => withHostPlatform(HostPlatform.macos));

    _extensionSteps.forEach((code, step) {
      testWidgets('a block names the step the extension waits for ($code)', (
        tester,
      ) async {
        final lab = await _enrolled(tester, preference: 'wireguard');
        lab.close();
        lab.bridge
          ..protectionActive = true
          ..prepareError = code;
        final app = lab.open();
        await _run(tester, app.initialize());
        // The automatic attempts of the launch end first.
        await _elapse(tester, const Duration(minutes: 2));
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.errorMessage, step);

        await _run(tester, app.retryConnection());
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.errorMessage, step);
        expect(app.canDisconnectVpn, isTrue);
        expect(lab.bridge.protectionActive, isTrue);
        lab.close();
      });
    });
  });
}
