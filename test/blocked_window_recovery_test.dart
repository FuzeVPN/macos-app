// SPDX-License-Identifier: MPL-2.0
// A window whose kill switch blocks the traffic says so, says why the
// connection is refused, and finds its account and its connection again once
// the Internet is back, without ever releasing the block by itself.
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _reconnectionFailed =
    'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.';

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

/// One computer that was connected to [serverA] once.
Future<DeviceLab> _enrolled(
  WidgetTester tester, {
  String preference = 'auto',
}) async {
  final lab = DeviceLab()..store.preference = preference;
  final app = lab.open();
  await _run(tester, app.initialize());
  await _run(tester, app.selectLocation(serverA));
  await _run(tester, app.quickConnect());
  expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
  return lab;
}

void _expectBlocked(DeviceLab lab) {
  expect(lab.app.vpnStatus, VpnStatus.blocked, reason: lab.app.errorMessage);
  expect(lab.app.canDisconnectVpn, isTrue);
  expect(lab.bridge.protectionActive, isTrue);
  expect(lab.bridge.disconnectCalls, 0);
}

void main() {
  desktopPlatforms(() {
    group('an expired subscription', () {
      testWidgets('is named once no server answers the stored activation', (
        tester,
      ) async {
        final lab = await _enrolled(tester);
        lab.close();
        lab.bridge
          ..connected = false
          ..protectionActive = false;
        lab.server
          ..subscribed = false
          ..silent.add(serverA.id)
          ..subscriptionReads = 0;
        final app = lab.open();
        await _run(tester, app.initialize());
        await _elapse(tester, const Duration(seconds: 2));
        final reads = lab.server.subscriptionReads;

        await _run(tester, app.quickConnect());

        _expectBlocked(lab);
        expect(
          app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
        );
        expect(app.errorMessage, contains('kill switch bloque'));
        expect(lab.server.subscriptionReads, reads + 1);

        // Paid for since: the retry offered connects, never in clear.
        lab.server
          ..subscribed = true
          ..silent.clear();
        await _run(tester, app.retryConnection());
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });

      testWidgets('ends the automatic attempts', (tester) async {
        final lab = await _enrolled(tester);
        await _elapse(tester, const Duration(seconds: 13));
        lab.server
          ..subscribed = false
          ..silent.add(serverA.id);
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(minutes: 1));
        _expectBlocked(lab);
        expect(
          lab.app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
        );
        final attempts = lab.bridge.attempts.length;
        await _elapse(tester, const Duration(minutes: 11));
        _expectBlocked(lab);
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });

      testWidgets('is not assumed when the account is in order', (
        tester,
      ) async {
        final lab = await _enrolled(tester);
        await _run(tester, lab.app.disconnectVpn());
        lab.bridge.disconnectCalls = 0;
        lab.server.silent.add(serverA.id);
        await _run(tester, lab.app.quickConnect());
        _expectBlocked(lab);
        expect(lab.app.deviceEnrollmentIssue, isNull);
        expect(lab.app.errorMessage, isNotNull);
        expect(lab.app.canRetryWhileBlocked, isTrue);
        lab.close();
      });

      testWidgets('refused before the tunnel keeps the blocked state', (
        tester,
      ) async {
        final lab = await _enrolled(tester);
        await _elapse(tester, const Duration(seconds: 13));
        lab.server.silent.add(serverA.id);
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(seconds: 9));
        lab.server.subscribed = false;
        // No activation is stored for this server: the account is read first.
        await lab.app.prepareLocationChange(serverB);

        await _run(tester, lab.app.retryConnection());

        _expectBlocked(lab);
        expect(
          lab.app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
        );
        expect(lab.app.errorMessage, contains('kill switch bloque'));
        lab.close();
      });
    });

    testWidgets('attempts that resume nothing ask for no Disconnect beside '
        'the retry', (tester) async {
      final lab = await _enrolled(tester, preference: 'wireguard');
      await _elapse(tester, const Duration(seconds: 13));
      lab.bridge
        ..connected = false
        ..resumesNothing = true;
      lab.server
        ..offline = true
        ..silent.add(serverA.id);
      await _elapse(tester, const Duration(minutes: 11));
      _expectBlocked(lab);
      expect(lab.app.canRetryWhileBlocked, isTrue);
      expect(lab.app.errorMessage, isNotNull);
      expect(lab.app.errorMessage, isNot(contains('Déconnectez-vous')));

      lab.server
        ..offline = false
        ..silent.clear();
      await _run(tester, lab.app.retryConnection());
      expect(lab.app.vpnStatus, VpnStatus.connected);
      expect(lab.bridge.disconnectCalls, 0);
      lab.close();
    });

    for (final automaticReconnect in [true, false]) {
      testWidgets('a window opened offline under its kill switch '
          '${automaticReconnect ? 'reconnects' : 'offers to reconnect'} once '
          'the Internet is back', (tester) async {
        final lab = await _enrolled(tester, preference: 'wireguard');
        lab.close();
        lab.store.automaticReconnectSetting = automaticReconnect;
        lab.bridge
          ..connected = false
          ..resumesNothing = true;
        lab.server.offline = true;
        final app = lab.open();
        await _run(tester, app.initialize());
        // Longer than the short verifications of the saved session.
        await _elapse(tester, const Duration(minutes: 4));
        _expectBlocked(lab);
        expect(app.profile, isNull);
        expect(app.savedSessionVerificationPending, isTrue);
        final relayed = PlatformFeatures.apiUnderKillSwitch;
        expect(app.canRetrySavedSessionVerification, relayed);
        if (automaticReconnect) {
          expect(
            app.errorMessage,
            relayed
                ? _reconnectionFailed
                : startsWith('La configuration locale de reprise'),
          );
        }

        lab.server.offline = false;
        await _elapse(tester, const Duration(minutes: 5, seconds: 10));
        if (!relayed) {
          _expectBlocked(lab);
          expect(app.profile, isNull);
        } else if (automaticReconnect) {
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(lab.bridge.disconnectCalls, 0);
        } else {
          _expectBlocked(lab);
          expect(app.profile, isNotNull);
          expect(app.canRetryWhileBlocked, isTrue);
          await _run(tester, app.retryConnection());
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(lab.bridge.disconnectCalls, 0);
        }
        lab.close();
      });
    }

    testWidgets('a verification asked for under the kill switch reconnects', (
      tester,
    ) async {
      final lab = await _enrolled(tester, preference: 'wireguard');
      lab.close();
      lab.bridge
        ..connected = false
        ..resumesNothing = true;
      lab.server.offline = true;
      final app = lab.open();
      await _run(tester, app.initialize());
      await _elapse(tester, const Duration(minutes: 4));
      _expectBlocked(lab);

      lab.server.offline = false;
      await _run(tester, app.retrySavedSessionVerification());
      await _elapse(tester, const Duration(seconds: 5));
      if (PlatformFeatures.apiUnderKillSwitch) {
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
      } else {
        _expectBlocked(lab);
      }
      expect(lab.bridge.disconnectCalls, 0);
      lab.close();
    });

    for (final removed in [false, true]) {
      testWidgets('a first enrollment without an answer '
          '${removed ? 'and removed since ends' : 'goes on'} once the device '
          'list can be read again', (tester) async {
        final lab = DeviceLab()..store.preference = 'wireguard';
        lab.server.beforeAnswer['register source'] = () {
          lab.server.offline = true;
          throw const HttpException('Connection closed');
        };
        await _run(tester, lab.open().initialize());
        await _run(tester, lab.app.quickConnect());
        expect(lab.computers, hasLength(1));
        expect(
          await lab.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
        lab
          ..close()
          ..server.offline = false
          ..bridge.protectionActive = true;

        void unreadable() {
          lab.server.beforeRequest['devices'] = unreadable;
          throw refusal(HttpStatus.serviceUnavailable, 'service_unavailable');
        }

        lab.server.beforeRequest['devices'] = unreadable;
        await _run(tester, lab.open().initialize());
        await _elapse(tester, const Duration(seconds: 20));
        _expectBlocked(lab);
        expect(lab.bridge.attempts, isEmpty);

        lab.server.beforeRequest.clear();
        if (removed) lab.server.removeDevice(lab.computers.single.id);
        await _elapse(tester, const Duration(minutes: 1));
        if (PlatformFeatures.apiUnderKillSwitch && !removed) {
          expect(lab.app.vpnStatus, VpnStatus.connected);
        } else {
          _expectBlocked(lab);
        }
        // Found again with the key that enrolled it, never added twice.
        expect(lab.computers, hasLength(removed ? 0 : 1));
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });
    }

    for (final launching in [true, false]) {
      for (final signalled in [true, false]) {
        testWidgets('a connection ${launching ? 'at launch' : 'asked for'} '
            'that failed offline resumes with exclusions, once the account is '
            'loaded (network event: $signalled)', (tester) async {
          final lab = await _enrolled(tester, preference: 'wireguard');
          await _run(tester, lab.app.disconnectVpn());
          lab.close();
          lab.store.autoConnect = launching;
          lab.bridge
            ..disconnectCalls = 0
            ..excludesRanges = true
            ..resumesNothing = true;
          lab.server
            ..offline = true
            ..silent.add(serverA.id);
          final app = lab.open();
          await _run(tester, app.initialize());
          if (!launching) await _run(tester, app.quickConnect());
          await _elapse(tester, const Duration(minutes: 1));
          // Windows reports no exclusion: its block is full.
          final relayed = PlatformFeatures.apiUnderKillSwitch;
          expect(
            app.vpnStatus,
            relayed ? VpnStatus.error : VpnStatus.blocked,
            reason: app.errorMessage,
          );
          expect(app.savedSessionVerificationPending, isTrue);
          final attempts = lab.bridge.attempts.length;

          lab.server
            ..offline = false
            ..silent.clear();
          if (signalled) {
            await _run(
              tester,
              lab.window.listener!(WindowsConnectivityEvent.networkAvailable),
            );
          }
          await _elapse(tester, Duration(seconds: signalled ? 5 : 310));

          if (relayed) {
            expect(app.profile, isNotNull);
            expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          } else {
            expect(lab.bridge.attempts, hasLength(attempts));
          }
          expect(lab.bridge.protectionActive, isTrue);
          expect(lab.bridge.disconnectCalls, 0);
          lab.close();
        });
      }
    }

    testWidgets('a Disconnect under the kill switch stays the last word', (
      tester,
    ) async {
      final lab = await _enrolled(tester, preference: 'wireguard');
      lab.close();
      lab.bridge
        ..connected = false
        ..resumesNothing = true;
      lab.server.offline = true;
      final app = lab.open();
      await _run(tester, app.initialize());
      await _elapse(tester, const Duration(minutes: 1));
      await _run(tester, app.disconnectVpn());
      expect(app.vpnStatus, VpnStatus.disconnected);
      final attempts = lab.bridge.attempts.length;

      lab.server.offline = false;
      await _elapse(tester, const Duration(minutes: 6));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(lab.bridge.protectionActive, isFalse);
      expect(lab.bridge.attempts, hasLength(attempts));
      lab.close();
    });
  });
}
