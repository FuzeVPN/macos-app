// SPDX-License-Identifier: MPL-2.0
// A window whose kill switch blocks the traffic says so, says why the
// connection is refused, and finds its account and its connection again once
// the Internet is back, without ever releasing the block by itself.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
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

/// The service refuses every move to [serverB], which is full.
void _refuseServerB(DeviceLab lab) {
  lab.server.beforeRequest['register ${serverB.id}'] = () {
    _refuseServerB(lab);
    throw refusal(HttpStatus.conflict, 'server_full');
  };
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

    /// A connection asked for under the kill switch that no server answered,
    /// with no tunnel lost before it.
    Future<DeviceLab> failed(
      WidgetTester tester, {
      bool excludesRanges = false,
    }) async {
      final lab = await _enrolled(tester, preference: 'wireguard');
      await _run(tester, lab.app.disconnectVpn());
      lab.bridge
        ..disconnectCalls = 0
        ..excludesRanges = excludesRanges;
      lab.server.silent.add(serverA.id);
      await _run(tester, lab.app.quickConnect());
      // Windows reports no exclusion: its block is full.
      expect(
        lab.app.vpnStatus,
        excludesRanges && PlatformFeatures.isMacOS
            ? VpnStatus.error
            : VpnStatus.blocked,
        reason: lab.app.errorMessage,
      );
      return lab;
    }

    for (final excludesRanges in [false, true]) {
      for (final woken in [false, true]) {
        testWidgets('a first connection that failed is tried again '
            '${woken ? 'after a wake' : 'within five minutes'} '
            '(exclusions: $excludesRanges)', (tester) async {
          final lab = await failed(tester, excludesRanges: excludesRanges);
          final attempts = lab.bridge.attempts.length;
          lab.server.silent.clear();
          await _elapse(tester, const Duration(minutes: 4));
          expect(lab.bridge.attempts, hasLength(attempts));

          if (woken) {
            lab.now = lab.now.add(const Duration(minutes: 4));
            await _run(
              tester,
              lab.window.listener!(WindowsConnectivityEvent.systemResumed),
            );
          }
          await _elapse(tester, Duration(seconds: woken ? 5 : 70));
          if (PlatformFeatures.endlessReconnect) {
            expect(lab.app.vpnStatus, VpnStatus.connected);
          } else {
            expect(lab.bridge.attempts, hasLength(attempts));
          }
          expect(lab.bridge.protectionActive, isTrue);
          expect(lab.bridge.disconnectCalls, 0);
          lab.close();
        });
      }
    }

    for (final preference in ['auto', 'stealth', 'wireguard']) {
      for (final (then, silent) in [
        for (final then in ['', ', after Try again', ', after the option'])
          for (final silent in [false, true]) (then, silent),
      ]) {
        testWidgets('the attempts that follow a connection that failed go to '
            'the server chosen for it ($preference$then, '
            '${silent ? 'silent' : 'full'})', (tester) async {
          final lab = await _enrolled(tester, preference: preference);
          // Full, the service refuses the move: it has the device where it
          // was. Silent, it has moved it.
          if (silent) {
            lab.server.silent.add(serverB.id);
          } else {
            _refuseServerB(lab);
          }
          if (then == ', after the option') {
            // The tunnel was lost: the extension could still resume it.
            await _run(tester, lab.app.setAutomaticReconnect(false));
            lab.bridge.connected = false;
            await _elapse(tester, const Duration(seconds: 30));
            await lab.app.prepareLocationChange(serverB);
            await _run(tester, lab.app.retryConnection());
            await _run(tester, lab.app.setAutomaticReconnect(true));
          } else {
            // A Disconnect leaves nothing to resume.
            await _run(tester, lab.app.disconnectVpn());
            lab.bridge
              ..disconnectCalls = 0
              ..resumesNothing = true;
            await _run(tester, lab.app.selectLocation(serverB));
            await _run(tester, lab.app.quickConnect());
            if (then.isNotEmpty) {
              await _elapse(tester, const Duration(seconds: 10));
              await _run(tester, lab.app.retryConnection());
            }
          }
          _expectBlocked(lab);

          // The server that the user left would still accept the device.
          await _elapse(tester, const Duration(minutes: 5, seconds: 20));
          _expectBlocked(lab);
          expect(lab.app.selectedLocation?.id, serverB.id);

          lab.server
            ..silent.clear()
            ..beforeRequest.clear();
          // A silent server may be tried in two attempts: the resume of the
          // last tunnel, then the connection.
          await _elapse(tester, Duration(minutes: silent ? 11 : 6));
          if (PlatformFeatures.endlessReconnect) {
            expect(lab.app.vpnStatus, VpnStatus.connected);
            expect(lab.app.tunnelLocationId, serverB.id);
            expect(lab.computers.single.location, serverB.id);
            expect(lab.app.errorMessage, isNull);
          } else {
            _expectBlocked(lab);
          }
          expect(lab.bridge.disconnectCalls, 0);
          lab.close();
        });
      }
    }

    for (final preference in ['auto', 'stealth', 'wireguard']) {
      testWidgets('no attempt leaves for the previous server once the one '
          'chosen is full and gone from the list ($preference)', (
        tester,
      ) async {
        final lab = await _enrolled(tester, preference: preference);
        await _run(tester, lab.app.disconnectVpn());
        lab.bridge.disconnectCalls = 0;
        await _run(tester, lab.app.selectLocation(serverB));
        _refuseServerB(lab);
        lab.server.hidden.add(serverB.id);
        await _run(tester, lab.app.quickConnect());
        _expectBlocked(lab);
        expect(lab.app.selectedLocation, isNull);
        final message = lab.app.errorMessage;
        final attempts = lab.bridge.attempts.length;

        await _elapse(tester, const Duration(minutes: 11));
        _expectBlocked(lab);
        expect(lab.app.errorMessage, message);
        expect(
          lab.app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.serverFull,
        );
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });
    }

    for (final reopened in [false, true]) {
      testWidgets('a tunnel resumed without the account is no failed server '
          'change (window opened again: $reopened)', (tester) async {
        final lab = await _enrolled(tester, preference: 'wireguard');
        await _run(tester, lab.app.setAutomaticReconnect(false));
        lab.server.silent.add(serverA.id);
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(seconds: 30));
        // Its failure makes the window forget the server of the last tunnel.
        await _run(tester, lab.app.retryConnection());
        lab.server.silent.clear();
        lab.server.beforeRequest['devices'] = () =>
            throw refusal(HttpStatus.unauthorized, 'unauthorized');
        await _run(tester, lab.app.refreshDevices());
        if (reopened) {
          lab.store.automaticReconnectSetting = false;
          lab.server.beforeRequest['me'] = () =>
              throw refusal(HttpStatus.unauthorized, 'unauthorized');
          await _run(tester, lab.open().initialize());
        }
        expect(lab.app.profile, isNull);
        _expectBlocked(lab);

        await _run(tester, lab.app.setAutomaticReconnect(true));
        await _elapse(tester, const Duration(minutes: 6));
        if (PlatformFeatures.endlessReconnect) {
          expect(lab.app.vpnStatus, VpnStatus.connected);
          expect(lab.app.errorMessage, isNot(contains('changement de serveur')));
        } else {
          _expectBlocked(lab);
        }
        lab.close();
      });
    }

    for (final byItself in [true, false]) {
      testWidgets('the same server back ${byItself ? 'by itself' : 'with the '
                'next attempt'} is no failed server change', (tester) async {
        final lab = await _enrolled(tester, preference: 'wireguard');
        lab.store.automaticReconnectSetting = false;
        // The window opens over the tunnel, whose server it does not know.
        final app = lab.open();
        await _run(tester, app.initialize());
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, isNull);
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(seconds: 30));
        _expectBlocked(lab);
        await _run(tester, app.setAutomaticReconnect(true));
        await _elapse(tester, const Duration(seconds: 10));
        if (byItself) lab.bridge.connected = true;
        await _elapse(tester, const Duration(minutes: 6));
        if (PlatformFeatures.endlessReconnect) {
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.errorMessage, isNull);
        } else {
          _expectBlocked(lab);
        }
        lab.close();
      });
    }

    for (final (reason, change) in <(String, FutureOr<void> Function(DeviceLab))>[
      (
        'without the automatic reconnection',
        (lab) => lab.app.setAutomaticReconnect(false),
      ),
      (
        'after a Disconnect that failed',
        (lab) {
          lab.bridge.failDisconnect = true;
          return lab.app.disconnectVpn();
        },
      ),
      (
        'after an attempt that the user cancelled',
        (lab) async {
          final answer = Completer<void>();
          lab.bridge.duringHandshake = () => answer.future;
          final retrying = lab.app.retryConnection();
          await Future<void>.delayed(const Duration(seconds: 1));
          expectSync(lab.app.canCancelConnection, isTrue);
          lab.bridge.failDisconnect = true;
          final stopping = lab.app.disconnectVpn();
          answer.complete();
          await Future.wait([retrying, stopping]);
        },
      ),
      (
        'behind the session of another account',
        (lab) => lab.bridge.ownedByAnotherUser = true,
      ),
      (
        'while a server change is followed',
        (lab) => lab.app.locationMigration = LocationMigration(
          migrationId: 'migration-1',
          deviceId: lab.app.currentDeviceId!,
          sourceLocationId: serverA.id,
          targetLocationId: serverB.id,
          status: LocationMigrationStatus.draining,
          retryAfterSeconds: 60,
        ),
      ),
    ]) {
      testWidgets('a first connection that failed stays so $reason', (
        tester,
      ) async {
        final lab = await failed(tester);
        await _run(tester, Future.sync(() => change(lab)));
        final attempts = lab.bridge.attempts.length;
        final prepares = lab.bridge.prepareCalls;
        lab.server.silent.clear();
        await _elapse(tester, const Duration(minutes: 6));
        expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
        expect(lab.bridge.attempts, hasLength(attempts));
        expect(lab.bridge.prepareCalls, prepares);
        expect(lab.bridge.protectionActive, isTrue);
        lab.close();
      });
    }

    for (final during in [false, true]) {
      testWidgets('the automatic reconnection turned on '
          '${during ? 'again during the attempts' : 'while blocked'} tries '
          'again', (tester) async {
        final lab = await _enrolled(tester);
        lab.server.silent.add(serverA.id);
        if (!during) await _run(tester, lab.app.setAutomaticReconnect(false));
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(seconds: 30));
        _expectBlocked(lab);
        if (during) await _run(tester, lab.app.setAutomaticReconnect(false));
        final attempts = lab.bridge.attempts.length;

        // Off, nothing is tried, however long it lasts.
        await _elapse(tester, const Duration(minutes: 6));
        expect(lab.bridge.attempts, hasLength(attempts));

        await _run(tester, lab.app.setAutomaticReconnect(true));
        lab.server.silent.clear();
        await _elapse(tester, const Duration(minutes: 5, seconds: 10));
        if (PlatformFeatures.endlessReconnect) {
          expect(lab.app.vpnStatus, VpnStatus.connected);
        } else {
          expect(lab.bridge.attempts, hasLength(attempts));
        }
        expect(lab.bridge.protectionActive, isTrue);
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });
    }

    for (final resumed in [true, false]) {
      testWidgets('an automatic ${resumed ? 'resume' : 'connection'} that '
          'nobody cancelled is not the last one', (tester) async {
        if (!resumed && !PlatformFeatures.endlessReconnect) {
          markTestSkipped('Windows runs no connection when nothing resumes.');
          return;
        }
        final lab = await _enrolled(tester, preference: 'wireguard');
        final cancelled = PlatformException(code: connectionCancelledCode);
        // The system replaces the session under the attempt.
        if (resumed) {
          lab.bridge.resumeGate = Completer()
            ..future.ignore()
            ..completeError(cancelled);
        } else {
          lab.bridge
            ..resumesNothing = true
            ..duringHandshake = () => throw cancelled;
        }
        lab.bridge.connected = false;
        await _elapse(tester, const Duration(seconds: 20));
        _expectBlocked(lab);
        expect(lab.app.errorMessage, connectionCancelledBlockedMessage);
        final attempts = lab.bridge.attempts.length;

        lab.bridge.resumeGate = null;
        await _elapse(tester, const Duration(minutes: 5, seconds: 10));
        if (PlatformFeatures.endlessReconnect) {
          expect(lab.app.vpnStatus, VpnStatus.connected);
        } else {
          _expectBlocked(lab);
          expect(lab.bridge.attempts, hasLength(attempts));
        }
        expect(lab.bridge.protectionActive, isTrue);
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });
    }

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
