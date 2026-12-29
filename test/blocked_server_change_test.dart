// SPDX-License-Identifier: MPL-2.0
// Another server chosen after the tunnel was lost, while a kill switch may
// still block the traffic: the window connects there, at once or with the
// next automatic attempt, and never releases the block first.
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _failed = 'Le changement de serveur n’a pas pu être effectué.';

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

/// One computer that was connected to [serverA], which has stopped answering.
Future<DeviceLab> _lost(
  WidgetTester tester,
  VpnProtocolPreference preference, {
  bool killSwitch = true,
  Future<void> Function(AppController app)? beforeLoss,
}) async {
  final lab = DeviceLab();
  lab.store
    ..preference = switch (preference) {
      VpnProtocolPreference.automatic => 'auto',
      final other => other.name.toLowerCase(),
    }
    ..killSwitchSetting = killSwitch;
  lab.bridge.appliedKillSwitch = killSwitch;
  final app = lab.open();
  await _run(tester, app.initialize());
  await _run(tester, app.selectLocation(serverA));
  await _run(tester, app.quickConnect());
  expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
  expect(app.tunnelLocationId, serverA.id);
  // The 12 seconds after a connection in which network hints are ignored.
  await _elapse(tester, const Duration(seconds: 13));
  await beforeLoss?.call(app);
  lab.server.silent.add(serverA.id);
  lab.bridge.connected = false;
  if (!killSwitch) lab.bridge.protectionActive = false;
  while (app.vpnStatus == VpnStatus.connected) {
    await tester.pump(const Duration(milliseconds: 500));
  }
  expect(
    app.vpnStatus,
    killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
  );
  return lab;
}

/// Another server is chosen over the tunnel, which is lost while the window
/// asks to confirm the change.
Future<DeviceLab> _lostUnderDialog(
  WidgetTester tester, {
  bool killSwitch = true,
}) => _lost(
  tester,
  VpnProtocolPreference.wireGuard,
  killSwitch: killSwitch,
  beforeLoss: (app) async => expect(
    await app.prepareLocationChange(serverB),
    LocationChangePreparation.confirmationRequired,
  ),
);

/// Confirms the change to [serverB], as the window does.
Future<void> _confirm(AppController app) async {
  final outcome = await app.confirmLocationChange(serverB);
  if (outcome == LocationChangePreparation.selectedLocally) {
    await app.retrySelectedLocationWhileBlocked(serverB);
  }
}

void main() {
  desktopPlatforms(() {
    group('a change confirmed after the tunnel was lost', () {
      for (final killSwitch in [true, false]) {
        for (final resumed in [true, false]) {
          testWidgets('during an automatic attempt follows it (kill switch: '
              '$killSwitch, attempt ${resumed ? 'succeeds' : 'fails'})', (
            tester,
          ) async {
            final lab = await _lostUnderDialog(tester, killSwitch: killSwitch);
            lab.bridge.resumeGate = Completer<void>();
            while (!lab.bridge.attempts.last.startsWith('resume')) {
              await tester.pump(const Duration(milliseconds: 500));
            }
            expect(lab.app.isConnectionCommandRunning, isTrue);

            final confirmed = _confirm(lab.app);
            await tester.pump(const Duration(seconds: 1));
            if (resumed) lab.server.silent.clear();
            lab.bridge.resumeGate!.complete();
            await _run(tester, confirmed);
            await _elapse(tester, const Duration(minutes: 1));

            expect(lab.app.vpnStatus, VpnStatus.connected);
            expect(lab.app.tunnelLocationId, serverB.id);
            expect(lab.app.selectedLocation?.id, serverB.id);
            expect(lab.store.location, serverB.id);
            expect(lab.app.errorMessage, isNull);
            if (killSwitch) expect(lab.bridge.disconnectCalls, 0);
            lab.close();
          });

          testWidgets('never undoes a Disconnect asked for meanwhile (kill '
              'switch: $killSwitch, attempt '
              '${resumed ? 'succeeds' : 'fails'})', (tester) async {
            final lab = await _lostUnderDialog(tester, killSwitch: killSwitch);
            lab.bridge.resumeGate = Completer<void>();
            while (!lab.bridge.attempts.last.startsWith('resume')) {
              await tester.pump(const Duration(milliseconds: 500));
            }
            final confirmed = _confirm(lab.app);
            await tester.pump(const Duration(seconds: 1));
            final stopped = lab.app.disconnectVpn();
            if (resumed) lab.server.silent.clear();
            lab.bridge.resumeGate!.complete();
            await _run(tester, stopped);
            await _run(tester, confirmed);
            lab.server.silent.clear();
            await _elapse(tester, const Duration(minutes: 6));

            expect(lab.app.vpnStatus, VpnStatus.disconnected);
            expect(lab.app.selectedLocation?.id, serverB.id);
            expect(lab.bridge.connected, isFalse);
            expect(lab.bridge.protectionActive, isFalse);
            lab.close();
          });
        }
      }

      testWidgets('while blocked keeps the automatic attempts when it fails', (
        tester,
      ) async {
        final lab = await _lostUnderDialog(tester);
        lab.server.silent.add(serverB.id);
        await _run(tester, _confirm(lab.app));
        expect(lab.app.vpnStatus, VpnStatus.blocked);

        lab.server.silent.clear();
        await _elapse(tester, const Duration(minutes: 1));
        expect(lab.app.vpnStatus, VpnStatus.connected);
        expect(lab.app.tunnelLocationId, serverB.id);
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });

      testWidgets('does not undo a Disconnect that failed', (tester) async {
        final lab = await _lostUnderDialog(tester);
        lab.bridge.failDisconnect = true;
        await _run(tester, lab.app.disconnectVpn());
        final attempts = lab.bridge.attempts.length;
        await _run(tester, _confirm(lab.app));
        await _elapse(tester, const Duration(minutes: 6));
        expect(lab.app.vpnStatus, VpnStatus.blocked);
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });
    });

    for (final preference in const [
      VpnProtocolPreference.automatic,
      VpnProtocolPreference.wireGuard,
      VpnProtocolPreference.amneziaWg,
      VpnProtocolPreference.stealth,
    ]) {
      group('${preference.name}:', () {
        void expectOnB(DeviceLab lab) {
          final app = lab.app;
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.tunnelLocationId, serverB.id);
          expect(app.errorMessage, isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(lab.computers.single.location, serverB.id);
          expect(lab.bridge.disconnectCalls, 0);
        }

        testWidgets('the blocked window connects to the server chosen', (
          tester,
        ) async {
          final lab = await _lost(tester, preference);
          expect(
            await lab.app.prepareLocationChange(serverB),
            LocationChangePreparation.selectedLocally,
          );
          expect(lab.app.canRetryWhileBlocked, isTrue);
          await _run(tester, lab.app.retryConnection());
          expectOnB(lab);
          lab.close();
        });

        for (final killSwitch in [true, false]) {
          testWidgets('the automatic attempts go to the server chosen '
              '(kill switch ${killSwitch ? 'on' : 'off'})', (tester) async {
            final lab = await _lost(tester, preference, killSwitch: killSwitch);
            await lab.app.prepareLocationChange(serverB);
            if (killSwitch && !PlatformFeatures.apiUnderKillSwitch) {
              // Windows reaches the service through its kill switch only
              // when the user asks, or resumes what it has.
              lab.server.silent.clear();
              await _elapse(tester, const Duration(minutes: 3));
              expect(lab.app.vpnStatus, VpnStatus.connected);
              expect(lab.bridge.disconnectCalls, 0);
              lab.close();
              return;
            }
            await _elapse(tester, const Duration(minutes: 3));
            expectOnB(lab);
            lab.close();
          });
        }

        testWidgets('a retry that fails does not end the attempts', (
          tester,
        ) async {
          final lab = await _lost(tester, preference);
          lab.server.silent.add(serverB.id);
          await lab.app.prepareLocationChange(serverB);
          await _run(tester, lab.app.retryConnection());
          expect(lab.app.vpnStatus, VpnStatus.blocked);
          expect(lab.app.requiresExplicitDisconnect, isTrue);
          final before = lab.bridge.attempts.length;

          lab.server.silent.remove(serverB.id);
          await _elapse(tester, const Duration(minutes: 3));
          if (preference == VpnProtocolPreference.amneziaWg &&
              !PlatformFeatures.apiUnderKillSwitch) {
            // Windows only resumes what it has: no stored activation
            // starts AmneziaWG on the new server without the service.
            expect(lab.bridge.attempts.length, greaterThan(before));
            expect(lab.app.vpnStatus, VpnStatus.blocked);
            expect(lab.bridge.disconnectCalls, 0);
            lab.close();
            return;
          }
          expectOnB(lab);
          expect(
            lab.bridge.attempts.skip(before),
            isNot(contains(contains('198.51.100.10'))),
          );
          lab.close();
        });

        testWidgets('a Disconnect ends the attempts to the server chosen', (
          tester,
        ) async {
          final lab = await _lost(tester, preference);
          lab.server.silent.add(serverB.id);
          await lab.app.prepareLocationChange(serverB);
          await _run(tester, lab.app.retryConnection());
          await _run(tester, lab.app.disconnectVpn());
          expect(lab.app.vpnStatus, VpnStatus.disconnected);
          final attempts = lab.bridge.attempts.length;
          lab.server.silent.clear();
          await _elapse(tester, const Duration(minutes: 6));
          expect(lab.app.vpnStatus, VpnStatus.disconnected);
          expect(lab.bridge.attempts, hasLength(attempts));
          lab.close();
        });
      });
    }

    testWidgets('an OpenVPN window asks the service for the server chosen', (
      tester,
    ) async {
      final lab = DeviceLab();
      lab.store.preference = 'openvpn';
      lab.openVpn.available = true;
      final app = lab.open();
      await _run(tester, app.initialize());
      await _run(tester, app.selectLocation(serverA));
      await _run(tester, app.quickConnect());
      expect(app.activeProtocol, VpnProtocol.openVpn, reason: app.errorMessage);
      await _elapse(tester, const Duration(seconds: 13));
      lab.openVpn.connected = false;
      while (app.vpnStatus == VpnStatus.connected) {
        await tester.pump(const Duration(milliseconds: 500));
      }
      expect(app.vpnStatus, VpnStatus.blocked);

      await app.prepareLocationChange(serverB);
      await _elapse(tester, const Duration(seconds: 10));
      if (PlatformFeatures.apiUnderKillSwitch) {
        expect(lab.server.requests, contains('migrate target'));
        expect(lab.openVpn.resumes, 0);
      }
      expect(app.requiresExplicitDisconnect, isTrue);
      expect(lab.openVpn.disconnectCalls, 0);
      expect(lab.bridge.disconnectCalls, 0);
      lab.close();
    });

    testWidgets('a tunnel back on the previous server says that the change '
        'did not happen', (tester) async {
      final lab = await _lost(tester, VpnProtocolPreference.wireGuard);
      lab.server.offline = true;
      await lab.app.prepareLocationChange(serverB);
      // The previous server answers again before the service does.
      lab.server.silent.clear();
      if (PlatformFeatures.systemVpnControls) lab.bridge.connected = true;
      await _elapse(tester, const Duration(minutes: 1));
      expect(lab.app.vpnStatus, VpnStatus.connected);
      expect(lab.app.tunnelLocationId, serverA.id);
      expect(lab.app.errorMessage, _failed);
      lab.close();
    });

    for (final preference in const [
      VpnProtocolPreference.automatic,
      VpnProtocolPreference.wireGuard,
      VpnProtocolPreference.stealth,
    ]) {
      testWidgets('so does one that comes back while the attempt prepares '
          '(${preference.name})', (tester) async {
        if (PlatformFeatures.isWindows) {
          markTestSkipped('Only the macOS extension resumes a session here.');
          return;
        }
        final lab = await _lost(tester, preference);
        await lab.app.prepareLocationChange(serverB);
        lab.bridge.onPrepare = () => lab.bridge.connected = true;
        await _elapse(tester, const Duration(seconds: 10));
        expect(lab.app.vpnStatus, VpnStatus.connected);
        expect(lab.app.tunnelLocationId, serverA.id);
        expect(lab.app.selectedLocation?.id, serverB.id);
        expect(lab.app.errorMessage, _failed);
        lab.close();
      });
    }

    testWidgets('the attempts go to the server chosen after the account was '
        'refused and signed in again', (tester) async {
      if (PlatformFeatures.isWindows) {
        markTestSkipped('Windows signs in once disconnected.');
        return;
      }
      final lab = await _lost(tester, VpnProtocolPreference.wireGuard);
      lab.server.silent.add(serverB.id);
      await lab.app.prepareLocationChange(serverB);
      lab.server.beforeRequest['devices'] = () =>
          throw refusal(401, 'unauthorized');
      await _run(tester, lab.app.refreshDevices());
      expect(lab.app.profile, isNull);
      await _elapse(tester, const Duration(minutes: 1));
      expect(lab.app.vpnStatus, VpnStatus.blocked);

      await _run(
        tester,
        lab.app.signIn(email: accountA.email, password: 'synthetic'),
      );
      expect(lab.app.profile, accountA);
      await _run(tester, lab.app.retryConnection());
      expect(lab.app.vpnStatus, VpnStatus.blocked);
      final before = lab.bridge.attempts.length;
      lab.server.silent.clear();
      await _elapse(tester, const Duration(minutes: 1));
      expect(lab.app.vpnStatus, VpnStatus.connected);
      expect(lab.app.tunnelLocationId, serverB.id);
      expect(
        lab.bridge.attempts.skip(before),
        isNot(contains(contains('198.51.100.10'))),
      );
      lab.close();
    });

    for (final (another, asked) in [
      (false, true),
      (true, true),
      (true, false),
    ]) {
      testWidgets('a tunnel that came up as the account session ended is the '
          'one restored later (${another ? 'another' : 'same'} server, '
          '${asked ? 'retry' : 'automatic attempt'})', (tester) async {
        if (!asked && PlatformFeatures.isWindows) {
          markTestSkipped('Windows only resumes its previous tunnel.');
          return;
        }
        final lab = await _lost(tester, VpnProtocolPreference.wireGuard);
        if (another) await lab.app.prepareLocationChange(serverB);
        lab.server.silent.clear();
        lab.bridge.duringHandshake = () {
          lab.server.beforeRequest['devices'] = () =>
              throw refusal(401, 'unauthorized');
          return lab.app.refreshDevices();
        };
        if (asked) await _run(tester, lab.app.retryConnection());
        await _elapse(tester, const Duration(seconds: 10));
        expect(lab.app.profile, isNull);
        final attempts = lab.bridge.attempts.length;
        await _elapse(tester, const Duration(minutes: 1));
        expect(lab.app.vpnStatus, VpnStatus.connected);
        expect(lab.app.errorMessage, isNull);
        expect(lab.bridge.attempts, hasLength(attempts));

        lab.bridge.connected = false;
        while (lab.app.vpnStatus == VpnStatus.connected) {
          await tester.pump(const Duration(milliseconds: 500));
        }
        await _elapse(tester, const Duration(seconds: 10));
        expect(lab.app.vpnStatus, VpnStatus.connected);
        expect(lab.app.errorMessage, isNull);
        expect(lab.bridge.disconnectCalls, 0);
        lab.close();
      });
    }

    testWidgets('a Disconnect wins over a retry that the end of the account '
        'session interrupts', (tester) async {
      final lab = await _lost(tester, VpnProtocolPreference.wireGuard);
      Future<void>? stopped;
      lab.bridge.duringHandshake = () async {
        lab.server.beforeRequest['devices'] = () =>
            throw refusal(401, 'unauthorized');
        await lab.app.refreshDevices();
        stopped = lab.app.disconnectVpn();
      };
      await _run(tester, lab.app.retryConnection());
      expect(lab.app.profile, isNull);
      await _run(tester, stopped!);
      final attempts = lab.bridge.attempts.length;
      lab.server.silent.clear();
      await _elapse(tester, const Duration(minutes: 6));
      expect(lab.app.vpnStatus, VpnStatus.disconnected);
      expect(lab.bridge.attempts, hasLength(attempts));
      expect(lab.bridge.protectionActive, isFalse);
      lab.close();
    });

    testWidgets('a retry is not offered over a Disconnect that failed', (
      tester,
    ) async {
      final lab = await _lost(tester, VpnProtocolPreference.wireGuard);
      lab.bridge.failDisconnect = true;
      await _run(tester, lab.app.disconnectVpn());
      expect(lab.app.vpnStatus, VpnStatus.blocked);
      expect(lab.app.canRetryConnection, isTrue);
      expect(lab.app.canRetryWhileBlocked, isFalse);
      final attempts = lab.bridge.attempts.length;
      await lab.app.prepareLocationChange(serverB);
      await _elapse(tester, const Duration(minutes: 6));
      expect(lab.bridge.attempts, hasLength(attempts));
      lab.close();
    });
  });
}
