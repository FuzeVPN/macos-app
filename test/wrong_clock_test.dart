// SPDX-License-Identifier: MPL-2.0
// A wrong date on this computer makes the servers refuse its connections, or
// leave them without an answer: the messages must speak of the date rather
// than of the Internet connection.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Api extends fixtures.ProbeApi {
  bool wrongClock = false;
  bool tlsRefused = false;
  bool deviceRefused = false;

  @override
  bool get clockLooksWrong => wrongClock;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) => deviceRefused
      ? throw const HandshakeException('Synthetic refusal')
      : super.registerDevice(
          token: token,
          name: name,
          publicKey: publicKey,
          locationId: locationId,
          ipFamilies: ipFamilies,
        );

  @override
  Future<UserProfile> me(String token) async => tlsRefused
      ? throw const HandshakeException('Synthetic refusal')
      : super.me(token);

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => throw const HandshakeException('Synthetic refusal');
}

class _WireGuard extends fixtures.ProbeWireGuard {
  /// The server answers no connection.
  bool get outage => failConnect;
  set outage(bool value) => failConnect = value;

  @override
  Future<bool> reconnect() async {
    if (!outage) return super.reconnect();
    reconnectCalls++;
    throw PlatformException(code: 'tunnel_handshake_timeout');
  }
}

class _Store extends fixtures.ProbeStore {
  _Store({bool killSwitch = true}) {
    killSwitchSetting = killSwitch;
  }

  // Read on macOS only. An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Clock {
  DateTime now = DateTime.utc(2026, 12, 23, 12);
}

typedef _Harness = ({
  AppController app,
  _Api api,
  _WireGuard wireGuard,
  _Clock clock,
});

Future<_Harness> _start({
  bool connected = false,
  bool blocked = false,
  bool wrongClock = false,
  bool tlsRefused = false,
  bool killSwitch = true,
}) async {
  final clock = _Clock();
  final api = _Api()
    ..wrongClock = wrongClock
    ..tlsRefused = tlsRefused;
  final wireGuard = _WireGuard()
    ..connected = connected
    ..protectionActive = connected || blocked
    ..outage = blocked;
  final app = AppController(
    api: api,
    store: _Store(killSwitch: killSwitch),
    wireguard: wireGuard,
    openVpn: fixtures.ProbeOpenVpn(),
    window: fixtures.ProbeWindow(),
    updates: _NoUpdates(),
    now: () => clock.now,
  );
  await app.initialize();
  return (app: app, api: api, wireGuard: wireGuard, clock: clock);
}

const _second = Duration(seconds: 1);

Future<void> _elapse(WidgetTester tester, _Harness h, int seconds) async {
  for (var i = 0; i < seconds; i++) {
    h.clock.now = h.clock.now.add(_second);
    await tester.pump(_second);
  }
}

void main() {
  desktopPlatforms(() {
    testWidgets('the account check and the sign-in speak of the date', (
      tester,
    ) async {
      final h = await _start(wrongClock: true, tlsRefused: true);
      expect(h.app.savedSessionVerificationPending, isTrue);
      expect(
        h.app.savedSessionVerificationErrorMessage,
        startsWith('La date ou l’heure de ce PC semble fausse'),
      );
      expect(
        await h.app.signIn(email: 'a@example.invalid', password: 'x'),
        isFalse,
      );
      expect(h.app.errorMessage, startsWith('La date ou l’heure de ce PC'));

      // The same refusal with the right date is a network matter.
      h.api.wrongClock = false;
      expect(
        await h.app.signIn(email: 'a@example.invalid', password: 'x'),
        isFalse,
      );
      expect(h.app.errorMessage, contains('Vérifiez votre connexion Internet'));
      h.app.dispose();
    });

    testWidgets('a blocked window names the wrong date, a connected one does '
        'not', (tester) async {
      final h = await _start(blocked: true, wrongClock: true);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.clockNotice, startsWith('La date ou l’heure de ce PC'));
      h.api.wrongClock = false;
      expect(h.app.clockNotice, isNull);
      h.api.wrongClock = true;
      h.wireGuard.outage = false;
      await _elapse(tester, h, 10);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.clockNotice, isNull);
      h.app.dispose();
    });

    testWidgets('a clock earlier than the last use of the tunnel is told once '
        'the tunnel is lost', (tester) async {
      final h = await _start(connected: true);
      await _elapse(tester, h, 8);
      h.clock.now = h.clock.now.subtract(const Duration(days: 1));
      expect(h.app.clockNotice, isNull);
      h.wireGuard
        ..outage = true
        ..connected = false;
      await _elapse(tester, h, 9);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.clockNotice, startsWith('L’heure de ce PC a reculé'));
      h.app.dispose();
    });

    testWidgets('an interruption with a steady clock says nothing of it', (
      tester,
    ) async {
      final h = await _start(connected: true);
      h.wireGuard
        ..outage = true
        ..connected = false;
      await _elapse(tester, h, 60);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.clockNotice, isNull);
      h.app.dispose();
    });

    testWidgets('the page tells once a date that made the connection fail', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final h = await _start(wrongClock: true, killSwitch: false);
      h.app.language = AppLanguage.french;
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pump();
      h.api.deviceRefused = true;
      final connecting = h.app.quickConnect();
      await _elapse(tester, h, 10);
      await connecting;
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, h.app.clockNotice);
      expect(
        find.textContaining(
          RegExp('La date ou l’heure de ce (PC|Mac) semble fausse'),
        ),
        findsOneWidget,
      );
      expect(find.widgetWithText(OutlinedButton, 'Diagnostic'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(_second);
      h.app.dispose();
    });
  });

  testWidgets('the blocked page of macOS names the date and the way out', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final h = await _start(blocked: true, wrongClock: true);
    h.app.language = AppLanguage.french;
    await tester.pumpWidget(FuzeVpnApp(controller: h.app));
    await tester.pump();
    await tester.pump(_second);
    expect(
      find.textContaining(
        RegExp('La date ou l’heure de ce (PC|Mac) semble fausse'),
      ),
      findsOneWidget,
    );
    expect(
      find.textContaining('déconnectez le VPN, corrigez-la'),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(_second);
    h.app.dispose();
  });
}
