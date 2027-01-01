// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/main.dart';

import 'location_migration_test.dart' show frankfurt1, frankfurt2, testProfile;
import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';
import 'support/tray_menus.dart';

// An OpenVPN server change can lose its answer, outlive the application or be
// overtaken by another connection. These tests simulate the account's server:
// it alone knows where the device is.

const _paris = Location(
  id: 'paris-01',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

const _marker = StoredLocationMigration(
  migrationId: 'migration-1',
  deviceId: 'device-1',
  targetLocationId: 'frankfurt-02',
  userId: 'user-1',
);

const _notFound = ApiException(
  statusCode: 404,
  errorCode: 'not_found',
  observedHttpStatus: 404,
);

const _pending = ApiException(
  statusCode: 409,
  errorCode: 'location_migration_pending',
  observedHttpStatus: 409,
);

const _refused = ApiException(
  statusCode: 503,
  errorCode: 'target_unavailable',
  observedHttpStatus: 503,
);

const _down = ApiException(
  statusCode: 503,
  errorCode: 'server_error',
  observedHttpStatus: 503,
);

void main() {
  for (final launch in [true, false]) {
    for (final protocol in ['openvpn', 'wireguard']) {
      testWidgets('a failed migration GET keeps the plain destination '
          'recovered on a second read ($protocol, launch $launch)', (
        tester,
      ) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt2)
          ..listed = const [_paris, frankfurt1, frankfurt2]
          ..followFailure = _down;
        // The choice made to start the move has no later ordering tag.
        final store = _Store()
          ..owner = (accountId: testProfile.userId, deviceId: 'device-1')
          ..marker = _marker
          ..selected = frankfurt2.id
          ..killSwitchSetting = false
          ..autoConnect = launch
          ..protocol = protocol
          ..onReadChoice = () async => throw StateError('unreadable choice');
        final app = _app(server, store, _OpenVpn());
        try {
          await app.initialize();
          if (!launch) await app.quickConnect();
          await tester.pump();
          expect(server.polled, contains(_marker.migrationId));
          expect(server.requests, isEmpty);
          expect(server.at.id, frankfurt2.id);
          expect(store.selected, frankfurt2.id);
          expect(app.selectedLocation?.id, frankfurt2.id);
          expect(app.tunnelLocationId, frankfurt2.id);
        } finally {
          app.dispose();
        }
      });
    }
  }

  test('Connect can recover a saved OpenVPN server after the first '
      'inventory failed', () async {
    withHostPlatform(HostPlatform.macos);
    final server = _Server(at: frankfurt1)
      ..listed = const [_paris]
      ..devicesFailure = _down;
    final store = _Store()
      ..owner = (accountId: testProfile.userId, deviceId: 'device-1');
    final app = _app(server, store, _OpenVpn());
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.selectedLocation, isNull);
    server.devicesFailure = null;
    await app.quickConnect();
    expect(app.tunnelLocationId, frankfurt1.id);
    expect(server.requests, isEmpty);
  });

  for (final standby in [true, false]) {
    testWidgets('OpenVPN retries a missing inventory for a saved server '
        'outside discovery (standby $standby)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..listed = const [_paris]
        ..devicesFailure = _down;
      final store = _Store()
        ..owner = (accountId: testProfile.userId, deviceId: 'device-1')
        ..killSwitchSetting = standby;
      final openVpn = _OpenVpn()
        ..appliedKillSwitch = standby
        ..protectionActive = standby
        ..connected = true;
      final app = _app(server, store, openVpn);
      try {
        await app.initialize();
        await tester.pump(const Duration(seconds: 7));
        expect(app.activeProtocol, VpnProtocol.openVpn);
        openVpn.connected = false;
        for (var i = 0; i < 17; i++) {
          await tester.pump(const Duration(seconds: 1));
        }
        expect(app.selectedLocation, isNull);
        final reads = server.deviceReads;
        server.devicesFailure = null;
        for (var i = 0; i < 120 && openVpn.importCalls == 0; i++) {
          await tester.pump(const Duration(seconds: 1));
        }
        expect(server.deviceReads, greaterThan(reads));
        expect(server.requests, isEmpty);
        expect(openVpn.importCalls, 1);
        expect(app.tunnelLocationId, frankfurt1.id);
      } finally {
        app.dispose();
      }
    });
  }

  for (final scenario in ['launch', 'manual', 'after disconnect', 'retry']) {
    testWidgets('a failed protocol read cannot select Automatic ($scenario)', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final store = _Store()
        ..protocolFailures = scenario == 'retry' ? 2 : 1
        ..autoConnect = scenario == 'launch'
        ..killSwitchSetting = false;
      final openVpn = _OpenVpn()
        ..connected = scenario == 'after disconnect'
        ..appliedKillSwitch = false;
      final server = _Server(at: frankfurt1);
      final app = _app(server, store, openVpn);
      try {
        await app.initialize();
        if (scenario == 'after disconnect') {
          expect(app.activeProtocol, VpnProtocol.openVpn);
          await app.disconnectVpn();
        }
        if (scenario == 'retry') {
          await app.quickConnect();
          expect(app.errorMessage, contains('stockage'));
          expect(app.activeProtocol, isNull);
          expect(openVpn.importCalls, 0);
        }
        if (scenario == 'launch') {
          await tester.pump(const Duration(seconds: 2));
        } else {
          await app.quickConnect();
        }
        expect(server.registerStarted.isCompleted, isFalse);
        expect(store.protocolReads, scenario == 'retry' ? 3 : 2);
        expect(openVpn.importCalls, 1);
        expect(app.protocolPreference, VpnProtocolPreference.openVpn);
        expect(app.vpnProtocol, VpnProtocol.openVpn);
        expect(app.activeProtocol, VpnProtocol.openVpn);
      } finally {
        app.dispose();
      }
    });
  }

  testWidgets('a newer protocol write wins over the delayed launch read', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final gate = Completer<void>();
    final store = _Store()
      ..protocolFailures = 1
      ..protocolGate = gate
      ..autoConnect = true;
    final server = _Server(at: frankfurt1);
    final openVpn = _OpenVpn();
    final app = _app(server, store, openVpn);
    try {
      await app.initialize();
      await tester.pump(const Duration(seconds: 2));
      expect(store.protocolReads, 2);
      expect(server.registerStarted.isCompleted, isFalse);
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      gate.complete();
      await tester.pump();
      expect(store.protocol, 'wireguard');
      expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(openVpn.importCalls, 0);
    } finally {
      if (!gate.isCompleted) gate.complete();
      app.dispose();
    }
  });

  testWidgets('an unknown protocol waits for an explicit replacement', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final store = _Store()
      ..protocol = 'unknown'
      ..autoConnect = true;
    final server = _Server(at: frankfurt1);
    final openVpn = _OpenVpn();
    final app = _app(server, store, openVpn);
    try {
      await app.initialize();
      await tester.pump(const Duration(seconds: 3));
      await app.quickConnect();
      expect(app.errorMessage, contains('stockage'));
      expect(server.registerStarted.isCompleted, isFalse);
      expect(openVpn.importCalls, 0);
      await app.setProtocolPreference(VpnProtocolPreference.openVpn);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(store.protocol, 'openvpn');
    } finally {
      app.dispose();
    }
  });

  testWidgets('an unreadable protocol leaves Automatic available as a choice', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final store = _Store()..protocolFailures = 100;
    final app = _app(_Server(at: frankfurt1), store, _OpenVpn());
    try {
      await app.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump(const Duration(seconds: 1));
      expect(find.text('Protocole VPN : Statut indisponible'), findsOneWidget);
      expect(find.textContaining('stockage protégé'), findsOneWidget);
      app.selectSection(AppSection.settings);
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const ValueKey('settings-category-connection')),
      );
      await tester.pumpAndSettle();
      SegmentedButton<VpnProtocolPreference> selector() =>
          tester.widget(find.byType(SegmentedButton<VpnProtocolPreference>));
      expect(selector().selected, isEmpty);
      expect(find.byKey(const ValueKey('protocol-notice')), findsOneWidget);
      await tester.ensureVisible(find.text('Automatique'));
      await tester.tap(find.text('Automatique'));
      await tester.pumpAndSettle();
      expect(store.protocol, 'auto');
      expect(selector().selected, {VpnProtocolPreference.automatic});
      expect(find.byKey(const ValueKey('protocol-notice')), findsNothing);
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  group('reopened under the kill switch', () {
    for (final finished in [true, false]) {
      testWidgets('the automatic reconnection goes where the interrupted '
          'change does (finished meanwhile: $finished)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: finished ? frankfurt2 : frankfurt1)
          ..answers = [if (!finished) 'activating', 'ready'];
        final store = _Store()..marker = _marker;
        final openVpn = _OpenVpn()..protectionActive = true;
        final app = _app(server, store, openVpn);

        await app.initialize();
        if (!finished) {
          expect(app.vpnStatus, VpnStatus.blocked);
          expect(openVpn.importCalls, 0);
          server.at = frankfurt2;
          await tester.pump(const Duration(seconds: 2));
          await tester.pump();
        }

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, frankfurt2.id);
        expect(app.selectedLocation?.id, frankfurt2.id);
        expect(store.selected, frankfurt2.id);
        expect(server.requests, isEmpty);
        app.dispose();
      });
    }
  });

  for (final byHand in [true, false]) {
    testWidgets('a session recovered ${byHand ? 'by hand' : 'by itself'} after '
        'an offline launch resumes the interrupted change', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..offline = true
        ..answers = ['activating', 'ready'];
      final store = _Store()..marker = _marker;
      final openVpn = _OpenVpn();
      final app = _app(server, store, openVpn);
      await app.initialize();
      expect(app.savedSessionVerificationPending, isTrue);

      server.offline = false;
      if (byHand) {
        await app.retrySavedSessionVerification();
      } else {
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pump();
      }
      expect(app.profile, testProfile);
      expect(app.isLocationMigrationActive, isTrue);

      await app.toggleConnection();
      server.at = frankfurt2;
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(server.requests, isEmpty);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });
  }

  test('a Connect finishes an interrupted change before any other', () async {
    final server = _Server(at: frankfurt1)..answers = ['ready'];
    final store = _Store()..marker = _marker;
    final openVpn = _OpenVpn();
    final app = _ready(server, store, openVpn);
    addTearDown(app.dispose);
    server.at = frankfurt2;

    await app.toggleConnection();

    expect(server.requests, isEmpty);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, frankfurt2.id);
    expect(store.marker, isNull);
  });

  test('a server chosen since is asked for, not the interrupted one', () async {
    final server = _Server(at: frankfurt1);
    final store = _Store()..marker = _marker;
    final app = _ready(server, store, _OpenVpn());
    addTearDown(app.dispose);

    await app.prepareLocationChange(_paris);
    await app.toggleConnection();

    expect(server.requests, [_paris.id]);
    expect(app.isLocationMigrationActive, isTrue);
    expect(store.marker?.targetLocationId, _paris.id);
  });

  group('a change overtaken by another connection', () {
    for (final terminal in ['ready', 'missing']) {
      for (final scenario in ['listed', 'unlisted', 'newer choice', 'retry']) {
        testWidgets('a failed startup choice read preserves the newer server '
            '($terminal, $scenario)', (tester) async {
          withHostPlatform(HostPlatform.macos);
          final server = _Server(at: frankfurt1)..followFailure = _down;
          final store = _Store()..marker = _marker;
          final first = _app(server, store, _OpenVpn());
          await first.initialize();
          await first.prepareLocationChange(_paris);
          expect(store.selected, contains(_marker.migrationId));
          first.dispose();

          server
            ..at = frankfurt2
            ..followFailure = terminal == 'missing' ? _notFound : null
            ..answers = ['ready']
            ..nextMigrationId = 'migration-2';
          if (scenario == 'unlisted') {
            server.listed = const [frankfurt1, frankfurt2];
          }
          store.autoConnect = scenario == 'retry';
          final app = _app(server, store, _OpenVpn());
          try {
            store.onReadChoice = () async {
              if (scenario == 'retry') {
                store.onReadChoice = () async =>
                    throw PlatformException(code: 'storage_access_denied');
              } else if (scenario == 'newer choice') {
                store.onReadChoice = () async {
                  await app.prepareLocationChange(frankfurt1);
                };
              }
              throw PlatformException(code: 'storage_access_denied');
            };
            await app.initialize();
            if (scenario == 'retry') {
              expect(store.marker, _marker);
              expect(server.requests, isEmpty);
              expect(server.profileRequests, 0);
              expect(store.selected, contains(_paris.id));
              await tester.pump(const Duration(seconds: 2));
              await tester.pump();
              expect(server.requests, [_paris.id]);
              expect(store.marker?.targetLocationId, _paris.id);
            } else {
              expect(store.marker, isNull);
              expect(server.requests, isEmpty);
              if (scenario == 'unlisted') {
                expect(app.selectedLocation, isNull);
                server.listed = const [frankfurt1, frankfurt2, _paris];
                await app.refreshLocations();
              }
            }
            final wanted = scenario == 'newer choice' ? frankfurt1 : _paris;
            expect(app.realDeviceLocation, frankfurt2);
            expect(app.selectedLocation, wanted);
            expect(store.selected, contains(wanted.id));
          } finally {
            app.dispose();
          }
        });
      }
    }

    for (final scenario in [
      'same window',
      'restart',
      'newer choice',
      'temporary storage failure',
    ]) {
      testWidgets('a later choice survives returning to the account '
          '($scenario)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)..followFailure = _down;
        final store = _Store()..marker = _marker;
        var app = _app(server, store, _OpenVpn());
        await app.initialize();
        await tester.pump();
        expect(server.polled, [_marker.migrationId]);
        await app.prepareLocationChange(_paris);
        expect(app.selectedLocation, _paris);
        expect(store.selected, contains(_marker.migrationId));
        await app.signOut();
        expect(app.profile, isNull);
        if (scenario == 'restart') {
          app.dispose();
          app = _app(server, store, _OpenVpn());
          await app.initialize();
        }
        var choseDuringRead = false;
        if (scenario == 'newer choice') {
          store.onReadChoice = () async {
            await app.prepareLocationChange(frankfurt1);
            choseDuringRead = true;
          };
        } else if (scenario == 'temporary storage failure') {
          store.onReadChoice = () async => throw StateError('unreadable choice');
        }
        server
          ..at = frankfurt2
          ..followFailure = null
          ..answers = ['ready', 'ready'];
        bool? signedIn;
        unawaited(
          app
              .signIn(email: testProfile.email, password: 'synthetic')
              .then((value) => signedIn = value),
        );
        await tester.pump(const Duration(milliseconds: 500));
        await tester.pump();
        expect(signedIn, isTrue, reason: app.errorMessage);
        if (scenario == 'temporary storage failure') {
          expect(store.marker, _marker);
          expect(store.selected, contains(_paris.id));
          expect(server.polled, [_marker.migrationId]);
        }
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        final wanted = scenario == 'newer choice' ? frankfurt1 : _paris;
        expect(choseDuringRead, scenario == 'newer choice');
        expect(app.realDeviceLocation, frankfurt2);
        expect(app.selectedLocation, wanted);
        expect(store.selected, wanted.id);
        expect(store.marker, isNull);
        expect(server.requests, isEmpty);
        app.dispose();
      });
    }

    test('audit migration - old target missing when resumed, and the listed '
        'server stays', () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: _paris)..answers = ['ready'];
      final store = _Store()..marker = _marker;
      final app = _ready(server, store, _OpenVpn(), selected: _paris)
        ..locations = const [_paris, frankfurt1];
      addTearDown(app.dispose);

      await app.resumeLocationMigration();

      expect(app.isLocationMigrationActive, isFalse);
      expect(app.locationMigrationError, isNull);
      expect(app.selectedLocation, _paris);
      expect(app.realDeviceLocation, _paris);
      expect(store.marker, isNull);
      expect(store.selected, isNot(frankfurt2.id));
      expect(
        await app.prepareLocationChange(frankfurt1),
        LocationChangePreparation.selectedLocally,
      );
      expect(app.selectedLocation, frankfurt1);
    });

    test('an old unlisted saved destination follows the authenticated device',
        () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: _paris)
        ..listed = const [_paris, frankfurt1]
        ..answers = ['ready'];
      final store = _Store()
        ..selected = frankfurt2.id
        ..marker = _marker;
      final app = _app(server, store, _OpenVpn());
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.isLocationMigrationActive, isFalse);
      expect(app.selectedLocation, _paris);
      expect(store.selected, _paris.id);
      expect(store.marker, isNull);
    });

    for (final lateError in [false, true]) {
      testWidgets('a late marker response never replaces the next migration '
          '(not found: $lateError)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)..followFailure = _down;
        final store = _Store()..marker = _marker;
        final app = _ready(server, store, _OpenVpn());
        await app.resumeLocationMigration();
        final old = Completer<LocationMigration>();
        server
          ..followFailure = null
          ..nextMigrationId = 'migration-2'
          ..oldResponse = old;
        await tester.pump(const Duration(seconds: 2));
        expect(server.polled, ['migration-1', 'migration-1']);
        await app.prepareLocationChange(_paris);
        await app.toggleConnection();
        expect(store.marker?.migrationId, 'migration-2');
        if (lateError) {
          old.completeError(_notFound);
        } else {
          old.complete(server._change('ready', frankfurt2.id));
        }
        await tester.pump();
        expect(app.locationMigration?.migrationId, 'migration-2');
        expect(store.marker?.migrationId, 'migration-2');
        server.at = _paris;
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        expect(server.polled.last, 'migration-2');
        expect(app.tunnelLocationId, _paris.id);
        expect(store.marker, isNull);
        app.dispose();
      });
    }

    test('a later choice outlives a restart before the old marker is ready',
        () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)..followFailure = _down;
      final store = _Store()..marker = _marker;
      final first = _ready(server, store, _OpenVpn());
      await first.resumeLocationMigration();
      await first.prepareLocationChange(_paris);
      expect(first.selectedLocation, _paris);
      first.dispose();

      server
        ..at = frankfurt2
        ..followFailure = null
        ..answers = ['ready'];
      final second = _app(server, store, _OpenVpn());
      addTearDown(second.dispose);
      await second.initialize();
      expect(second.realDeviceLocation, frankfurt2);
      expect(second.selectedLocation, _paris);
      expect(store.selected, _paris.id);
      expect(store.marker, isNull);
      await second.toggleConnection();
      expect(server.requests, [_paris.id]);
    });

    for (final terminal in ['ready', 'missing']) {
      test('an unlisted later choice survives a $terminal marker', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)..followFailure = _down;
        final store = _Store()..marker = _marker;
        final first = _ready(server, store, _OpenVpn());
        await first.resumeLocationMigration();
        await first.prepareLocationChange(_paris);
        first.dispose();
        server
          ..at = frankfurt2
          ..followFailure = terminal == 'missing' ? _notFound : null
          ..listed = const [frankfurt1, frankfurt2]
          ..answers = ['ready'];
        final second = _app(server, store, _OpenVpn());
        addTearDown(second.dispose);
        await second.initialize();
        expect(second.realDeviceLocation, frankfurt2);
        expect(second.selectedLocation, isNull);
        expect(store.selected, contains(_paris.id));
        expect(store.marker, isNull);
        await second.quickConnect();
        expect(server.requests, isEmpty);
        expect(server.profileRequests, 0);
        server.listed = const [frankfurt1, frankfurt2, _paris];
        await second.refreshLocations();
        expect(second.selectedLocation, _paris);
        await second.quickConnect();
        expect(server.requests, [_paris.id]);
      });
    }

    for (final duringRead in [false, true]) {
      test('a choice outlives a marker read or a failed replacement '
          '(read pending: $duringRead)', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)..followFailure = _down;
        final store = _Store()..marker = _marker;
        final first = _ready(server, store, _OpenVpn());
        final chosen = duringRead ? _paris : frankfurt1;
        if (duringRead) {
          store.readGate = Completer<void>();
          final reading = first.resumeLocationMigration();
          await store.readStarted.future;
          await first.prepareLocationChange(chosen);
          store.readGate!.complete();
          await reading;
        } else {
          await first.resumeLocationMigration();
          await first.prepareLocationChange(_paris);
          server.failure = _refused;
          await first.quickConnect();
          expect(server.requests, [_paris.id]);
          await first.prepareLocationChange(chosen);
        }
        expect(first.selectedLocation, chosen);
        expect(store.marker, _marker);
        first.dispose();
        server
          ..at = frankfurt2
          ..followFailure = null
          ..failure = null
          ..answers = ['ready'];
        final second = _app(server, store, _OpenVpn());
        addTearDown(second.dispose);
        await second.initialize();
        expect(second.realDeviceLocation, frankfurt2);
        expect(second.selectedLocation, chosen);
        expect(store.selected, chosen.id);
        expect(store.marker, isNull);
      });
    }

    for (final connected in [true, false]) {
      test('a previous marker cannot overtake a new choice after a failed '
          'marker read or a lost POST (connected: $connected)', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)..followFailure = _down;
        final store = _Store()..marker = _marker;
        final first = _ready(server, store, _OpenVpn()..connected = connected)
          ..tunnelLocationId = connected ? frankfurt1.id : null;
        await first.resumeLocationMigration();
        expect(server.polled, ['migration-1']);
        server.failure = _down;
        store.readFails = !connected;
        final answer = await first.prepareLocationChange(_paris);
        if (connected) {
          expect(answer, LocationChangePreparation.confirmationRequired);
          await first.confirmLocationChange(_paris);
          expect(server.requests, [_paris.id]);
        } else {
          expect(answer, LocationChangePreparation.selectedLocally);
        }
        expect(store.selected, contains(_paris.id));
        first.dispose();
        store.readFails = false;
        server
          ..at = frankfurt2
          ..followFailure = null
          ..failure = null
          ..answers = ['ready'];
        final second = _app(server, store, _OpenVpn());
        addTearDown(second.dispose);
        await second.initialize();
        expect(second.realDeviceLocation, frankfurt2);
        expect(second.selectedLocation, _paris);
        expect(store.selected, _paris.id);
        expect(store.marker, isNull);
      });
    }

    test('a late 404 waits for the newer preference to commit', () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..oldResponse = Completer<LocationMigration>();
      final store = _Store()..marker = _marker;
      final app = _ready(server, store, _OpenVpn());
      addTearDown(app.dispose);
      final checking = app.resumeLocationMigration();
      await pumpEventQueue();
      expect(server.polled, ['migration-1']);
      final writing = Completer<void>();
      final release = Completer<void>();
      final writes = <String>[];
      store.onSaveChoice = (id) async {
        writes.add(id);
        if (!writing.isCompleted) writing.complete();
        await release.future;
      };
      final saving = app.prepareLocationChange(_paris);
      await writing.future;
      server.oldResponse!.completeError(_notFound);
      await pumpEventQueue();
      release.complete();
      expect(await saving, LocationChangePreparation.selectedLocally);
      await checking;
      expect(writes, hasLength(1));
      expect(app.selectedLocation, _paris);
      expect(store.selected, contains(_paris.id));
      expect(store.marker, isNull);
    });

    for (final duringRead in [false, true]) {
      test('a disconnected choice rechecks capabilities '
          '(during device read: $duringRead)', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1);
        final store = _Store();
        final app = _ready(server, store, _OpenVpn());
        addTearDown(app.dispose);
        final withdrawn = Location(
          id: _paris.id,
          city: _paris.city,
          countryCode: _paris.countryCode,
          displayName: _paris.displayName,
        );
        Future<void> withdraw() async {
          server.listed = [frankfurt1, withdrawn];
          await app.refreshLocations();
        }
        if (!duringRead) store.onSaveChoice = (_) => withdraw();
        await app.prepareLocationChange(_paris);
        if (duringRead) server.onDevices = withdraw;
        await app.quickConnect();
        expect(app.selectedLocation, withdrawn);
        expect(server.requests, isEmpty);
        expect(server.profileRequests, 0);
        expect(app.isLocationMigrationActive, isFalse);
      });
    }

    group('unlisted OpenVPN namesakes', () {
      const held = Location(
        id: 'source',
        city: 'Berlin',
        countryCode: 'DE',
        displayName: 'Central',
        supportedProtocols: {VpnProtocol.openVpn},
      );
      const offered = Location(
        id: 'target',
        city: 'Berlin',
        countryCode: 'DE',
        displayName: 'Central',
        supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      );

      test('numbers follow the current choice across protocols', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: held)..listed = const [offered];
        final app = _app(server, _Store()..selected = held.id, _OpenVpn());
        addTearDown(app.dispose);
        await app.initialize();
        for (final preference in VpnProtocolPreference.values) {
          await app.setProtocolPreference(preference);
          expect(app.protocolPreference, preference);
          expect(app.selectedLocation, held);
          expect(app.locationNames.name(held).title, 'Central #1');
          expect(app.locationNames.name(offered).title, 'Central #2');
          expect(
            app.orderedLocations.contains(held),
            preference == VpnProtocolPreference.openVpn,
          );
        }
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        expect(
          await app.prepareLocationChange(offered),
          LocationChangePreparation.selectedLocally,
        );
        expect(app.locationNames.name(offered).title, 'Central');
        expect(app.orderedLocations, [offered]);
        expect(server.requests, isEmpty);
      });

      for (final change in ['inventory failure', 'withdrawal', 'WireGuard']) {
        testWidgets('Connection and the only candidate differ after $change', (
          tester,
        ) async {
          withHostPlatform(HostPlatform.macos);
          tester.view.physicalSize = const Size(1280, 900);
          tester.view.devicePixelRatio = 1;
          addTearDown(tester.view.reset);
          final server = _Server(at: held)..listed = const [offered];
          final store = _Store()..selected = held.id;
          final app = _app(server, store, _OpenVpn());
          try {
            await tester.pumpWidget(FuzeVpnApp(controller: app));
            await tester.pumpAndSettle();
            expect(app.isInitialized, isTrue);
            expect(app.orderedLocations, contains(held));
            expect(app.locationNames.name(held).title, 'Central #1');
            if (change == 'WireGuard') {
              await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
              expect(app.vpnStatus, VpnStatus.disconnected);
              expect(app.selectedLocation, held);
            } else {
              await app.quickConnect();
              if (change == 'withdrawal') {
                server.at = const Location(
                  id: 'source',
                  city: 'Berlin',
                  countryCode: 'DE',
                  displayName: 'Central',
                );
              } else {
                server.devicesFailure = _down;
              }
              await app.refreshDevices();
              expect(app.locationNames.name(offered).title, 'Central #2');
              await app.refreshLocations();
              expect(app.vpnStatus, VpnStatus.connected);
              expect(app.tunnelLocation?.id, held.id);
            }
            expect(app.orderedLocations, [offered]);
            expect(app.preferredLocation(app.orderedLocations), offered);
            app.selectSection(AppSection.connection);
            await tester.pumpAndSettle();
            const active = 'Central #1, Berlin, Allemagne';
            const candidate = 'Central #2, Berlin, Allemagne';
            expect(find.text(active), findsOneWidget);
            app.selectSection(AppSection.locations);
            await tester.pumpAndSettle();
            expect(find.text('Choisir : $candidate'), findsOneWidget);
            final row = find.byKey(
              const ValueKey('location-select-country-DE'),
            );
            expect(tester.getSemantics(row).label, contains(candidate));
            final search = find.byKey(const ValueKey('location-search'));
            await tester.enterText(search, 'Central #2');
            await tester.pumpAndSettle();
            expect(
              find.byKey(const ValueKey('location-server-target')),
              findsOneWidget,
            );
            await tester.enterText(search, 'Central #1');
            await tester.pumpAndSettle();
            expect(
              find.byKey(const ValueKey('location-server-source')),
              findsNothing,
            );
            expect(server.requests, isEmpty);
          } finally {
            await tester.pumpWidget(const SizedBox.shrink());
            app.dispose();
          }
        });
      }
    });

    test('an unlisted held server can withdraw OpenVPN', () async {
      withHostPlatform(HostPlatform.macos);
      final held = Location(
        id: frankfurt1.id,
        city: frankfurt1.city,
        countryCode: frankfurt1.countryCode,
        displayName: frankfurt1.displayName,
        supportedProtocols: const {VpnProtocol.openVpn},
      );
      final server = _Server(at: held)..listed = const [_paris];
      final app = _app(server, _Store(), _OpenVpn());
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.selectedLocation, held);
      server.at = Location(
        id: held.id,
        city: held.city,
        countryCode: held.countryCode,
        displayName: held.displayName,
      );
      await app.refreshDevices();
      expect(app.selectedLocation, isNull);
      expect(app.orderedLocations.any((node) => node.id == held.id), isFalse);
      await app.quickConnect();
      expect(server.profileRequests, 0);
      expect(server.requests, isEmpty);
      server.at = held;
      await app.refreshDevices();
      expect(app.selectedLocation, held);
    });

    test('a refresh can withdraw the requested protocol under a dialog',
        () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final store = _Store();
      final app = _ready(server, store, openVpn);
      addTearDown(app.dispose);
      await app.prepareLocationChange(frankfurt2);
      server.listed = [
        frankfurt1,
        Location(
          id: frankfurt2.id,
          city: frankfurt2.city,
          countryCode: frankfurt2.countryCode,
          displayName: frankfurt2.displayName,
        ),
      ];
      await app.refreshLocations();
      await app.confirmLocationChange(frankfurt2);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.selectedLocation, frankfurt1);
      expect(store.selected, frankfurt1.id);
      expect(openVpn.connected, isTrue);
      expect(openVpn.disconnectCalls, 0);
      expect(openVpn.suspensions, 0);
      expect(server.requests, isEmpty);
    });

    test('a server removed while saving the intent is not contacted', () async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final store = _Store();
      final app = _ready(server, store, openVpn);
      addTearDown(app.dispose);
      await app.prepareLocationChange(frankfurt2);
      store.onSaveChoice = (id) async {
        if (id == frankfurt2.id) {
          server.listed = const [frankfurt1, _paris];
          await app.refreshLocations();
        }
      };
      await app.confirmLocationChange(frankfurt2);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.selectedLocation, frankfurt1);
      expect(store.selected, frankfurt1.id);
      expect(openVpn.suspensions + openVpn.disconnectCalls, 0);
      expect(server.requests, isEmpty);
    });

    test('an unlisted OpenVPN-only server stays selected until a refusal, '
        'including across launches', () async {
      withHostPlatform(HostPlatform.macos);
      final held = Location(
        id: frankfurt1.id,
        city: frankfurt1.city,
        countryCode: frankfurt1.countryCode,
        displayName: frankfurt1.displayName,
        supportedProtocols: const {VpnProtocol.openVpn},
      );
      final server = _Server(at: held)..listed = const [_paris];
      final store = _Store();
      final first = _app(server, store, _OpenVpn());
      await first.initialize();
      expect(first.selectedLocation, held);
      await first.refreshLocations();
      expect(first.selectedLocation, held);
      expect(first.orderedLocations, contains(held));
      await first.quickConnect();
      expect(first.tunnelLocationId, held.id);
      await first.refreshLocations();
      expect(first.selectedLocation, held);
      await first.disconnectVpn();
      server
        ..profileFailures = 1
        ..profileFailure = const ApiException(
          statusCode: 409,
          observedHttpStatus: 409,
          errorCode: 'server_full',
        );
      await first.quickConnect();
      await pumpEventQueue();
      expect(first.selectedLocation, isNull);
      expect(first.orderedLocations, isNot(contains(held)));
      first.dispose();
      final second = _app(server, store, _OpenVpn());
      addTearDown(second.dispose);
      await second.initialize();
      expect(second.selectedLocation, isNull);
      await second.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await second.setProtocolPreference(VpnProtocolPreference.openVpn);
      expect(second.selectedLocation, isNull);
      await second.quickConnect();
      expect(second.vpnStatus, isNot(VpnStatus.connected));
      expect(server.profileRequests, 2);
    });

    for (final protocol in VpnProtocol.values) {
      for (final connected in [true, false]) {
        for (final bound in [true, false]) {
          test('preparing ${protocol.name}, connected $connected, bound '
              '$bound, never mutates the account', () async {
            final server = _Server(at: frankfurt1);
            final native = _OpenVpn()..connected = connected;
            final app = _ready(server, _Store(), native)
              ..vpnProtocol = protocol
              ..activeProtocol = connected ? protocol : null
              ..currentDeviceId = bound ? 'device-1' : null;
            addTearDown(app.dispose);
            expect(
              await app.prepareLocationChange(frankfurt2),
              connected
                  ? LocationChangePreparation.confirmationRequired
                  : LocationChangePreparation.selectedLocally,
            );
            expect(app.selectedLocation, connected ? frankfurt1 : frankfurt2);
            expect(server.deviceReads, 0);
            expect(server.requests, isEmpty);
            expect(server.registerStarted.isCompleted, isFalse);
          });
        }
      }
    }

    for (final open in [true, false]) {
      testWidgets('a failed suspension restores the unlisted choice and its '
          'order across restart (OpenVPN: $open)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)
          ..listed = const [frankfurt1, frankfurt2];
        const previous = '{"version":1,"id":"paris-01","after":"migration-1"}';
        final store = _Store()
          ..protocol = open ? 'openvpn' : 'wireguard'
          ..selected = previous
          ..killSwitchSetting = false;
        final wireGuard = _WireGuard()
          ..connected = !open
          ..appliedKillSwitch = false
          ..failDisconnect = true;
        final openVpn = _OpenVpn()
          ..connected = open
          ..appliedKillSwitch = false
          ..failDisconnect = true;
        final app = AppController(
          api: server,
          store: store,
          wireguard: wireGuard,
          openVpn: openVpn,
          window: ProbeWindow(),
          updates: _NoUpdates(),
        );
        try {
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.selectedLocation, isNull);
          await app.prepareLocationChange(frankfurt2);
          final change = app.confirmPreparedLocationChange();
          for (var i = 0; i < 10; i++) {
            await tester.pump(const Duration(milliseconds: 200));
          }
          await change;
          expect(openVpn.disconnectCalls + wireGuard.disconnectCalls, 1);
          expect(app.vpnStatus, VpnStatus.connected);
          expect(server.requests, isEmpty);
          expect(server.registerStarted.isCompleted, isFalse);
          expect(store.selected, previous);
        } finally {
          app.dispose();
        }
        server.listed = const [frankfurt1, frankfurt2, _paris];
        store.autoConnect = true;
        final reopened = _app(server, store, _OpenVpn());
        try {
          await reopened.initialize();
          if (open) {
            expect(server.requests, [_paris.id]);
          } else {
            expect(reopened.tunnelLocationId, _paris.id);
          }
        } finally {
          reopened.dispose();
        }
      });

      test('a refused suspension restores the previous durable choice '
          '(OpenVPN: $open)', () async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1);
        final store = _Store();
        final openVpn = _OpenVpn()
          ..connected = open
          ..failDisconnect = true;
        final wireGuard = _WireGuard()
          ..connected = !open
          ..failDisconnect = true;
        final app = _ready(server, store, openVpn, wireGuard: wireGuard)
          ..killSwitchEnabled = false
          ..vpnStatus = VpnStatus.connected
          ..tunnelLocationId = frankfurt1.id;
        if (!open) {
          app
            ..vpnProtocol = VpnProtocol.wireGuard
            ..protocolPreference = VpnProtocolPreference.wireGuard
            ..activeProtocol = VpnProtocol.wireGuard;
        }
        addTearDown(app.dispose);
        await app.prepareLocationChange(frankfurt2);
        await app.confirmPreparedLocationChange();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(store.selected, frankfurt1.id);
        expect(server.requests, isEmpty);
        expect(server.registerStarted.isCompleted, isFalse);
      });

      for (final kill in [true, false]) {
        test('a failed store keeps the source tunnel up (OpenVPN: $open, '
            'kill switch: $kill)', () async {
          withHostPlatform(HostPlatform.macos);
          final server = _Server(at: frankfurt1);
          final store = _Store()..refuseChoice = frankfurt2.id;
          final openVpn = _OpenVpn()..connected = open;
          final wireGuard = _WireGuard()..connected = !open;
          final app = _ready(server, store, openVpn, wireGuard: wireGuard)
            ..killSwitchEnabled = kill
            ..vpnStatus = VpnStatus.connected
            ..tunnelLocationId = frankfurt1.id;
          if (!open) {
            app
              ..vpnProtocol = VpnProtocol.wireGuard
              ..protocolPreference = VpnProtocolPreference.wireGuard
              ..activeProtocol = VpnProtocol.wireGuard;
          }
          addTearDown(app.dispose);
          await app.prepareLocationChange(frankfurt2);
          await app.confirmPreparedLocationChange();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, frankfurt1.id);
          expect(app.selectedLocation, frankfurt1);
          expect(app.errorMessage, isNotEmpty);
          expect(store.selected, frankfurt1.id);
          expect(server.requests, isEmpty);
          expect(server.registerStarted.isCompleted, isFalse);
          expect(openVpn.suspensions + wireGuard.suspendCalls, 0);
          expect(openVpn.disconnectCalls + wireGuard.disconnectCalls, 0);
        });
      }
    }

    test('is forgotten when resumed, and the listed server stays', () async {
      final server = _Server(at: _paris)..answers = ['ready'];
      final store = _Store()..marker = _marker;
      final app = _ready(server, store, _OpenVpn(), selected: _paris);
      addTearDown(app.dispose);

      await app.resumeLocationMigration();

      expect(app.isLocationMigrationActive, isFalse);
      expect(app.locationMigrationError, isNull);
      expect(app.selectedLocation, _paris);
      expect(app.realDeviceLocation, _paris);
      expect(store.marker, isNull);
      expect(store.selected, isNot(frankfurt2.id));
    });

    for (final answer in ['ready', null]) {
      test('leaves its destination available for a new request '
          '(answer: $answer)', () async {
        final server = _Server(at: _paris)..answers = [?answer];
        final store = _Store()..marker = _marker;
        final openVpn = _OpenVpn();
        final app = _ready(server, store, openVpn, selected: _paris);
        addTearDown(app.dispose);

        await app.prepareLocationChange(frankfurt2);
        await app.toggleConnection();

        expect(server.requests, [frankfurt2.id]);
        expect(app.isLocationMigrationActive, isTrue);
        expect(openVpn.importCalls, 0);
      });
    }

    testWidgets('a failed sign-in releases the inventory and resumes the '
        'same device migration', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final devices = Completer<void>();
      final poll = Completer<LocationMigration>();
      final server = _Server(at: frankfurt1)
        ..oldResponse = poll
        ..onDevices = () => devices.future;
      final change = server._change('draining', frankfurt2.id);
      final app = _ready(server, _Store(), _OpenVpn())
        ..locationMigration = change;
      try {
        final inventory = app.refreshDevices();
        final following = app.pollLocationMigrationNow();
        await tester.pump();
        expect(server.deviceReads, 1);
        expect(server.polled, [change.migrationId]);
        server.offline = true;
        final signedIn = await app.signIn(
          email: 'synthetic@example.invalid',
          password: 'synthetic',
        );
        expect(signedIn, isFalse);
        expect(app.isPollingLocationMigration, isFalse);
        expect(app.isLoadingDevices, isFalse);

        server
          ..offline = false
          ..oldResponse = null
          ..answers = ['activating'];
        devices.complete();
        poll.complete(server._change('ready', frankfurt2.id));
        await Future.wait([inventory, following]);
        expect(app.locationMigration, same(change));
        await tester.pump(const Duration(seconds: 2));
        expect(server.polled, [change.migrationId, change.migrationId]);
        expect(app.locationMigration?.status, LocationMigrationStatus.activating);
      } finally {
        app.dispose();
      }
    });

    test('a missing marker needs no access token', () async {
      final server = _Server(at: frankfurt1);
      final store = _Store();
      final app = _ready(server, store, _OpenVpn());
      addTearDown(app.dispose);

      await app.resumeLocationMigration();

      expect(store.readStarted.isCompleted, isTrue);
      expect(store.tokenReads, 0);
      expect(server.polled, isEmpty);
    });

    test('enrollment invalidates a marker waiting for its token', () async {
      final server = _Server(at: frankfurt1);
      final store = _Store()..marker = _marker;
      final app = _ready(server, store, _OpenVpn(), selected: _paris)
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard;
      addTearDown(app.dispose);
      final reading = Completer<void>();
      final release = Completer<void>();
      store.onNextToken = () {
        reading.complete();
        return release.future;
      };

      final resuming = app.resumeLocationMigration();
      await reading.future;
      try {
        await app.toggleConnection();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(store.marker, isNull);
      } finally {
        release.complete();
        await resuming;
      }

      expect(server.polled, isEmpty);
      expect(app.tunnelLocationId, _paris.id);
    });

    test('is forgotten as soon as WireGuard enrolls the device', () async {
      final server = _Server(at: frankfurt1);
      final store = _Store()..marker = _marker;
      final app = _ready(server, store, _OpenVpn(), selected: _paris)
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard;
      addTearDown(app.dispose);

      await app.toggleConnection();

      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, _paris.id);
      expect(store.marker, isNull);
    });

    test('stays when the enrollment was answered to another account', () async {
      final server = _Server(at: frankfurt1);
      final store = _Store();
      final app = _ready(server, store, _OpenVpn(), selected: _paris)
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard;
      addTearDown(app.dispose);
      server.registerGate = Completer<void>();

      final connecting = app.toggleConnection();
      await server.registerStarted.future;
      final leaving = app.signOut();
      await pumpEventQueue();
      store.marker = _marker;
      server.registerGate!.complete();
      await connecting;
      await leaving;

      expect(store.marker, _marker);
    });
  });

  group('a change this run asked for, ready before the device list', () {
    testWidgets('ends once the list follows', (tester) async {
      final server = _Server(at: frankfurt1)..status = 'ready';
      final openVpn = _OpenVpn();
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.toggleConnection();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(openVpn.importCalls, 0);

      server.at = frankfurt2;
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });

    testWidgets('never shows a server the list denies', (tester) async {
      final server = _Server(at: frankfurt1)..status = 'ready';
      final openVpn = _OpenVpn();
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.toggleConnection();
      for (var attempt = 0; attempt < 4; attempt++) {
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
      }
      expect(app.isLocationMigrationActive, isFalse);
      expect(app.selectedLocation, frankfurt1);
      expect(app.realDeviceLocation, frankfurt1);
      expect(openVpn.importCalls, 0);
      expect(app.locationMigrationError, isNotNull);
      app.dispose();
    });
  });

  group('a request whose answer is lost', () {
    test('is remembered before it leaves', () async {
      final server = _Server(at: frankfurt1);
      final store = _Store();
      final app = _ready(server, store, _OpenVpn()..connected = true);
      addTearDown(app.dispose);
      String? durable;
      server.onRequest = () => durable = store.selected;

      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();

      expect(durable, frankfurt2.id);
      // It is only a wish until the server has moved the device.
      expect(app.selectedLocation, frankfurt1);
    });

    for (final moved in [true, false]) {
      test('is never undone by the next connection (device moved: $moved)',
          () async {
        final server = _Server(at: frankfurt1)
          ..failure = const SocketException('synthetic');
        final store = _Store();
        final openVpn = _OpenVpn()..connected = true;
        final app = _ready(server, store, openVpn);
        addTearDown(app.dispose);
        await app.prepareLocationChange(frankfurt2);
        await app.confirmPreparedLocationChange();
        expect(app.vpnStatus, VpnStatus.blocked);

        server.failure = null;
        if (moved) server.at = frankfurt2;
        await app.retryConnection();

        expect(server.requests.toSet(), {frankfurt2.id});
        expect(server.requests, hasLength(moved ? 1 : 2));
        expect(store.selected, frankfurt2.id);
        expect(app.vpnStatus, moved ? VpnStatus.connected : VpnStatus.blocked);
        expect(app.tunnelLocationId, moved ? frankfurt2.id : null);
      });
    }

    test('leaves the choice as it was after a refusal', () async {
      final server = _Server(at: frankfurt1)
        ..failure = _refused;
      final store = _Store();
      final app = _ready(server, store, _OpenVpn()..connected = true);
      addTearDown(app.dispose);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      expect(app.selectedLocation, frankfurt1);
      expect(store.selected, frankfurt1.id);
    });
  });

  group('a change that fails once the tunnel is stopped', () {
    for (final host in HostPlatform.values) {
      testWidgets('connects again where the device stayed (${host.name})', (
        tester,
      ) async {
        withHostPlatform(host);
        final server = _Server(at: frankfurt1)..failure = _refused;
        final openVpn = _OpenVpn()..connected = true;
        final app = _ready(server, _Store(), openVpn);
        await app.prepareLocationChange(frankfurt2);
        await app.confirmPreparedLocationChange();
        expect(app.vpnStatus, VpnStatus.blocked);

        await tester.pump(_reconnectDelay);
        await tester.pump();

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, frankfurt1.id);
        expect(app.selectedLocation, frankfurt1);
        expect(
          app.errorMessage,
          'Le changement de serveur n’a pas pu être effectué.',
        );
        expect(server.requests, [frankfurt2.id]);
        app.dispose();
      });
    }

    testWidgets('connects at the destination when only the answer was lost', (
      tester,
    ) async {
      final server = _Server(at: frankfurt1)
        ..failure = const SocketException('synthetic');
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      server.onRequest = () => server.at = frankfurt2;
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      expect(app.vpnStatus, VpnStatus.blocked);

      await tester.pump(_reconnectDelay);
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      expect(app.errorMessage, isNull);
      expect(server.requests, [frankfurt2.id]);
      app.dispose();
    });

    testWidgets('leaves the reconnection to the change it could start again', (
      tester,
    ) async {
      final server = _Server(at: frankfurt1)
        ..failure = const SocketException('synthetic')
        ..answers = ['ready'];
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      server.failure = null;
      await tester.pump(_reconnectDelay);
      await tester.pump();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);

      server.at = frankfurt2;
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      await tester.pump(const Duration(minutes: 2));
      expect(openVpn.importCalls, 1);
      app.dispose();
    });

    testWidgets('is not followed by a connection after a Disconnect', (
      tester,
    ) async {
      final server = _Server(at: frankfurt1)..failure = _refused;
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await app.disconnectVpn();
      await tester.pump(const Duration(minutes: 2));
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(openVpn.importCalls, 0);
      expect(openVpn.protectionActive, isFalse);
      app.dispose();
    });

    testWidgets('waits for the user without the automatic reconnection', (
      tester,
    ) async {
      final server = _Server(at: frankfurt1)..failure = _refused;
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn)
        ..automaticReconnectEnabled = false;
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await tester.pump(const Duration(minutes: 2));
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canRetryConnection, isTrue);
      app.dispose();
    });
  });

  group('a change followed after its request that ends without a tunnel', () {
    Future<void> elapse(WidgetTester tester, int seconds) async {
      for (var i = 0; i < seconds; i++) {
        await tester.pump(const Duration(seconds: 1));
      }
    }

    void changes(
      String name, {
      required void Function(_Server server) request,
      required void Function(_Server server) end,
      required Location reaches,
      int seconds = 12,
      Duration clockStep = Duration.zero,
    }) {
      for (final host in HostPlatform.values) {
        for (final killSwitch in [true, false]) {
          testWidgets('$name (${host.name}, kill switch: $killSwitch)', (
            tester,
          ) async {
            withHostPlatform(host);
            var clock = DateTime.utc(2026, 12, 1);
            final server = _Server(at: frankfurt1);
            request(server);
            final openVpn = _OpenVpn()..connected = true;
            final store = _Store();
            final app = _ready(server, store, openVpn, now: () => clock)
              ..killSwitchEnabled = killSwitch;
            await app.prepareLocationChange(frankfurt2);
            await app.confirmPreparedLocationChange();
            expect(openVpn.connected, isFalse);
            expect(openVpn.protectionActive, killSwitch);
            expect(
              app.vpnStatus,
              killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
            );

            end(server);
            clock = clock.add(clockStep);
            await elapse(tester, seconds);

            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, reaches.id);
            expect(app.selectedLocation, reaches);
            expect(store.selected, reaches.id);
            expect(app.isLocationMigrationActive, isFalse);
            expect(
              app.errorMessage,
              reaches == frankfurt2
                  ? isNull
                  : 'Le changement de serveur n’a pas pu être effectué.',
            );
            // The attempts end with the tunnel they brought back.
            await elapse(tester, 120);
            expect(openVpn.importCalls, 1);
            app.dispose();
          });
        }
      }
    }

    changes(
      'connects again when the connection at the destination fails once',
      request: (_) {},
      end: (server) => server
        ..answers = ['ready']
        ..at = frankfurt2
        ..profileFailures = 1,
      reaches: frankfurt2,
    );
    changes(
      'connects again when no certificate can be signed at first',
      request: (_) {},
      end: (server) => server
        ..answers = ['ready']
        ..at = frankfurt2
        ..profileFailures = 1
        ..profileFailure = const ApiException(
          statusCode: 503,
          errorCode: 'openvpn_signer_unavailable',
          observedHttpStatus: 503,
        ),
      reaches: frankfurt2,
    );
    changes(
      'connects again where the list keeps the device, whatever the change '
      'says',
      request: (_) {},
      end: (server) => server.answers = ['ready'],
      seconds: 20,
      reaches: frankfurt1,
    );
    changes(
      'connects again where the device stayed when the service gives up',
      request: (_) {},
      end: (server) => server.answers = ['blocked'],
      reaches: frankfurt1,
    );
    changes(
      'connects again where the device stayed when the change is gone',
      request: (_) {},
      end: (_) {},
      reaches: frankfurt1,
    );
    changes(
      'connects again when an awaited arrival is followed by a failure',
      request: (server) => server.failure = _pending,
      end: (server) => server
        ..at = frankfurt2
        ..profileFailures = 1,
      reaches: frankfurt2,
    );
    changes(
      'connects again where the device stayed when an awaited change is '
      'refused at last',
      request: (server) => server.failure = _pending,
      end: (server) => server.failure = _refused,
      clockStep: const Duration(minutes: 3),
      reaches: frankfurt1,
    );

    testWidgets('keeps the reconnection while the device list is out of reach',
        (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      server
        ..answers = ['blocked']
        ..devicesFailure = _down;
      await elapse(tester, 20);
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);

      server.devicesFailure = null;
      await elapse(tester, 60);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt1.id);
      app.dispose();
    });

    testWidgets('gives a reconnection that asked for the change its attempts '
        'back', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..failure = const SocketException('synthetic');
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      server
        ..failure = null
        ..answers = ['ready'];
      await elapse(tester, 3);
      expect(server.requests, [frankfurt2.id, frankfurt2.id]);
      expect(app.isLocationMigrationActive, isTrue);

      server
        ..at = frankfurt2
        ..profileFailures = 2;
      await elapse(tester, 15);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      expect(server.requests, hasLength(2));
      app.dispose();
    });

    testWidgets('gives a Try again under the kill switch its attempts back', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..failure = const SocketException('synthetic');
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      server
        ..failure = null
        ..answers = ['blocked'];
      await app.retryConnection();
      expect(app.isLocationMigrationActive, isTrue);

      await elapse(tester, 12);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt1.id);
      app.dispose();
    });

    testWidgets('keeps the promise through a Try again while it waits', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)..failure = _pending;
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.blocked);
      server
        ..at = frankfurt2
        ..profileFailures = 1;
      await elapse(tester, 12);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });

    testWidgets('resumes no earlier server while the service carries it out', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)..failure = _pending;
      final openVpn = _OpenVpn()
        ..connected = true
        ..protectionActive = true;
      final app = _app(server, _Store(), openVpn);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await elapse(tester, 360);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(openVpn.replays, 0);

      server.at = frankfurt2;
      await elapse(tester, 12);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });

    testWidgets('goes on after a last connection that this Mac failed, when '
        'an automatic attempt asked for the change', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)
        ..failure = const SocketException('synthetic');
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      server
        ..failure = null
        ..answers = ['ready'];
      await elapse(tester, 3);
      expect(app.isLocationMigrationActive, isTrue);
      server.at = frankfurt2;
      openVpn.timeouts = 1;
      await elapse(tester, 15);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });

    testWidgets('comes back when the change ends before its own request', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)..answers = ['blocked'];
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      // The state read that follows the request outlasts the first poll.
      server.onRequest = () => openVpn.stateGate = Completer();
      final changing = app.confirmPreparedLocationChange();
      await elapse(tester, 4);
      expect(app.isConnectionBusy, isTrue);
      expect(app.isLocationMigrationActive, isFalse);
      openVpn.stateGate!.complete();
      openVpn.stateGate = null;
      await changing;
      await elapse(tester, 6);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt1.id);
      app.dispose();
    });

    for (final answer in ['blocked', null]) {
      testWidgets('stays disconnected after a Disconnect (answer: $answer)', (
        tester,
      ) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1);
        final openVpn = _OpenVpn()..connected = true;
        final app = _ready(server, _Store(), openVpn);
        await app.prepareLocationChange(frankfurt2);
        await app.confirmPreparedLocationChange();
        await app.disconnectVpn();
        server.answers = [?answer];
        await elapse(tester, 400);
        expect(app.isLocationMigrationActive, isFalse);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(openVpn.importCalls, 0);
        expect(openVpn.protectionActive, isFalse);
        app.dispose();
      });
    }

    testWidgets('waits for the user when no tunnel was up before it', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1)..answers = ['ready'];
      final openVpn = _OpenVpn();
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.toggleConnection();
      expect(app.isLocationMigrationActive, isTrue);
      server
        ..at = frankfurt2
        ..profileFailures = 1;
      await elapse(tester, 400);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canRetryConnection, isTrue);
      expect(openVpn.importCalls, 0);
      app.dispose();
    });
  });

  group('another server chosen while a change without identifier is awaited',
      () {
    for (final host in HostPlatform.values) {
      for (final killSwitch in [true, false]) {
        testWidgets('is connected to once the service allows it '
            '(${host.name}, kill switch: $killSwitch)', (tester) async {
          withHostPlatform(host);
          final server = _Server(at: frankfurt1)..failure = _pending;
          final openVpn = _OpenVpn()..connected = true;
          final app = _ready(server, _Store(), openVpn)
            ..killSwitchEnabled = killSwitch;
          await app.prepareLocationChange(frankfurt2);
          await app.confirmPreparedLocationChange();

          expect(
            await app.prepareLocationChange(_paris),
            LocationChangePreparation.selectedLocally,
          );
          // As the window does once the server is chosen.
          server.failure = _down;
          if (app.canRetryWhileBlocked) await app.retryConnection();
          expect(app.vpnStatus, isNot(VpnStatus.connected));

          server
            ..failure = null
            ..status = 'ready'
            ..onRequest = () => server.at = _paris;
          await tester.pump(const Duration(seconds: 10));
          await tester.pump(const Duration(seconds: 2));
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.tunnelLocationId, _paris.id);
          expect(server.requests.skip(1).toSet(), {_paris.id});
          app.dispose();
        });
      }
    }
  });

  for (final failure in const <Object>[_down, SocketException('synthetic')]) {
    testWidgets('a change confirmed after the tunnel was lost keeps the '
        'automatic attempts when it fails (${failure.runtimeType})', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()
        ..connected = true
        ..protectionActive = true;
      final app = _app(server, _Store(), openVpn);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(
        await app.prepareLocationChange(frankfurt2),
        LocationChangePreparation.confirmationRequired,
      );
      // Lost while the window asks to confirm the change.
      openVpn.connected = false;
      await app.checkTunnelHealthNow();
      while (app.vpnStatus == VpnStatus.connected) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.vpnStatus, VpnStatus.blocked);
      server.failure = failure;
      expect(
        await app.confirmLocationChange(frankfurt2),
        LocationChangePreparation.selectedLocally,
      );
      expect(app.canRetryWhileBlocked, isTrue);
      await app.retryConnection();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.locationMigrationError, isNotNull);

      // The window offers the next attempt at once as well.
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump();
      expect(find.text('Réessayer'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());

      server
        ..failure = null
        ..status = 'ready'
        ..onRequest = () => server.at = frankfurt2;
      for (var second = 0; second < 15; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.tunnelLocationId, frankfurt2.id);
      app.dispose();
    });
  }

  for (final (code, kind) in const [
    ('subscription_required', DeviceEnrollmentIssueKind.subscriptionRequired),
    (
      'email_verification_required',
      DeviceEnrollmentIssueKind.emailVerificationRequired,
    ),
  ]) {
    for (final killSwitch in [true, false]) {
      for (final awaited in [true, false]) {
        testWidgets('an account that the service refuses ($code) is told so '
            '(kill switch: $killSwitch, while awaited: $awaited)', (
          tester,
        ) async {
          withHostPlatform(HostPlatform.macos);
          var clock = DateTime.utc(2026, 12, 1);
          final refused = ApiException(
            statusCode: 403,
            errorCode: code,
            observedHttpStatus: 403,
          );
          final server = _Server(at: frankfurt1)
            ..failure = awaited ? _pending : refused;
          final openVpn = _OpenVpn()..connected = true;
          final app = _ready(server, _Store(), openVpn, now: () => clock)
            ..killSwitchEnabled = killSwitch;
          await app.prepareLocationChange(frankfurt2);
          await app.confirmPreparedLocationChange();
          if (awaited) {
            expect(app.locationMigrationError, isNotNull);
            server.failure = refused;
            clock = clock.add(const Duration(minutes: 3));
            await tester.pump(const Duration(seconds: 5));
            await tester.pump();
          }

          void expectRefused() {
            expect(
              app.vpnStatus,
              killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
            );
            expect(app.deviceEnrollmentIssue?.kind, kind);
            expect(app.locationMigrationError, isNull);
            expect(app.locationMigrationMessage, isNull);
            expect(app.reconnectsByItself, isFalse);
          }

          expectRefused();
          // Only the user can settle it.
          final requests = server.requests.length;
          await tester.pump(const Duration(minutes: 6));
          expectRefused();
          expect(server.requests, hasLength(requests));
          app.dispose();
        });
      }
    }
  }

  for (final (status, code, reads) in const [
    (400, 'invalid_location', 1),
    (404, 'not_found', 1),
    (503, 'target_unavailable', 1),
    (503, 'server_error', 0),
  ]) {
    for (final connected in [true, false]) {
      test('a refusal reads the locations again when the service may have '
          'withdrawn this one ($code, from a tunnel: $connected)', () async {
        final server = _Server(at: frankfurt1)
          ..failure = ApiException(
            statusCode: status,
            errorCode: code,
            observedHttpStatus: status,
          );
        final app = _ready(server, _Store(), _OpenVpn()..connected = connected);
        addTearDown(app.dispose);
        await app.prepareLocationChange(frankfurt2);
        if (reads > 0) server.listed = const [frankfurt1, _paris];

        await (connected
            ? app.confirmPreparedLocationChange()
            : app.toggleConnection());
        await pumpEventQueue();

        expect(server.requests, [frankfurt2.id]);
        expect(server.listReads, reads);
        expect(app.locations.contains(frankfurt2), reads == 0);
        expect(app.locationMigrationError, isNotNull);
      });
    }
  }

  for (final refusal in const [
    _notFound,
    ApiException(
      statusCode: 409,
      observedHttpStatus: 409,
      errorCode: 'server_full',
    ),
    ApiException(
      statusCode: 503,
      observedHttpStatus: 503,
      errorCode: 'capacity_unavailable',
    ),
  ]) {
    for (final killSwitch in [true, false]) {
      testWidgets('a refusal (${refusal.errorCode}) connects again on the '
          'server of the device, which is full and no longer listed '
          '(kill switch: $killSwitch)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final server = _Server(at: frankfurt1)
          ..failure = refusal
          ..listed = const [_paris];
        final openVpn = _OpenVpn()..connected = true;
        final app = _ready(server, _Store(), openVpn)
          ..killSwitchEnabled = killSwitch;
        await app.prepareLocationChange(frankfurt2);
        await app.confirmPreparedLocationChange();
        await tester.pump();
        expect(app.locations, const [_paris]);
        expect(app.selectedLocation, frankfurt1);

        await tester.pump(_reconnectDelay);
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        expect(app.tunnelLocationId, frankfurt1.id);
        app.dispose();
      });
    }
  }

  testWidgets('a Try again that fails still follows a failed server change', (
    tester,
  ) async {
    final server = _Server(at: frankfurt1)..failure = _refused;
    final openVpn = _OpenVpn()..connected = true;
    final app = _ready(server, _Store(), openVpn);
    await app.prepareLocationChange(frankfurt2);
    await app.confirmPreparedLocationChange();
    server.profileFailures = 1;
    await app.retryConnection();
    expect(app.vpnStatus, VpnStatus.blocked);

    await tester.pump(_reconnectDelay);
    await tester.pump();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, frankfurt1.id);
    expect(
      app.errorMessage,
      'Le changement de serveur n’a pas pu être effectué.',
    );
    // The change left the runtime nothing to replay.
    expect(openVpn.replays, 0);
    app.dispose();
  });

  testWidgets('a failed server change leaves no connection for later when the '
      'automatic reconnection is off', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final server = _Server(at: frankfurt1)..failure = _refused;
    final openVpn = _OpenVpn()..connected = true;
    final window = ProbeWindow();
    final store = _Store()..killSwitchSetting = false;
    final app = _app(server, store, openVpn, window: window);
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.connected);
    app.automaticReconnectEnabled = false;
    await app.prepareLocationChange(frankfurt2);
    await app.confirmPreparedLocationChange();
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(app.canDisconnectVpn, isFalse);

    app.automaticReconnectEnabled = true;
    await window.listener!(WindowsConnectivityEvent.networkAvailable);
    await tester.pump(const Duration(minutes: 1));
    expect(app.vpnStatus, VpnStatus.disconnected);
    expect(openVpn.importCalls, 0);
    app.dispose();
  });

  group('a session that ends under a followed change', () {
    /// Blocked by a change that goes on, its session refused meanwhile.
    Future<({_Server server, _OpenVpn openVpn, AppController app})> refused(
      WidgetTester tester, {
      bool automatic = true,
    }) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final store = _Store()
        ..owner = (accountId: testProfile.userId, deviceId: 'device-1');
      final app = _ready(server, store, openVpn)
        ..automaticReconnectEnabled = automatic;
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      expect(app.isLocationMigrationActive, isTrue);
      server.followFailure = const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(app.accountSessionExpired, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);
      server
        ..followFailure = null
        ..answers = ['activating'];
      return (server: server, openVpn: openVpn, app: app);
    }

    Future<void> signIn(WidgetTester tester, AppController app) async {
      bool? signedIn;
      unawaited(
        app
            .signIn(email: testProfile.email, password: 'synthetic')
            .then((value) => signedIn = value),
      );
      await tester.pump(const Duration(milliseconds: 500));
      await tester.pump();
      expect(signedIn, isTrue, reason: app.errorMessage);
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);
    }

    for (final automatic in [true, false]) {
      for (final (end, reaches) in [
        ('ready', frankfurt2),
        if (automatic) ('blocked', frankfurt1),
      ]) {
        testWidgets('lets the change connect after the sign-in (automatic '
            'reconnection: $automatic, $end)', (tester) async {
          final h = await refused(tester, automatic: automatic);
          await signIn(tester, h.app);
          h.server
            ..answers = [end]
            ..at = reaches;
          for (var second = 0; second < 12; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.app.tunnelLocationId, reaches.id);
          expect(h.openVpn.disconnectCalls, 0);
          h.app.dispose();
        });
      }
    }

    for (final automatic in [true, false]) {
      for (final (end, reaches) in const [
        ('ready', frankfurt2),
        ('blocked', frankfurt1),
      ]) {
        if (!automatic && end == 'blocked') continue;
        testWidgets('goes on to the server chosen before the sign-in '
            '(automatic reconnection: $automatic, $end)', (tester) async {
          final h = await refused(tester, automatic: automatic);
          expect(
            await h.app.prepareLocationChange(_paris),
            LocationChangePreparation.selectedLocally,
          );
          await signIn(tester, h.app);
          h.server
            ..answers = [end]
            ..at = reaches
            ..failure = _down;
          for (var second = 0; second < 8; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          // The service fails at first: only the server chosen is wanted.
          expect(h.app.vpnStatus, VpnStatus.blocked);
          expect(h.app.selectedLocation, _paris);
          expect(h.server.requests.skip(1), isNotEmpty);
          expect(h.server.requests.skip(1).toSet(), {_paris.id});
          if (!automatic) expect(h.app.canRetryConnection, isTrue);

          h.server
            ..failure = null
            ..status = 'ready'
            ..onRequest = () => h.server.at = _paris;
          if (!automatic) unawaited(h.app.retryConnection());
          for (var second = 0; second < 30; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.app.tunnelLocationId, _paris.id);
          expect(h.app.selectedLocation, _paris);
          expect(h.app.errorMessage, isNull);
          expect(h.openVpn.importCalls, 1);
          expect(h.openVpn.disconnectCalls, 0);
          h.app.dispose();
        });
      }
    }

    testWidgets('connects nothing after a Disconnect that failed', (
      tester,
    ) async {
      final h = await refused(tester);
      h.openVpn.failDisconnect = true;
      unawaited(h.app.disconnectVpn());
      await tester.pump(const Duration(seconds: 30));
      expect(h.app.isConnectionBusy, isFalse);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      await signIn(tester, h.app);
      h.server
        ..answers = ['ready']
        ..at = frankfurt2;
      await tester.pump(const Duration(minutes: 2));
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.openVpn.importCalls, 0);
      h.app.dispose();
    });
  });

  // Without the kill switch, nothing blocks while the server carries out the
  // change: only the connection that follows is left to stop.
  group('without the kill switch, a Disconnect during a change', () {
    for (final host in HostPlatform.values) {
      for (final awaited in [true, false]) {
        testWidgets('is offered and nothing connects afterwards '
            '(${host.name}, without identifier: $awaited)', (tester) async {
          withHostPlatform(host);
          final server = _Server(at: frankfurt1)
            ..failure = awaited ? _pending : null;
          final openVpn = _OpenVpn()..connected = true;
          final app = _ready(server, _Store(), openVpn)
            ..killSwitchEnabled = false;
          await app.prepareLocationChange(frankfurt2);
          await app.confirmPreparedLocationChange();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.reconnectsByItself, isTrue);
          expect(app.canDisconnectVpn, isTrue);

          await app.disconnectVpn();
          expect(app.reconnectsByItself, isFalse);
          expect(app.canDisconnectVpn, isFalse);
          server
            ..at = frankfurt2
            ..answers = ['ready'];
          for (var second = 0; second < 400; second++) {
            await tester.pump(const Duration(seconds: 1));
          }
          expect(app.isLocationMigrationActive, isFalse);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(openVpn.importCalls, 0);
          expect(openVpn.protectionActive, isFalse);
          app.dispose();
        });
      }
    }

    testWidgets('is in the window and in the menu bar', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final menus = recordTrayMenus(tester);
      tester.view.physicalSize = const Size(1280, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final app = _app(server, _Store()..killSwitchSetting = false, openVpn);
      await app.initialize();
      final tray = TrayController(app, window: TrayTestWindow());
      await tray.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump(const Duration(seconds: 1));
      const notice = ValueKey('connection-reconnects');
      expect(find.byKey(notice), findsNothing);

      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await tester.pump(const Duration(milliseconds: 500));
      expect(app.isLocationMigrationActive, isTrue);
      expect(menus.last, containsAll(['connection', 'disconnect']));
      await tester.tap(
        find.descendant(
          of: find.byKey(notice),
          matching: find.text('Déconnecter'),
        ),
      );
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.byKey(notice), findsNothing);
      expect(menus.last, isNot(contains('disconnect')));

      server
        ..at = frankfurt2
        ..answers = ['ready'];
      for (var second = 0; second < 30; second++) {
        await tester.pump(const Duration(seconds: 1));
      }
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(openVpn.importCalls, 0);
      await tester.pumpWidget(const SizedBox.shrink());
      tray.dispose();
      app.dispose();
    });
  });

  for (final verified in [true, false]) {
    testWidgets('an OpenVPN tunnel is not stopped without an account that can '
        'change servers (verified: $verified)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final server = _Server(at: frankfurt1);
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      if (verified) {
        server.devicesFailure = const ApiException(
          statusCode: 401,
          errorCode: 'unauthorized',
          observedHttpStatus: 401,
        );
      } else {
        app.profile = null;
      }
      await app.confirmPreparedLocationChange();
      await tester.pump(const Duration(seconds: 5));
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.connected, isTrue);
      expect(server.requests, isEmpty);
      expect(app.accountSessionExpired, verified);
      expect(
        app.errorMessage,
        'Le changement de serveur n’a pas pu être effectué.',
      );
      app.dispose();
    });
  }

  for (final failure in const <Object>[_down, SocketException('synthetic')]) {
    test('an OpenVPN tunnel is not stopped for a service that is '
        '${failure is SocketException ? 'out of reach' : 'down'}', () async {
      final server = _Server(at: frankfurt1)..devicesFailure = failure;
      final store = _Store();
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, store, openVpn);
      addTearDown(app.dispose);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.connected, isTrue);
      expect(app.selectedLocation, frankfurt1);
      expect(store.selected, frankfurt1.id);
      expect(server.requests, isEmpty);
      expect(
        app.errorMessage,
        'Le changement de serveur n’a pas pu être effectué.',
      );
    });
  }

  group('a change already in progress on the server', () {
    for (final connected in [true, false]) {
      testWidgets('is followed to its end (from a tunnel: $connected)', (
        tester,
      ) async {
        final server = _Server(at: frankfurt1)..failure = _pending;
        final openVpn = _OpenVpn()..connected = connected;
        final app = _ready(server, _Store(), openVpn);
        await app.prepareLocationChange(frankfurt2);
        await (connected
            ? app.confirmPreparedLocationChange()
            : app.toggleConnection());
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(
          app.locationMigrationError,
          startsWith('Un changement de serveur est déjà en cours'),
        );

        await tester.pump(const Duration(seconds: 5));
        await tester.pump();
        expect(openVpn.importCalls, 0);
        server.at = frankfurt2;
        await tester.pump(const Duration(seconds: 5));
        await tester.pump();

        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, frankfurt2.id);
        expect(app.locationMigrationError, isNull);
        expect(server.requests, [frankfurt2.id]);
        app.dispose();
      });
    }

    testWidgets('is asked for again when it lasts', (tester) async {
      final server = _Server(at: frankfurt1)..failure = _pending;
      final openVpn = _OpenVpn()..connected = true;
      var clock = DateTime.utc(2026, 12, 1);
      final app = _ready(server, _Store(), openVpn, now: () => clock);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();

      // The other change led nowhere: this request is accepted at last.
      server.failure = null;
      clock = clock.add(const Duration(minutes: 3));
      await tester.pump(const Duration(seconds: 5));
      await tester.pump();
      expect(server.requests, [frankfurt2.id, frankfurt2.id]);
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);
      app.dispose();
    });

    testWidgets('is no longer followed after a Disconnect', (tester) async {
      final server = _Server(at: frankfurt1)..failure = _pending;
      final openVpn = _OpenVpn()..connected = true;
      final app = _ready(server, _Store(), openVpn);
      await app.prepareLocationChange(frankfurt2);
      await app.confirmPreparedLocationChange();
      await app.disconnectVpn();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.locationMigrationError, isNull);

      server.at = frankfurt2;
      await tester.pump(const Duration(minutes: 3));
      await tester.pump();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(openVpn.importCalls, 0);
      expect(openVpn.protectionActive, isFalse);
      app.dispose();
    });
  });
}

/// The three seconds before the first automatic reconnection.
const _reconnectDelay = Duration(seconds: 3);

AppController _app(
  _Server server,
  _Store store,
  _OpenVpn openVpn, {
  ProbeWindow? window,
}) =>
    AppController(
      api: server,
      store: store,
      wireguard: _WireGuard(),
      openVpn: openVpn,
      window: window ?? ProbeWindow(),
      updates: _NoUpdates(),
    );

/// Signed in with OpenVPN chosen, connected when [openVpn] is.
AppController _ready(
  _Server server,
  _Store store,
  _OpenVpn openVpn, {
  Location selected = frankfurt1,
  DateTime Function()? now,
  _WireGuard? wireGuard,
}) =>
    AppController(
        api: server,
        store: store,
        wireguard: wireGuard ?? _WireGuard(),
        openVpn: openVpn..protectionActive = openVpn.connected,
        window: ProbeWindow(),
        updates: _NoUpdates(),
        now: now,
      )
      ..profile = testProfile
      ..locations = const [frankfurt1, frankfurt2, _paris]
      ..selectedLocation = selected
      ..currentDeviceId = 'device-1'
      ..devices = [server.device]
      ..realDeviceLocation = server.at
      ..isLoadingLocations = false
      ..openVpnRuntimeAvailable = true
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn
      ..vpnStatus = openVpn.connected
          ? VpnStatus.connected
          : VpnStatus.disconnected
      ..activeProtocol = openVpn.connected ? VpnProtocol.openVpn : null;

class _Server extends ProbeApi {
  _Server({required this.at});

  /// Where the server has the device.
  Location at;

  /// What it answers about a change, in order; unknown once exhausted.
  List<String> answers = [];

  /// The status of a change it accepts.
  String status = 'draining';
  Object? failure;
  Object? devicesFailure;

  /// Refuses to say how a change goes.
  Object? followFailure;
  final polled = <String>[];
  Completer<LocationMigration>? oldResponse;
  String nextMigrationId = 'migration-1';
  int profileRequests = 0;
  int deviceReads = 0;
  Future<void> Function()? onDevices;

  /// How many requests for an OpenVPN profile fail before one is answered.
  int profileFailures = 0;
  ApiException profileFailure = _down;
  void Function()? onRequest;
  Completer<void>? registerGate;
  final registerStarted = Completer<void>();

  /// The destination of every change it was asked for.
  final requests = <String>[];

  VpnDevice get device => VpnDevice(
    deviceId: 'device-1',
    name: 'FuzeVPN',
    location: at,
    createdAt: DateTime.utc(2026, 8, 20),
  );

  LocationMigration _change(
    String status,
    String target, {
    String id = 'migration-1',
  }) =>
      LocationMigration.fromJson({
        'migration_id': id,
        'device_id': 'device-1',
        'source_location_id': frankfurt1.id,
        'target_location_id': target,
        'status': status,
        'retry_after_seconds': 2,
      }, expectedDeviceId: 'device-1');

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-token');

  @override
  Future<UserProfile> me(String token) async {
    await super.me(token);
    return testProfile;
  }

  /// The locations it offers.
  List<Location> listed = const [frankfurt1, frankfurt2, _paris];
  int listReads = 0;

  @override
  Future<List<Location>> locations() async {
    listReads++;
    await super.locations();
    return listed;
  }

  @override
  Future<DeviceList> devices(String token) async {
    deviceReads++;
    if (onDevices case final callback?) {
      onDevices = null;
      await callback();
    }
    if (devicesFailure case final failure?) throw failure;
    return DeviceList(limit: 2, devices: [device]);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    if (!registerStarted.isCompleted) registerStarted.complete();
    await registerGate?.future;
    at = [frankfurt1, frankfurt2, _paris].firstWhere((l) => l.id == locationId);
    return DeviceConfiguration(
      deviceId: 'device-1',
      address: '10.0.0.2/32',
      dns: const ['10.0.0.1'],
      serverPublicKey: 'synthetic',
      endpoint: '198.51.100.1:51820',
      allowedIps: const ['0.0.0.0/0'],
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    profileRequests++;
    if (profileFailures > 0) {
      profileFailures--;
      throw profileFailure;
    }
    return OpenVpnActivation(
      deviceId: 'device-1',
      protocol: 'openvpn',
      certificatePem: 'synthetic',
      caCertificatePem: 'synthetic',
      tlsCryptV2ClientKey: 'synthetic',
      endpoint: '198.51.100.1',
      dns: const ['1.1.1.1'],
      address: '10.20.0.2/24',
      serverName: 'synthetic.openvpn.internal',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    requests.add(locationId);
    onRequest?.call();
    if (failure case final failure?) throw failure;
    return _change(status, locationId, id: nextMigrationId);
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    polled.add(migrationId);
    if (followFailure case final failure?) throw failure;
    if (migrationId == 'migration-2') {
      return _change('ready', _paris.id, id: migrationId);
    }
    if (oldResponse case final old?) return old.future;
    if (answers.isEmpty) throw _notFound;
    return _change(answers.removeAt(0), frankfurt2.id);
  }
}

class _Store extends ProbeStore {
  String selected = frankfurt1.id;
  String protocol = 'openvpn';
  int protocolReads = 0;
  int protocolFailures = 0;
  Completer<void>? protocolGate;
  String? refuseChoice;
  Future<void> Function(String id)? onSaveChoice;
  Future<void> Function()? onReadChoice;
  final readStarted = Completer<void>();
  Completer<void>? readGate;
  bool readFails = false;
  StoredLocationMigration? marker;
  String? savedToken = 'synthetic-token';
  int tokenReads = 0;
  Future<void> Function()? onNextToken;

  @override
  Future<String?> token() async {
    tokenReads++;
    if (onNextToken case final callback?) {
      onNextToken = null;
      await callback();
    }
    return savedToken;
  }
  @override
  Future<void> saveToken(String value) async => savedToken = value;
  @override
  Future<void> clearToken() async => savedToken = null;

  @override
  Future<String?> vpnProtocol() async {
    if (++protocolReads <= protocolFailures) {
      throw PlatformException(code: 'storage_access_denied');
    }
    final value = protocol;
    await protocolGate?.future;
    return value;
  }
  @override
  Future<void> saveVpnProtocol(String value) async => protocol = value;
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<String?> selectedLocation() async {
    final snapshot = selected;
    if (onReadChoice case final callback?) {
      onReadChoice = null;
      await callback();
    }
    return snapshot;
  }
  @override
  Future<void> saveSelectedLocation(String value) async {
    if (value == refuseChoice) throw StateError('synthetic store failure');
    if (onSaveChoice case final callback?) await callback(value);
    selected = value;
  }
  @override
  Future<String?> currentDeviceId() async => 'device-1';
  @override
  Future<StoredLocationMigration?> locationMigration() async {
    if (!readStarted.isCompleted) readStarted.complete();
    if (readGate case final gate?) await gate.future;
    if (readFails) throw StateError('synthetic marker read failure');
    return marker;
  }
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<void> clearLocationMigration() async => marker = null;
  @override
  Future<StealthCache?> stealthCache() async => null;
  @override
  Future<void> saveStealthCache(StealthCache value) async {}
  @override
  Future<void> clearStealthCache() async {}
}

class _WireGuard extends ProbeWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

class _OpenVpn extends ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;

  /// How many times the runtime was asked to replay its last connection.
  int replays = 0;

  @override
  Future<bool> reconnect() {
    replays++;
    return super.reconnect();
  }

  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
  int suspensions = 0;
  @override
  Future<void> suspendForMigration() async {
    suspensions++;
    connected = false;
  }

  /// How many connections get no answer before one works.
  int timeouts = 0;

  /// Holds the reads of the protection until it completes.
  Completer<void>? stateGate;

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (timeouts > 0) {
      timeouts--;
      throw PlatformException(code: 'openvpn_connection_timeout');
    }
    await super.importAndConnect(activation);
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    await stateGate?.future;
    return super.isNetworkProtectionActive();
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
