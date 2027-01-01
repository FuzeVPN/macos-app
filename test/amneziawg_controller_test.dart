// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show SizedBox;
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/dns_filter.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/main.dart' show FuzeVpnApp;

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'support/audit_fixtures.dart' as audit;
import 'support/desktop_platforms.dart';

const _deviceId = 'device-test';
const _publicKey = 'synthetic-amneziawg-public-key';
const _unauthorizedProfile = ApiException(
  statusCode: HttpStatus.unauthorized,
  observedHttpStatus: HttpStatus.unauthorized,
  errorCode: 'unauthorized',
);
const _localProfileFailure = ApiException(
  statusCode: HttpStatus.unauthorized,
  errorCode: 'unauthorized',
  localErrorCode: 'broker_unavailable',
);
const _revokedWireGuardKey = ApiException(
  statusCode: HttpStatus.conflict,
  observedHttpStatus: HttpStatus.conflict,
  errorCode: 'device_identity_revoked',
);
const _legacy = {VpnProtocol.wireGuard, VpnProtocol.openVpn};
const _advertised = {..._legacy, VpnProtocol.amneziaWg};
const _source = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _advertised,
);
const _sourceDualStack = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _advertised,
  amneziaWgDualStack: true,
);
const _target = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'DE',
  displayName: 'Target',
  supportedProtocols: _advertised,
);
const _sourceWithoutAmneziaWg = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _legacy,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('AUDIT-F61 a new attempt replaces the device quota card', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final api = _AmneziaApi()
      ..registerError = const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_limit',
      );
    final app = AppController(
      api: api,
      wireguard: _AmneziaWireGuard(),
      store: _AmneziaStore()
        ..killSwitchSetting = false
        ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true),
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await app.quickConnect();
      await tester.pumpAndSettle();
      expect(find.text('Retirez un appareil existant'), findsOneWidget);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      await tester.pumpAndSettle();
      expect(app.deviceEnrollmentIssue, isNull);
      expect(find.text('Retirez un appareil existant'), findsNothing);
      expect(
        find.text('Désactivez le tunnel fractionné pour utiliser AmneziaWG.'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  for (final connecting in [false, true]) {
    test(
      'a profile 401 requires passive sign-in (connecting $connecting)',
      () async {
        final api = _AmneziaApi()..amneziaProfile = true;
        final bridge = _AmneziaWireGuard();
        final store = _AmneziaStore()..deviceId = _deviceId;
        final app = await _initialize(api, bridge, store);
        api.onGet = () => throw _unauthorizedProfile;
        if (connecting) {
          await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
          await app.quickConnect();
        } else {
          await app.refreshDevices();
        }
        await pumpEventQueue();
        expect(app.profile, isNull);
        expect(store.deviceId, isNull);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.isLoadingDevices, isFalse);
        expect(app.isConnectionBusy, isFalse);
        expect(app.takeResumeConnectionAfterSignIn(), isFalse);
        expect(api.attachCalls, 0);
        expect(bridge.amneziaConnects, 0);
      },
    );
  }

  test('a local profile read failure keeps the session', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, _AmneziaWireGuard(), store);
    api.onGet = () => throw _localProfileFailure;
    await app.refreshDevices();
    expect(app.profile, isNotNull);
    expect(app.takeSignInPrompt(), isFalse);
    expect(store.deviceId, _deviceId);
  });

  for (final local in [false, true]) {
    test(
      'a refused profile release expires only a refused session (local $local)',
      () async {
        final api = _AmneziaApi()
          ..amneziaProfile = true
          ..revocationError = local
              ? _localProfileFailure
              : _unauthorizedProfile;
        final bridge = _AmneziaWireGuard();
        final store = _AmneziaStore()..deviceId = _deviceId;
        final app = await _initialize(api, bridge, store);
        await app.selectLocation(audit.target);
        await app.quickConnect();
        await pumpEventQueue();
        expect(api.revokeProfileCalls, 1);
        expect(app.profile != null, local);
        expect(store.deviceId, local ? _deviceId : null);
        expect(app.takeSignInPrompt(), !local);
        if (local) {
          expect(
            app.errorMessage,
            'Le changement de serveur n’a pas pu être effectué.',
          );
        }
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(bridge.amneziaResets, 0);
        expect(bridge.connectCalls, 0);
        expect(api.wireGuardRegistrations, 0);
        expect(api.amneziaProfile, isTrue);
      },
    );
  }

  for (final error in [
    _unauthorizedProfile,
    const ApiException(
      statusCode: HttpStatus.notFound,
      observedHttpStatus: HttpStatus.notFound,
      errorCode: 'not_found',
    ),
  ]) {
    test(
      'a late direct profile ${error.statusCode} cannot undo a newer refresh',
      () async {
        final api = _OverlappingDetailApi()
          ..legacyProfile = true
          ..includeProfileMetadata = false
          ..registerError = const ApiException(
            statusCode: HttpStatus.conflict,
            observedHttpStatus: HttpStatus.conflict,
            errorCode: 'device_location_locked',
          );
        final app = await _initialize(
          api,
          _AmneziaWireGuard(),
          _AmneziaStore()..deviceId = _deviceId,
        );
        final older = Completer<AmneziaWgProfile>();
        api.nextDetail = older;
        final connecting = app.quickConnect();
        await api.detailStarted.future;
        api.amneziaProfile = true;
        await app.refreshDevices();
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        older.completeError(error);
        await connecting;
        // The newer refresh stands: the profile it reported is the one
        // given back to lift the refusal, and no other profile is touched.
        expect(api.revokeProfileCalls, 1);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.profile, isNotNull);
        expect(app.takeSignInPrompt(), isFalse);
        expect(api.revokeOpenVpnCalls, 0);
      },
    );
  }

  test('a late detail 404 cannot undo a newer account refresh', () async {
    final api = _OverlappingDetailApi()
      ..legacyProfile = true
      ..includeProfileMetadata = false;
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AmneziaStore()..deviceId = _deviceId,
    );
    final older = Completer<AmneziaWgProfile>();
    api.nextDetail = older;
    final first = app.refreshDevices();
    await api.detailStarted.future;
    api.amneziaProfile = true;
    await app.refreshDevices();
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    older.completeError(
      const ApiException(
        statusCode: HttpStatus.notFound,
        observedHttpStatus: HttpStatus.notFound,
        errorCode: 'not_found',
      ),
    );
    await first;
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.isLoadingDevices, isFalse);
  });

  test('a connection that succeeds after its cancellation does not stop the '
      'next one', () async {
    final gate = Completer<void>();
    final bridge = _AmneziaWireGuard()..connectGate = gate;
    final app = await _initialize(
      _AmneziaApi()..amneziaProfile = true,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    final connecting = app.quickConnect();
    await bridge.amneziaStarted.future.timeout(const Duration(seconds: 3));
    final stopping = app.disconnectVpn();
    gate.complete();
    await Future.wait([connecting, stopping]);
    expect(app.vpnStatus, VpnStatus.disconnected);
    // Only the explicit stop.
    expect(bridge.disconnectCalls, 1);

    await app.quickConnect();
    await pumpEventQueue();
    expect(bridge.amneziaConnects, 2);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(bridge.disconnectCalls, 1);
  });

  test(
    'Devices includes this PC after its first AmneziaWG connection',
    () async {
      final api = _AmneziaApi()..additionalDevices = 1;
      final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
      expect(app.devices, hasLength(1));
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      app.selectSection(AppSection.devices);
      await pumpEventQueue();
      expect(app.devices.where(app.isCurrentDevice), hasLength(1));
      expect(app.deviceLimit - app.devices.length, 3);
    },
  );

  test(
    'AUDIT-P6 full AmneziaWG node is not offered when refresh fails',
    () async {
      final api = _AuditFullNode();
      final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      expect(app.selectedLocation?.id, _source.id);
      api.unavailable = true;
      await app.quickConnect();
      await pumpEventQueue();
      expect(
        app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.serverFull,
      );
      expect(api.locationReads, 1);
      expect(app.apiReachable, isFalse);
      expect(app.selectedLocation?.id, isNot(_source.id));
      expect(app.locations.any((item) => item.id == _source.id), isFalse);
    },
  );

  testWidgets('AUDIT-P5 a released profile must cancel its pending reconnect', (
    tester,
  ) async {
    final api = _AmneziaApi()..legacyProfile = true;
    final bridge = _AuditNoReplay();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: _AmneziaStore()..deviceId = _deviceId,
      window: audit.ProbeWindow(),
      openVpn: audit.ProbeOpenVpn(),
      updates: _NoUpdates(),
    );
    try {
      await app.initialize();
      app.killSwitchEnabled = false;
      app.automaticReconnectEnabled = true;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.attachCalls, 1);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      bridge.connected = false;
      bridge.protectionActive = false;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.activeProtocol, isNull);
      expect(app.requiresExplicitDisconnect, isFalse);
      // The user moves on to another server with WireGuard: the profile is
      // given back on the way, and nothing reconnects AmneziaWG behind it.
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(api.revokeProfileCalls, 1);
      expect(api.amneziaProfile, isFalse);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      await tester.pump(const Duration(seconds: 4));
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      final state = (
        api.attachCalls,
        bridge.reconnectCalls,
        api.amneziaProfile,
      );
      expect(state, (1, 0, false));
    } finally {
      app.dispose();
    }
  });

  test(
    'AUDIT-P3 a lost reply after native success does not revoke a new profile',
    () async {
      final api = _AmneziaApi();
      final bridge = _AuditLostReply();
      final app = await _initialize(api, bridge, _AmneziaStore());
      app.killSwitchEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(bridge.amneziaConnects, 1);
      expect(bridge.connected, isTrue);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
    },
  );

  test('AUDIT-P4 unsupported AmneziaWG alone does not advertise WireGuard', () {
    final node = Location.fromJson({
      'id': 'only-v4',
      'city': 'Paris',
      'country_code': 'FR',
      'display_name': 'test',
      'supported_protocols': ['amneziawg'],
      'protocol_capabilities': {
        'amneziawg': {
          'protocol_versions': ['4.0'],
          'supported_ip_families': ['ipv4'],
        },
      },
    });
    expect(node.supportedProtocols, isNot(contains(VpnProtocol.wireGuard)));
  });

  test(
    'AUDIT-P1 preserve the advertised profile on a failed detail read',
    () async {
      final api = _AmneziaApi()
        ..legacyProfile = true
        ..amneziaProfile = true
        ..onGet = () => throw const FormatException('details unavailable');
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(api, bridge, store);
      app.killSwitchEnabled = false;
      expect(app.devices.single.hasAmneziaWgProfile, isTrue);
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.profileReads, greaterThanOrEqualTo(2));
      expect(bridge.amneziaConnects, 1);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
      expect(api.amneziaProfile, isTrue);
    },
  );

  test(
    'AUDIT-P2 a connected server change gives the AmneziaWG profile back',
    () async {
      final api = _AmneziaApi()..amneziaProfile = true;
      final bridge = _AmneziaWireGuard()..available = false;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      app.killSwitchEnabled = false;
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.devices.single.hasAmneziaWgProfile, isTrue);
      final result = await app.prepareLocationChange(audit.target);
      expect(result, LocationChangePreparation.confirmationRequired);
      await app.confirmPreparedLocationChange();
      // Nobody removed anything by hand: the profile that held the old
      // server is gone and the same device now sits on the new one.
      expect(api.revokeProfileCalls, 1);
      expect(api.deviceLocation.id, audit.target.id);
      expect(app.pendingTargetLocation, isNull);
      expect(app.errorMessage, isNull);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.selectedLocation?.id, audit.target.id);
      expect(app.currentDeviceId, _deviceId);
    },
  );

  test('a server change under AmneziaWG attaches the profile again', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..targetAdvertised = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(api.attachCalls, 1);

    final result = await app.prepareLocationChange(_target);
    expect(result, LocationChangePreparation.confirmationRequired);
    await app.confirmPreparedLocationChange();

    expect(app.errorMessage, isNull);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 1);
    expect(api.deviceLocation.id, _target.id);
    expect(api.attachCalls, 2);
    expect(api.createCalls, 0);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(app.selectedLocation?.id, _target.id);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
    expect(store.deviceId, _deviceId);
  });

  test('a profile the server keeps stops the server change cleanly', () async {
    final api = _AmneziaApi()
      ..amneziaProfile = true
      ..failRevocation = true;
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    await app.selectLocation(audit.target);
    await app.quickConnect();

    expect(api.revokeProfileCalls, 1);
    expect(api.wireGuardRegistrations, 0);
    expect(bridge.connectCalls, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    // The message never asks the user to remove a profile.
    expect(
      app.errorMessage,
      'Le changement de serveur n’a pas pu être effectué.',
    );
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
  });

  test(
    'an unreadable profile detail without metadata is not an absence',
    () async {
      final api = _AmneziaApi()
        ..amneziaProfile = true
        ..includeProfileMetadata = false
        ..onGet = () => throw const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(
        api,
        bridge,
        _AmneziaStore()..deviceId = _deviceId,
      );
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(bridge.amneziaConnects, 1);
      expect(api.revokeProfileCalls, 0);
      expect(bridge.amneziaResets, 0);
    },
  );

  test('a profile restored by key survives a failed connection', () async {
    final api = _AmneziaApi()..acknowledgeCreation = false;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final store = _AmneziaStore();
    final app = await _initialize(api, bridge, store);
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
    expect(store.deviceId, _deviceId);
  });

  test('an unconfirmed native state prevents automatic withdrawal', () async {
    final api = _AmneziaApi();
    final bridge = _UnknownState()..failAmnezia = true;
    final app = await _initialize(api, bridge, _AmneziaStore());
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
  });

  test('the native engine and the catalogue both gate AmneziaWG', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(api, bridge, _AmneziaStore());

    // The catalogue stays as published; the missing engine hides the choice.
    expect(app.locations.first.supportedProtocols, _advertised);
    expect(app.amneziaWgAvailable, isFalse);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a refreshed catalogue adds and withdraws AmneziaWG', () async {
    final api = _AmneziaApi()..advertised = false;
    final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());

    expect(app.amneziaWgAvailable, isFalse);
    expect(app.locations.first.supportedProtocols, _legacy);
    expect(app.selectedLocation?.id, _source.id);

    api.advertised = true;
    await app.refreshLocations();
    expect(app.amneziaWgAvailable, isTrue);
    expect(app.locations.map((location) => location.id), [
      _source.id,
      audit.target.id,
    ]);
    expect(app.locations.first.supportedProtocols, _advertised);
    expect(
      app.locations.last.supportedProtocols,
      audit.target.supportedProtocols,
    );

    api.advertised = false;
    await app.refreshLocations();
    expect(app.amneziaWgAvailable, isFalse);
  });

  test('a brief node wait repeats the same enrollment', () async {
    final api = _AmneziaApi()..nodeWaits = 2;
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 3);
    expect(store.deviceId, _deviceId);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(bridge.amneziaConnects, 1);
  });

  for (final (wait, configure) in <(String, void Function(_AmneziaApi))>[
    ('the node', (api) => api.nodeWaits = 1),
    ('the activation', (api) => api.pendingOnCreation = true),
  ]) {
    test('a disconnect ends the wait for $wait at once', () async {
      final api = _AmneziaApi()..retryAfterSeconds = 5;
      configure(api);
      final bridge = _AmneziaWireGuard();
      final app = await _initialize(api, bridge, _AmneziaStore());
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(api.createCalls, 1);
      expect(app.isConnectionBusy, isTrue);

      await app.disconnectVpn().timeout(const Duration(seconds: 2));
      await connecting.timeout(const Duration(seconds: 2));

      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.requiresExplicitDisconnect, isFalse);
      expect(api.createCalls, 1);
      expect(api.profileReads, 0);
      expect(bridge.amneziaConnects, 0);
    });
  }

  test('a node that stays unavailable ends the attempt', () async {
    final api = _AmneziaApi()..nodeWaits = 3;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 3);
    expect(bridge.amneziaConnects, 0);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.nodeUnavailable,
    );
  });

  test('a location announcing IPv6 receives a dual-stack request', () async {
    final api = _AmneziaApi()..dualStackAnnounced = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [true]);
    expect(bridge.dualStackConnects, [true]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('an IPv4 announcement keeps the IPv4 request', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [false]);
    expect(bridge.dualStackConnects, [false]);
  });

  test('a lost IPv6 exit falls back to an IPv4 profile once', () async {
    final api = _AmneziaApi()
      ..dualStackAnnounced = true
      ..ipv6Unavailable = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    final catalogueReads = api.locationReads;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [true, false]);
    expect(api.locationReads, greaterThan(catalogueReads));
    expect(bridge.dualStackConnects, [false]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('a preparation refused with and without IPv6 does not start itself '
      'again', () async {
    withHostPlatform(HostPlatform.macos);
    final api = _BusyNodeApi()
      ..legacyProfile = true
      ..dualStackAnnounced = true
      ..ipv6Unavailable = true;
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AutomaticStore()..deviceId = _deviceId,
    );
    await Future<void>.delayed(const Duration(seconds: 2));

    expect(app.protocolPreference, VpnProtocolPreference.automatic);
    expect(api.dualStackRequests, [true, false]);
  });

  test('a dual-stack profile is read back instead of reduced', () async {
    // The announcement was withdrawn, so the request asks for IPv4 alone.
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..amneziaProfile = true
      ..dualStackProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    // The refused IPv4 request is not repeated: the profile the tunnel
    // receives is the stored dual-stack one.
    expect(api.dualStackRequests, [false]);
    expect(api.attachCalls, 1);
    expect(bridge.dualStackConnects, [true]);
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
  });

  test('the same key restores a dual-stack profile of an unknown device', () async {
    final api = _AmneziaApi()..dualStackProfile = true;
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.dualStackRequests, [false, true]);
    expect(api.profileReads, 0);
    expect(store.deviceId, _deviceId);
    expect(bridge.dualStackConnects, [true]);
  });

  test('a dual-stack profile without its IPv6 exit stays protected', () async {
    final api = _AmneziaApi()
      ..dualStackProfile = true
      ..ipv6Unavailable = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, _AmneziaStore());
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    // IPv4 is refused for this key and dual stack has no exit: no third try.
    expect(api.dualStackRequests, [false, true]);
    expect(bridge.amneziaConnects, 0);
    expect(app.activeProtocol, isNull);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test(
    'the first enrollment persists the device before polling activation',
    () async {
      final api = _AmneziaApi()..pendingOnCreation = true;
      final store = _AmneziaStore();
      final bridge = _AmneziaWireGuard();
      final app = await _initialize(api, bridge, store);
      api.onGet = () {
        expect(store.deviceId, _deviceId);
        expect(bridge.amneziaConnects, 0);
      };

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();

      expect(api.createCalls, 1);
      expect(api.profileReads, 1);
      expect(api.attachCalls, 0);
      expect(store.deviceId, _deviceId);
      expect(store.preferredProtocol, 'amneziawg');
      expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(bridge.amneziaConnects, 1);
      expect(bridge.connectCalls, 0);
    },
  );

  test(
    'attach and release preserve the logical device and its WireGuard profile',
    () async {
      final api = _AmneziaApi()..legacyProfile = true;
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard();
      final app = await _initialize(api, bridge, store);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(api.createCalls, 0);
      expect(api.attachCalls, 1);
      expect(app.activeProtocol, VpnProtocol.amneziaWg);
      expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

      // Leaving for a server without AmneziaWG, with WireGuard.
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
      await app.selectLocation(audit.target);
      await app.quickConnect();
      expect(api.revokeProfileCalls, 1);
      expect(api.revoked, isFalse);
      expect(bridge.amneziaResets, 1);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.currentDeviceId, _deviceId);
      expect(app.devices.single.hasWireGuardProfile, isTrue);
      expect(store.deviceId, _deviceId);
    },
  );

  test('switches protocols on the same device at the account limit', () async {
    final api = _AmneziaApi()
      ..amneziaProfile = true
      ..includeProfileMetadata = false
      ..additionalDevices = 4;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(api, bridge, store);
    expect(app.devices, hasLength(app.deviceLimit));

    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.wireGuardDeviceIds, [_deviceId]);

    await app.disconnectVpn();
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.amneziaWg);
    expect(api.attachCalls, 1);

    await app.disconnectVpn();
    await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(bridge.wireGuardDeviceIds, [_deviceId, _deviceId]);
    expect(api.wireGuardAttachments.map((call) => call.deviceId), [
      _deviceId,
      _deviceId,
    ]);
    expect(api.wireGuardRegistrations, 0);
    expect(api.createCalls, 0);
    expect(api.revokeProfileCalls, 0);
    expect(api.revoked, isFalse);
    expect(api.amneziaProfile, isTrue);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
    expect(app.currentDeviceId, _deviceId);
    expect(store.deviceId, _deviceId);
  });

  test('detects an AmneziaWG profile from the device catalogue', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final bridge = _AmneziaWireGuard()..available = false;
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    expect(api.profileReads, 0);

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardAttachments.single.deviceId, _deviceId);
    expect(api.wireGuardRegistrations, 0);
    expect(api.revokeProfileCalls, 0);
  });

  test('another server is reached by giving the profile back first', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    final bridge = _AmneziaWireGuard();
    final app = await _initialize(
      api,
      bridge,
      _AmneziaStore()..deviceId = _deviceId,
    );
    await app.selectLocation(audit.target);
    expect(app.selectedLocation?.id, audit.target.id);

    await app.quickConnect();

    expect(app.errorMessage, isNull);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(api.revokeProfileCalls, 1);
    expect(api.wireGuardRegistrations, 1);
    expect(api.deviceLocation.id, audit.target.id);
    expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
    expect(app.currentDeviceId, _deviceId);
  });

  for (final (status, code, message) in [
    (
      HttpStatus.notFound,
      'not_found',
      'Le profil WireGuard ne peut pas être ajouté à cet appareil.',
    ),
    (
      HttpStatus.conflict,
      'wireguard_profile_exists',
      'Cet appareil possède déjà un profil WireGuard associé à une autre clé.',
    ),
    (
      HttpStatus.conflict,
      'device_location_locked',
      'Le changement de serveur est en cours. Réessayez dans quelques instants.',
    ),
    (
      HttpStatus.conflict,
      'location_migration_pending',
      'Le changement de serveur est en cours. Réessayez dans quelques instants.',
    ),
  ]) {
    test('an attachment failure preserves the device ($code)', () async {
      final api = _AmneziaApi()..amneziaProfile = true;
      api.attachmentErrors.add(
        ApiException(
          statusCode: status,
          observedHttpStatus: status,
          errorCode: code,
        ),
      );
      final bridge = _AmneziaWireGuard();
      final store = _AmneziaStore()..deviceId = _deviceId;
      final app = await _initialize(api, bridge, store);

      await app.quickConnect();

      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.deviceEnrollmentIssue?.message, message);
      expect(api.wireGuardAttachments.single.deviceId, _deviceId);
      expect(api.wireGuardRegistrations, 0);
      expect(api.revokeProfileCalls, 0);
      expect(api.revokeOpenVpnCalls, 0);
      expect(api.revoked, isFalse);
      expect(api.amneziaProfile, isTrue);
      expect(bridge.wireGuardResets, 0);
      expect(bridge.amneziaResets, 0);
      expect(bridge.connectCalls, 0);
      expect(store.deviceId, _deviceId);
      expect(app.currentDeviceId, _deviceId);
    });
  }

  test('a revoked WireGuard key retries the same attachment once', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    api.attachmentErrors.add(_revokedWireGuardKey);
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, bridge, store);

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardAttachments.map((call) => call.deviceId), [
      _deviceId,
      _deviceId,
    ]);
    expect(
      api.wireGuardAttachments.first.publicKey,
      isNot(api.wireGuardAttachments.last.publicKey),
    );
    expect(api.wireGuardRegistrations, 0);
    expect(api.revokeProfileCalls, 0);
    expect(api.revoked, isFalse);
    expect(bridge.wireGuardResets, 1);
    expect(bridge.amneziaResets, 0);
    expect(store.deviceId, _deviceId);
  });

  test('a second refused key ends the attachment attempt', () async {
    final api = _AmneziaApi()..amneziaProfile = true;
    api.attachmentErrors.addAll([
      _revokedWireGuardKey,
      _revokedWireGuardKey,
    ]);
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()..deviceId = _deviceId;
    final app = await _initialize(api, bridge, store);

    await app.quickConnect();

    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(api.wireGuardAttachments, hasLength(2));
    expect(api.wireGuardRegistrations, 0);
    expect(bridge.wireGuardResets, 1);
    expect(bridge.connectCalls, 0);
    expect(store.deviceId, _deviceId);
  });

  test('a WireGuard-only device keeps using the registration path', () async {
    final api = _AmneziaApi()..legacyProfile = true;
    final app = await _initialize(
      api,
      _AmneziaWireGuard(),
      _AmneziaStore()..deviceId = _deviceId,
    );

    await app.quickConnect();

    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(api.wireGuardRegistrations, 1);
    expect(api.wireGuardAttachments, isEmpty);
  });

  test(
    'a failed AmneziaWG connection can switch while protection is armed',
    () async {
      final api = _AmneziaApi()..legacyProfile = true;
      final store = _AmneziaStore()..deviceId = _deviceId;
      final bridge = _AmneziaWireGuard()..failAmnezia = true;
      final app = await _initialize(api, bridge, store);

      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canSwitchFromBlockedAmneziaWg, isTrue);
      expect(bridge.protectionActive, isTrue);

      // The profile this attempt attached is withdrawn; the device and its
      // WireGuard profile stay.
      expect(api.revokeProfileCalls, 1);
      expect(bridge.amneziaResets, 1);
      expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
      expect(app.currentDeviceId, _deviceId);
      expect(store.deviceId, _deviceId);

      await app.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard);
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(bridge.disconnectCalls, 0);
      expect(bridge.prepareCalls, 1);
      expect(bridge.protectionActive, isTrue);
    },
  );

  test(
    'OpenVPN replaces a lost AmneziaWG tunnel whose engine still runs',
    () async {
      final api = _AmneziaApi()..legacyProfile = true;
      final bridge = _LostAmneziaEngine(api);
      final openVpn = _ExclusiveOpenVpn(bridge);
      final app = AppController(
        api: api,
        wireguard: bridge,
        store: _AmneziaStore()..deviceId = _deviceId,
        window: audit.ProbeWindow(),
        openVpn: openVpn,
        updates: _NoUpdates(),
      );
      addTearDown(app.dispose);
      await app.initialize();
      app.automaticReconnectEnabled = false;
      await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.amneziaWg);

      bridge.loseServer();
      for (var i = 0; i < 3 && app.activeProtocol != null; i++) {
        await app.checkTunnelHealthNow();
      }
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.canSwitchFromBlockedAmneziaWg, isTrue);
      expect(bridge.engineRunning, isTrue);

      await app.chooseAmneziaWgAlternative(VpnProtocolPreference.openVpn);
      expect(app.errorMessage, isNull);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(openVpn.importCalls, 1);
      expect(bridge.suspendCalls, 1);
      // Nothing lifted the block on the way.
      expect(bridge.disconnectCalls, 0);
    },
  );

  test('a new device whose first connection fails gives its place back', () async {
    final api = _AmneziaApi();
    final store = _AmneziaStore();
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.createCalls, 1);
    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 1);
    expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
    expect(app.currentDeviceId, isNull);
    expect(store.deviceId, isNull);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a profile the device already held survives a failed connection', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..amneziaProfile = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(bridge.amneziaConnects, 1);
    expect(api.revokeProfileCalls, 0);
    expect(bridge.amneziaResets, 0);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
  });

  test('a profile the server keeps after a failure stays on the device', () async {
    final api = _AmneziaApi()
      ..legacyProfile = true
      ..failRevocation = true;
    final store = _AmneziaStore()..deviceId = _deviceId;
    final bridge = _AmneziaWireGuard()..failAmnezia = true;
    final app = await _initialize(api, bridge, store);
    app.killSwitchEnabled = false;

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(api.revokeProfileCalls, 1);
    expect(bridge.amneziaResets, 0);
    expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
  });

  test('an enabled split tunnel refuses AmneziaWG, even with an empty list', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
    final app = await _initialize(api, bridge, store);
    expect(app.splitTunnel.enabled, isTrue);
    expect(app.splitTunnel.isActive, isFalse);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(
      app.errorMessage,
      'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
    );
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('a split tunnel that only lists a domain refuses AmneziaWG', () async {
    final api = _AmneziaApi();
    final bridge = _AmneziaWireGuard();
    final store = _AmneziaStore()
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedDomains: [SplitTunnelDomain.tryParse('example.com')!],
      );
    final app = await _initialize(api, bridge, store);
    expect(app.splitTunnel.isActive, isTrue);
    expect(app.splitTunnel.excludedRanges, isEmpty);

    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
    await app.quickConnect();

    expect(
      app.errorMessage,
      'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
    );
    expect(api.createCalls, 0);
    expect(bridge.amneziaConnects, 0);
    expect(app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('Retry-After prevents a second AmneziaWG enrollment', () async {
    final api = _AmneziaApi()..rateLimited = true;
    final app = await _initialize(api, _AmneziaWireGuard(), _AmneziaStore());
    app.killSwitchEnabled = false;
    await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);

    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(
      app.deviceEnrollmentIssue?.kind,
      DeviceEnrollmentIssueKind.rateLimited,
    );

    await app.quickConnect();
    expect(api.createCalls, 1);
    expect(app.deviceEnrollmentIssue?.retryAfterSeconds, greaterThan(0));
  });
}

Future<AppController> _initialize(
  _AmneziaApi api,
  _AmneziaWireGuard bridge,
  _AmneziaStore store,
) async {
  final app = AppController(
    api: api,
    wireguard: bridge,
    store: store,
    window: audit.ProbeWindow(),
    openVpn: audit.ProbeOpenVpn(),
    updates: _NoUpdates(),
  );
  addTearDown(app.dispose);
  await app.initialize();
  expect(app.profile?.userId, audit.account.userId);
  return app;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _AmneziaApi extends audit.ProbeApi {
  bool acknowledgeCreation = true;
  bool advertised = true;
  bool rateLimited = false;
  bool pendingOnCreation = false;
  bool legacyProfile = false;
  bool amneziaProfile = false;
  bool includeProfileMetadata = true;
  // The catalogue announces IPv6 for AmneziaWG at the source.
  bool dualStackAnnounced = false;
  // The node has no IPv6 exit: dual-stack requests are refused.
  bool ipv6Unavailable = false;
  // The key already holds a dual-stack profile, which is never reduced.
  bool dualStackProfile = false;
  bool failRevocation = false;
  ApiException? revocationError;
  // The destination also offers AmneziaWG.
  bool targetAdvertised = false;
  // As on the server, the device follows a WireGuard registration, which
  // is refused while an AmneziaWG profile holds its server.
  Location deviceLocation = _source;
  int nodeWaits = 0;
  int retryAfterSeconds = 1;
  int createCalls = 0;
  int attachCalls = 0;
  int profileReads = 0;
  int revokeProfileCalls = 0;
  int revokeOpenVpnCalls = 0;
  int locationReads = 0;
  int additionalDevices = 0;
  int wireGuardRegistrations = 0;
  final wireGuardAttachments = <({String deviceId, String publicKey})>[];
  final attachmentErrors = <ApiException>[];
  final dualStackRequests = <bool>[];
  void Function()? onGet;

  @override
  Future<List<Location>> locations() async {
    locationReads++;
    return [
      !advertised
          ? _sourceWithoutAmneziaWg
          : dualStackAnnounced
          ? _sourceDualStack
          : _source,
      targetAdvertised ? _target : audit.target,
    ];
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) async =>
      const DnsFilterSettings(adBlocking: false, available: false);

  void _refuseEnrollment(bool dualStack) {
    dualStackRequests.add(dualStack);
    if (nodeWaits > 0) {
      nodeWaits--;
      throw ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'node_unavailable',
        retryAfterSeconds: retryAfterSeconds,
      );
    }
    if (dualStackProfile && !dualStack) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'amneziawg_ipv6_profile_locked',
      );
    }
    if (ipv6Unavailable && dualStack) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'ipv6_unavailable',
      );
    }
    dualStackProfile = dualStack;
  }

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 5,
    devices: [
      if (legacyProfile || amneziaProfile)
        VpnDevice.fromJson({
          'device_id': _deviceId,
          'name': 'FuzeVPN — Windows',
          'location': {
            'id': deviceLocation.id,
            'city': deviceLocation.city,
            'country_code': deviceLocation.countryCode,
            'display_name': deviceLocation.displayName,
          },
          if (includeProfileMetadata)
            'profiles': [
              if (legacyProfile) {'protocol': 'wireguard', 'status': 'active'},
              if (amneziaProfile) {'protocol': 'amneziawg', 'status': 'active'},
            ],
        }),
      for (var index = 0; index < additionalDevices; index++)
        VpnDevice(
          deviceId: 'other-device-$index',
          name: 'Other device',
          location: _source,
          createdAt: null,
        ),
    ],
  );

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardRegistrations++;
    final moves = locationId != deviceLocation.id;
    if (moves && amneziaProfile) {
      throw const ApiException(
        statusCode: HttpStatus.conflict,
        observedHttpStatus: HttpStatus.conflict,
        errorCode: 'device_location_locked',
      );
    }
    final configuration = await super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
    if (moves) {
      deviceLocation = locationId == _source.id
          ? _source
          : targetAdvertised
          ? _target
          : audit.target;
      legacyProfile = true;
    }
    return configuration;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardAttachments.add((deviceId: deviceId, publicKey: publicKey));
    expect(deviceId, _deviceId);
    expect(ipFamilies, isNull);
    if (attachmentErrors.isNotEmpty) throw attachmentErrors.removeAt(0);
    legacyProfile = true;
    return const DeviceConfiguration(
      deviceId: _deviceId,
      address: '10.0.0.2/32',
      dns: ['10.0.0.1'],
      serverPublicKey: 'synthetic-wireguard-server-key',
      endpoint: '192.0.2.1:51820',
      allowedIps: ['0.0.0.0/0'],
    );
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    revokeOpenVpnCalls++;
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    createCalls++;
    expect(name, isNotEmpty);
    expect(publicKey, _publicKey);
    expect(locationId, _source.id);
    if (rateLimited) {
      throw const ApiException(
        statusCode: HttpStatus.tooManyRequests,
        observedHttpStatus: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: 30,
      );
    }
    _refuseEnrollment(dualStack);
    amneziaProfile = true;
    return _profile(
      ready: !pendingOnCreation,
      created: !pendingOnCreation && acknowledgeCreation,
    );
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    attachCalls++;
    expect(deviceId, _deviceId);
    expect(publicKey, _publicKey);
    expect(locationId, deviceLocation.id);
    _refuseEnrollment(dualStack);
    amneziaProfile = true;
    return _profile(created: acknowledgeCreation);
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    profileReads++;
    expect(deviceId, _deviceId);
    if (locationId != null) expect(locationId, deviceLocation.id);
    if (!amneziaProfile) {
      throw const ApiException(
        statusCode: HttpStatus.notFound,
        errorCode: 'not_found',
        observedHttpStatus: HttpStatus.notFound,
      );
    }
    onGet?.call();
    return _profile();
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    revokeProfileCalls++;
    expect(deviceId, _deviceId);
    if (revocationError case final error?) throw error;
    if (failRevocation) {
      throw const ApiException(
        statusCode: HttpStatus.serviceUnavailable,
        observedHttpStatus: HttpStatus.serviceUnavailable,
        errorCode: 'node_unavailable',
      );
    }
    amneziaProfile = false;
    // The refusal went with the profile that caused it.
    if (registerError?.errorCode == 'device_location_locked') {
      registerError = null;
    }
  }

  AmneziaWgProfile _profile({bool ready = true, bool created = false}) =>
      AmneziaWgProfile.fromJson(
        {
          ...amneziaWgProfileJson(ready: ready, dualStack: dualStackProfile),
          'device_id': _deviceId,
          'location_id': deviceLocation.id,
        },
        retryAfterSeconds: retryAfterSeconds,
        createdByRequest: created,
      );
}

/// Its node has no address left, and the catalogue, still announcing IPv6,
/// answers after the refusals.
class _BusyNodeApi extends _AmneziaApi {
  @override
  Future<List<Location>> locations() async {
    final listed = await super.locations();
    await Future<void>.delayed(const Duration(milliseconds: 60));
    return listed;
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    await Future<void>.delayed(const Duration(milliseconds: 20));
    _refuseEnrollment(dualStack);
    throw const ApiException(
      statusCode: HttpStatus.serviceUnavailable,
      observedHttpStatus: HttpStatus.serviceUnavailable,
      errorCode: 'server_error',
    );
  }
}

class _AutomaticStore extends _AmneziaStore {
  @override
  Future<String?> vpnProtocol() async => 'automatic';
  @override
  Future<String?> menuBarIcon() async => null;
}

class _OverlappingDetailApi extends _AmneziaApi {
  Completer<AmneziaWgProfile>? nextDetail;
  final detailStarted = Completer<void>();

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) {
    final pending = nextDetail;
    if (pending == null) {
      return super.getAmneziaWgProfile(
        token: token,
        deviceId: deviceId,
        locationId: locationId,
      );
    }
    nextDetail = null;
    detailStarted.complete();
    return pending.future;
  }
}

class _AmneziaStore extends audit.ProbeStore {
  String? deviceId;
  String? preferredProtocol;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnel;

  @override
  Future<String?> currentDeviceId() async => deviceId;

  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;

  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;

  @override
  Future<void> saveVpnProtocol(String value) async => preferredProtocol = value;
}

class _AmneziaWireGuard extends audit.ProbeWireGuard {
  bool available = true;
  bool failAmnezia = false;
  int amneziaConnects = 0;
  int amneziaResets = 0;
  int wireGuardResets = 0;
  final wireGuardDeviceIds = <String>[];
  final dualStackConnects = <bool>[];
  VpnProtocol? _active;

  /// The first AmneziaWG connection reached the runtime, where
  /// [connectGate] may hold it.
  final amneziaStarted = Completer<void>();

  @override
  Future<bool> isAmneziaWgAvailable() async => available;

  @override
  Future<VpnProtocol?> activeProtocol() async => _active;

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async =>
      'synthetic-wireguard-public-key-$wireGuardResets';

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    expect(accountId, audit.account.userId);
    wireGuardResets++;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await super.connect(configuration);
    wireGuardDeviceIds.add(configuration.deviceId);
    _active = VpnProtocol.wireGuard;
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    expect(accountId, audit.account.userId);
    return _publicKey;
  }

  @override
  Future<void> prepareAmneziaWgConnection() async {
    protectionActive = true;
    _active = VpnProtocol.amneziaWg;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    amneziaConnects++;
    dualStackConnects.add(configuration.dualStack);
    expect(configuration.deviceId, _deviceId);
    expect(accountId, audit.account.userId);
    if (!amneziaStarted.isCompleted) amneziaStarted.complete();
    await connectGate?.future;
    if (failAmnezia) throw PlatformException(code: 'tunnel_handshake_timeout');
    _active = VpnProtocol.amneziaWg;
    connected = true;
  }

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    _active = null;
  }

  // Like the native reset, this erases the identity alone: the tunnel and
  // its network protection are stopped by a disconnection.
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    amneziaResets++;
    expect(accountId, audit.account.userId);
  }
}

/// Like the service: the engine outlives its server, holds the traffic of
/// this application and refuses OpenVPN until something stops it.
class _LostAmneziaEngine extends _AmneziaWireGuard {
  _LostAmneziaEngine(this.api);

  final _AmneziaApi api;
  bool engineRunning = false;

  void loseServer() {
    connected = false;
    api.offline = true;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    await super.connectAmneziaWg(configuration, accountId: accountId);
    engineRunning = true;
  }

  @override
  Future<void> suspendForMigration() async {
    await super.suspendForMigration();
    engineRunning = false;
    api.offline = false;
  }
}

class _ExclusiveOpenVpn extends audit.ProbeOpenVpn {
  _ExclusiveOpenVpn(this._amneziaWg);

  final _LostAmneziaEngine _amneziaWg;

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<void> prepareNetworkProtection() async {
    if (_amneziaWg.engineRunning) {
      throw PlatformException(code: 'tunnel_active');
    }
    protectionActive = true;
    // The protection has one owner.
    _amneziaWg.protectionActive = false;
  }

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (_amneziaWg.engineRunning) {
      throw PlatformException(code: 'tunnel_active');
    }
    await super.importAndConnect(activation);
  }
}

class _UnknownState extends _AmneziaWireGuard {
  @override
  Future<bool> isConnected() async {
    if (amneziaConnects > 0) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }
}

class _AuditFullNode extends _AmneziaApi {
  bool unavailable = false;
  @override
  Future<List<Location>> locations() async {
    if (unavailable) {
      throw const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
    }
    return super.locations();
  }

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    throw const ApiException(
      statusCode: 409,
      observedHttpStatus: 409,
      errorCode: 'server_full',
    );
  }
}

class _AuditNoReplay extends _AmneziaWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

class _AuditLostReply extends _AmneziaWireGuard {
  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    await super.connectAmneziaWg(configuration, accountId: accountId);
    throw PlatformException(code: 'broker_response_timeout');
  }
}
