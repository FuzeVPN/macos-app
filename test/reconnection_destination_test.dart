// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  String? saved;
  int failures = 0;
  int reads = 0;
  Completer<void>? gate;
  bool newDevice = false;

  @override
  Future<String?> currentDeviceId() async => newDevice ? null : device.deviceId;

  @override
  Future<String?> vpnProtocol() async => newDevice ? 'auto' : 'wireguard';

  @override
  Future<void> saveStealthCache(StealthCache value) async {}

  @override
  Future<String?> menuBarIcon() async => null;

  @override
  Future<String?> selectedLocation() async {
    if (++reads <= failures) {
      throw PlatformException(code: 'storage_access_denied');
    }
    final old = saved;
    await gate?.future;
    return old;
  }

  @override
  Future<void> saveSelectedLocation(String value) async => saved = value;
}

class _Api extends ProbeApi {
  bool catalogue = true;
  bool inventory = true;
  bool emptyInventory = false;
  bool targetListed = true;
  int catalogueReads = 0;
  int deviceReads = 0;
  Completer<void>? catalogueGate;
  Completer<void>? inventoryGate;
  final requests = <String>[];

  @override
  Future<List<Location>> locations() async {
    catalogueReads++;
    await catalogueGate?.future;
    if (!catalogue) throw const SocketException('No catalogue');
    return [if (targetListed) target, source];
  }

  @override
  Future<DeviceList> devices(String token) async {
    deviceReads++;
    await inventoryGate?.future;
    if (!inventory) throw const SocketException('No inventory');
    if (emptyInventory && requests.isEmpty) {
      return const DeviceList(limit: 2, devices: []);
    }
    return super.devices(token);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    requests.add(locationId);
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

class _NoNativeRecord extends ProbeWireGuard {
  bool canPrepare = false;
  bool nativeRecord = false;

  @override
  Future<bool> isAmneziaWgAvailable() async => canPrepare;

  @override
  Future<bool> reconnect() async {
    if (nativeRecord) return super.reconnect();
    reconnectCalls++;
    return false;
  }
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds * 2; i++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Store store;
  late _Api api;
  late _NoNativeRecord engine;
  late AppController app;
  late DateTime now;

  setUp(() {
    withHostPlatform(HostPlatform.macos);
    now = DateTime.utc(2030);
    api = _Api();
    store = _Store()
      ..owner = (accountId: account.userId, deviceId: device.deviceId);
    engine = _NoNativeRecord();
    app = AppController(
      api: api,
      store: store,
      window: ProbeWindow(),
      wireguard: engine,
      openVpn: ProbeOpenVpn(),
      now: () => now,
    );
  });

  for (final (catalogue, inventory, legacy, retained) in [
    (false, true, false, true),
    (true, false, false, true),
    (false, false, false, true),
    (true, false, true, true),
    (true, false, true, false),
  ]) {
    testWidgets('a failed native resume retries the missing data '
        '(catalogue $catalogue, inventory $inventory, '
        'legacy $legacy, standby $retained)', (tester) async {
      api
        ..catalogue = catalogue
        ..inventory = inventory;
      if (legacy) {
        store
          ..owner = null
          ..saved = source.id;
      }
      store.killSwitchSetting = retained;
      engine
        ..appliedKillSwitch = retained
        ..protectionActive = retained
        ..connected = true;
      try {
        await app.initialize();
        await _elapse(tester, 7);
        engine.connected = false;
        await _elapse(tester, 17);
        expect(engine.reconnectCalls, greaterThan(0));
        expect(api.requests, isEmpty);
        final lists = api.catalogueReads;
        final devices = api.deviceReads;
        api
          ..catalogue = true
          ..inventory = true;
        await _elapse(tester, 120);
        if (!catalogue) expect(api.catalogueReads, greaterThan(lists));
        if (!inventory) expect(api.deviceReads, greaterThan(devices));
        expect(api.requests, [source.id]);
        expect(app.tunnelLocationId, source.id);
        expect(app.vpnStatus, VpnStatus.connected);
      } finally {
        app.dispose();
      }
    });
  }

  for (final waiting in ['catalogue', 'inventory']) {
    testWidgets('Stop wins during the renewed $waiting request', (
      tester,
    ) async {
      engine
        ..connected = true
        ..protectionActive = true;
      api
        ..catalogue = waiting != 'catalogue'
        ..inventory = waiting != 'inventory';
      final gate = Completer<void>();
      try {
        await app.initialize();
        await _elapse(tester, 7);
        engine.connected = false;
        if (!api.catalogue) api.catalogueGate = gate;
        if (!api.inventory) api.inventoryGate = gate;
        api
          ..catalogue = true
          ..inventory = true;
        final reads = api.catalogueReads + api.deviceReads;
        await _elapse(tester, 17);
        expect(api.catalogueReads + api.deviceReads, greaterThan(reads));
        await app.disconnectVpn();
        gate.complete();
        await _elapse(tester, 120);
        expect(api.requests, isEmpty);
        expect(app.vpnStatus, VpnStatus.disconnected);
      } finally {
        if (!gate.isCompleted) gate.complete();
        app.dispose();
      }
    });
  }

  for (final action in ['connect', 'adopt', 'explicit']) {
    testWidgets('a suggestion disappears while the window is away ($action)', (
      tester,
    ) async {
      store.killSwitchSetting = false;
      engine.appliedKillSwitch = false;
      Future<void> foreground() async {
        now = now.add(const Duration(hours: 7));
        app.renewSessionIfDue();
        app.refreshLocationsIfStale();
        await tester.pump();
      }

      try {
        await app.initialize();
        expect(app.selectedLocation, target);
        if (action == 'explicit') await app.prepareLocationChange(target);
        api.targetListed = false;
        await foreground();
        expect(app.locations, [source]);
        if (action == 'adopt') {
          api.targetListed = true;
          await foreground();
          engine.connected = true;
          await app.checkTunnelHealthNow();
          expect(app.vpnStatus, VpnStatus.connected);
          engine.connected = false;
          await _elapse(tester, 120);
        } else {
          await app.quickConnect();
        }
        if (action == 'explicit') {
          expect(store.saved, target.id);
          expect(api.requests, isEmpty);
          expect(app.locationRefusal, isNotNull);
        } else {
          expect(api.requests, [source.id]);
          expect(app.tunnelLocationId, source.id);
        }
      } finally {
        app.dispose();
      }
    });
  }

  for (final action in ['absent', 'retry', 'stop', 'new choice', 'manual']) {
    testWidgets('launch resolves an unreadable preference ($action)', (
      tester,
    ) async {
      store
        ..autoConnect = true
        ..killSwitchSetting = false;
      engine.appliedKillSwitch = false;
      if (action != 'absent') {
        store
          ..saved = source.id
          ..failures = action == 'retry' ? 1 : 2;
      }
      try {
        await app.initialize();
        if (action == 'absent') {
          expect(store.reads, 1);
          expect(api.requests, [target.id]);
          return;
        }
        if (action != 'retry') {
          expect(api.requests, isEmpty);
          store.gate = Completer<void>();
          await _elapse(tester, 3);
          expect(store.reads, greaterThan(store.failures));
          expect(api.requests, isEmpty);
          if (action == 'stop') {
            await app.disconnectVpn();
          } else {
            await app.prepareLocationChange(target);
            if (action == 'manual') await app.quickConnect();
          }
          store.gate!.complete();
        }
        await _elapse(tester, 120);
        if (action == 'stop') {
          expect(api.requests, isEmpty);
          expect(app.vpnStatus, VpnStatus.disconnected);
        } else {
          final wanted = action == 'retry' ? source.id : target.id;
          expect(api.requests, [wanted]);
          expect(app.tunnelLocationId, wanted);
          expect(store.saved, wanted);
        }
      } finally {
        if (store.gate?.isCompleted == false) store.gate!.complete();
        app.dispose();
      }
    });
  }

  for (final scenario in ['background', 'stop', 'still unreadable']) {
    testWidgets('a first enrollment needs a resolved preference ($scenario)', (
      tester,
    ) async {
      store
        ..newDevice = true
        ..owner = null
        ..autoConnect = scenario == 'stop'
        ..saved = source.id
        ..failures = scenario == 'still unreadable' ? 100 : 1;
      engine.canPrepare = true;
      api.emptyInventory = true;
      try {
        await app.initialize();
        await tester.pump();
        expect(api.requests, isEmpty);
        if (scenario == 'stop') {
          await app.disconnectVpn();
          now = now.add(const Duration(hours: 7));
          app.renewSessionIfDue();
          app.refreshLocationsIfStale();
        }
        await _elapse(tester, 120);
        expect(store.reads, greaterThan(1));
        expect(store.saved, source.id);
        expect(app.vpnStatus, VpnStatus.disconnected);
        if (scenario == 'background') {
          expect(api.requests, [source.id]);
        } else {
          expect(api.requests, isEmpty);
          expect(app.currentDeviceId, isNull);
        }
      } finally {
        app.dispose();
      }
    });
  }

  for (final scenario in ['manual', 'direct', 'retry', 'new choice']) {
    testWidgets('connection checks an unreadable saved server ($scenario)', (
      tester,
    ) async {
      store
        ..saved = source.id
        ..failures = scenario == 'retry' ? 2 : 1
        ..killSwitchSetting = false;
      engine.appliedKillSwitch = false;
      try {
        await app.initialize();
        if (scenario == 'new choice') await app.prepareLocationChange(target);
        if (scenario == 'retry') {
          await app.quickConnect();
          expect(app.errorMessage, contains('stockage'));
          expect(app.activeProtocol, isNull);
          expect(api.requests, isEmpty);
        }
        if (scenario == 'direct') {
          await app.toggleConnection();
        } else {
          await app.quickConnect();
        }
        final expected = scenario == 'new choice' ? target.id : source.id;
        expect(api.requests, [expected]);
        expect(app.tunnelLocationId, expected);
        expect(store.saved, expected);
      } finally {
        app.dispose();
      }
    });
  }

  for (final scenario in ['startup', 'late', 'native', 'unreadable']) {
    testWidgets(
      'a native session can outlive a failed server read ($scenario)',
      (tester) async {
        final unreadable = scenario == 'native' || scenario == 'unreadable';
        store
          ..saved = target.id
          ..failures = unreadable ? 100 : 1
          ..killSwitchSetting = false;
        engine
          ..connected = scenario != 'late'
          ..nativeRecord = scenario == 'native'
          ..appliedKillSwitch = false;
        try {
          await app.initialize();
          if (scenario == 'late') {
            engine.connected = true;
            await app.checkTunnelHealthNow();
          }
          await _elapse(tester, 7);
          expect(app.activeProtocol, VpnProtocol.wireGuard);
          engine.connected = false;
          await _elapse(tester, 30);
          if (unreadable) {
            expect(api.requests, isEmpty);
            if (scenario == 'native') {
              expect(app.vpnStatus, VpnStatus.connected);
              expect(engine.reconnectCalls, 1);
              return;
            }
            store.failures = 0;
            await _elapse(tester, 120);
          }
          expect(api.requests, [target.id]);
          expect(app.tunnelLocationId, target.id);
          expect(app.vpnStatus, VpnStatus.connected);
        } finally {
          app.dispose();
        }
      },
    );
  }

  testWidgets('a first enrollment waits for the saved choice too', (
    tester,
  ) async {
    store
      ..newDevice = true
      ..owner = null
      ..autoConnect = true
      ..saved = source.id
      ..failures = 10;
    engine.canPrepare = true;
    try {
      await app.initialize();
      await _elapse(tester, 3);
      expect(api.requests, isEmpty);
      expect(app.currentDeviceId, isNull);
    } finally {
      app.dispose();
    }
  });

  testWidgets('returning to the window retries a still unreadable choice', (
    tester,
  ) async {
    store
      ..autoConnect = true
      ..saved = source.id
      ..failures = 100;
    try {
      await app.initialize();
      await _elapse(tester, 360);
      expect(api.requests, isEmpty);
      store.failures = 0;
      app.refreshLocationsIfStale();
      await _elapse(tester, 4);
      expect(api.requests, [source.id]);
      expect(app.tunnelLocationId, source.id);
    } finally {
      app.dispose();
    }
  });
}
