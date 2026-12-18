// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;

class _Window extends fixtures.ProbeWindow {
  final calls = <String>[];
  @override
  Future<void> beginSessionEndCleanup(String reason) async =>
      calls.add('begin');
  @override
  Future<void> endSessionEndCleanup() async => calls.add('end');
}

class _Api extends fixtures.ProbeApi {
  final revokeStarted = Completer<void>();
  final revokeReply = Completer<void>();

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    revokeStarted.complete();
    await revokeReply.future;
  }
}

class _WireGuard extends fixtures.ProbeWireGuard {
  final disconnectStarted = Completer<void>();
  final disconnectReply = Completer<void>();

  @override
  Future<void> disconnect() async {
    if (!disconnectStarted.isCompleted) disconnectStarted.complete();
    await disconnectReply.future;
    await super.disconnect();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Api api;
  late _Window window;
  late _WireGuard wireGuard;
  late AppController controller;

  setUp(() {
    api = _Api();
    window = _Window();
    wireGuard = _WireGuard()
      ..connected = true
      ..protectionActive = true;
    controller =
        fixtures.makeController(api: api, window: window, wg: wireGuard)
          ..isInitialized = true
          ..profile = fixtures.account
          ..currentDeviceId = fixtures.device.deviceId
          ..activeProtocol = VpnProtocol.wireGuard
          ..vpnStatus = VpnStatus.connected;
    addTearDown(controller.dispose);
  });

  test('session end joins the pending stop of a connected tunnel', () async {
    final pending = controller.disconnectVpn();
    await wireGuard.disconnectStarted.future;
    expect(controller.vpnStatus, VpnStatus.disconnecting);
    expect(controller.requiresExplicitDisconnect, isFalse);
    await cleanUpForSessionEnd(controller, window: window);
    await pumpEventQueue();
    expect(window.calls, ['begin']);
    wireGuard.disconnectReply.complete();
    await pending;
    await pumpEventQueue();
    expect(wireGuard.disconnectCalls, 1);
    expect(window.calls, ['begin', 'end']);
  });

  test(
    'a refused local revocation still owes a stop before session end',
    () async {
      final removal = controller.revokeDevice(fixtures.device);
      await api.revokeStarted.future;
      await cleanUpForSessionEnd(controller, window: window);
      await pumpEventQueue();
      expect(window.calls, ['begin']);
      expect(wireGuard.disconnectStarted.isCompleted, isFalse);
      api.revokeReply.completeError(StateError('refused'));
      expect(await removal, DeviceRevocationResult.failed);
      await pumpEventQueue();
      expect(wireGuard.disconnectStarted.isCompleted, isTrue);
      expect(window.calls, ['begin']);
      wireGuard.disconnectReply.complete();
      await pumpEventQueue();
      expect(wireGuard.disconnectCalls, 1);
      expect(window.calls, ['begin', 'end']);
    },
  );

  test('the session deadline also bounds the wait for revocation', () async {
    final removal = controller.revokeDevice(fixtures.device);
    await api.revokeStarted.future;
    await cleanUpForSessionEnd(
      controller,
      window: window,
      deadline: Duration.zero,
    );
    await pumpEventQueue();
    expect(window.calls, ['begin', 'end']);
    api.revokeReply.completeError(StateError('refused'));
    await removal;
    await pumpEventQueue();
    expect(wireGuard.disconnectStarted.isCompleted, isFalse);
    expect(window.calls, ['begin', 'end']);
  });
}
