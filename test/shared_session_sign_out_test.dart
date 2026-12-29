// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _SharedGuard extends ProbeWireGuard {
  bool failSnapshot = false;
  bool failPresence = false;
  int restricted = 0;
  String? expectedGeneration;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (failSnapshot) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.networkProtectionStatus();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (failPresence) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isNetworkProtectionActive();
  }

  @override
  Future<void> disconnectSharedSession({
    required bool onlyCurrentUser,
    String? expectedSessionGeneration,
  }) async {
    if (onlyCurrentUser) restricted++;
    expectedGeneration = expectedSessionGeneration;
    await super.disconnectSharedSession(
      onlyCurrentUser: onlyCurrentUser,
      expectedSessionGeneration: expectedSessionGeneration,
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final foreign in [true, false]) {
    for (final lostPresence in [true, false]) {
      test('sign out preserves shared VPN when status fails '
          '(foreign $foreign, lost presence $lostPresence)', () async {
        final guard = _SharedGuard()
          ..connected = true
          ..protectionActive = true
          ..ownedByAnotherUser = foreign;
        final app = makeController(wg: guard);
        addTearDown(app.dispose);
        await app.initialize();
        expect(app.usesAnotherAccountsVpn, foreign);
        guard
          ..failPresence = lostPresence
          ..failSnapshot = true;
        await app.signOut();
        expect(app.profile, isNull);
        expect(guard.disconnectCalls, 0);
        expect(guard.connected, isTrue);
      });
    }
  }

  test('sign out requests a native ownership check for our VPN', () async {
    final guard = _SharedGuard()
      ..connected = true
      ..protectionActive = true;
    final app = makeController(wg: guard);
    addTearDown(app.dispose);
    await app.initialize();
    await app.signOut();
    expect(guard.restricted, 1);
    expect(guard.expectedGeneration, 'session');
    expect(guard.connected, isFalse);
  });

  test('native stops carry the requested scope on both channels', () async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    for (final family in ['wireguard', 'openvpn']) {
      final channel = MethodChannel(PlatformFeatures.nativeChannel(family));
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      if (family == 'wireguard') {
        await WireGuardBridge().disconnectOwnSession();
        await WireGuardBridge().disconnect();
        await WireGuardBridge().disconnectSharedSession(onlyCurrentUser: true);
        await WireGuardBridge().disconnectSharedSession(
          onlyCurrentUser: false,
          expectedSessionGeneration: 'observed',
        );
      } else {
        await OpenVpnBridge().disconnectOwnSession();
        await OpenVpnBridge().disconnect();
        await OpenVpnBridge().disconnectSharedSession(onlyCurrentUser: true);
        await OpenVpnBridge().disconnectSharedSession(
          onlyCurrentUser: false,
          expectedSessionGeneration: 'observed',
        );
      }
      expect(calls.map((call) => call.method), everyElement('disconnect'));
      expect(calls.map((call) => call.arguments), [
        {'onlyCurrentUser': true},
        null,
        {'sharedSession': true, 'onlyCurrentUser': true},
        {'sharedSession': true, 'expectedSessionGeneration': 'observed'},
      ]);
    }
  });
}
