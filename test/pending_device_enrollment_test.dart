// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';

import 'support/desktop_platforms.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(() {
    const first = (protocol: VpnProtocol.amneziaWg, locationId: 'source');
    const other = (protocol: VpnProtocol.wireGuard, locationId: 'target');
    const record = 'location_migration_state';
    late Map<String, String> disk;
    setUp(() {
      disk = {};
      final channel = MethodChannel(
        PlatformFeatures.nativeChannel('secure_store'),
      );
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        final args = call.arguments as Map;
        final key = args['key'] as String;
        if (call.method == 'read') return disk[key];
        if (call.method == 'write') disk[key] = args['value'] as String;
        if (call.method == 'delete') disk.remove(key);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    });

    test(
      'only the first enrollment of each account survives a restart',
      () async {
        final store = SecureStore();
        expect(
          await Future.wait([
            store.beginDeviceEnrollment('alice', first),
            store.beginDeviceEnrollment('alice', other),
            store.beginDeviceEnrollment('bob', other),
            store.pendingDeviceEnrollment('alice'),
          ]),
          [null, first, null, first],
        );
        await store.saveDeviceOwner(accountId: 'carol', deviceId: 'pc');
        await store.clearLocationMigration();
        await store.saveOpenVpnRenewalDeviceId('pc');
        final reopened = SecureStore();
        expect(await reopened.pendingDeviceEnrollment('alice'), first);
        expect(await reopened.pendingDeviceEnrollment('bob'), other);
        await reopened.clearDeviceEnrollment('alice');
        expect(await reopened.pendingDeviceEnrollment('alice'), isNull);
        expect(await reopened.pendingDeviceEnrollment('bob'), other);
        await reopened.clearDeviceEnrollment('bob');
        expect(await reopened.pendingDeviceEnrollment('bob'), isNull);
        expect(await reopened.deviceOwner(), (
          accountId: 'carol',
          deviceId: 'pc',
        ));
        expect(await reopened.openVpnRenewalDeviceId(), 'pc');
      },
    );

    test(
      'a corrupt enrollment cannot be mistaken for an empty record',
      () async {
        final store = SecureStore();
        await store.beginDeviceEnrollment('alice', first);
        final state = jsonDecode(disk[record]!) as Map;
        state['pending_device_enrollments'] = '{"alice":{}}';
        final broken = disk[record] = jsonEncode(state);
        await expectLater(
          store.pendingDeviceEnrollment('alice'),
          throwsFormatException,
        );
        await expectLater(
          store.beginDeviceEnrollment('alice', other),
          throwsFormatException,
        );
        expect(disk[record], broken);
      },
    );

    test(
      'A01 deferred withdrawals survive owner and journal changes',
      () async {
        final store = SecureStore();
        await store.saveDeferredDeviceRemovals({'alice', 'bob'});
        await store.saveDeviceOwner(accountId: 'carol', deviceId: 'pc');
        await store.beginDeviceEnrollment('alice', first);
        await store.clearLocationMigration();
        final reopened = SecureStore();
        expect(await reopened.deferredDeviceRemovals(), {'alice', 'bob'});
        await reopened.saveDeferredDeviceRemovals({});
        expect(await reopened.deferredDeviceRemovals(), isEmpty);
        expect(await reopened.pendingDeviceEnrollment('alice'), first);
        expect(await reopened.deviceOwner(), (
          accountId: 'carol',
          deviceId: 'pc',
        ));
      },
    );

    test('invalid enrollment requests leave the record untouched', () async {
      final store = SecureStore();
      await store.beginDeviceEnrollment('alice', first);
      final original = disk[record]!;
      await expectLater(
        store.beginDeviceEnrollment('', other),
        throwsArgumentError,
      );
      await expectLater(
        store.beginDeviceEnrollment('bob', (
          protocol: VpnProtocol.openVpn,
          locationId: 'target',
        )),
        throwsArgumentError,
      );
      expect(disk[record], original);
    });
  });
}
