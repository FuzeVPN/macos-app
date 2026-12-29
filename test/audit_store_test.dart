// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  for (final clear in [true, false]) {
    final action = clear ? 'clear' : 'save';
    test(
      'audit store - $action migration preserves both owners and pending CSR after a read error',
      () async {
        final previous = PlatformFeatures.debugOverride;
        PlatformFeatures.debugOverride = HostPlatform.macos;
        const channel = MethodChannel('com.fuzevpn/secure_store');
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        addTearDown(() {
          messenger.setMockMethodCallHandler(channel, null);
          PlatformFeatures.debugOverride = previous;
        });
        final disk = <String, String>{};
        var failNextRead = false;
        messenger.setMockMethodCallHandler(channel, (call) async {
          final args = call.arguments as Map;
          final key = args['key'] as String;
          if (call.method == 'read') {
            if (failNextRead && key == 'location_migration_state') {
              failNextRead = false;
              throw PlatformException(code: 'storage_io_error');
            }
            return disk[key];
          }
          if (call.method == 'write') disk[key] = args['value'] as String;
          if (call.method == 'delete') disk.remove(key);
          return null;
        });

        const marker = StoredLocationMigration(
          migrationId: 'm',
          deviceId: 'd2',
          targetLocationId: 'target',
          userId: 'b',
          targetProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
        );
        Future<void> update(SecureStore store) => clear
            ? store.clearLocationMigration()
            : store.saveLocationMigration(marker);

        Future<void> expectMarker(
          SecureStore store, {
          required bool present,
        }) async {
          final value = await store.locationMigration();
          if (!present) {
            expect(value, isNull);
            return;
          }
          expect(value?.migrationId, marker.migrationId);
          expect(value?.deviceId, marker.deviceId);
          expect(value?.targetLocationId, marker.targetLocationId);
          expect(value?.userId, marker.userId);
          expect(value?.targetProtocols, marker.targetProtocols);
        }

        final store = SecureStore();
        await store.saveDeviceOwner(accountId: 'a', deviceId: 'd1');
        await store.changeDeviceOwner('b', keepOthers: true);
        await store.saveDeviceOwner(accountId: 'b', deviceId: 'd2');
        final fingerprint = 'a' * 64;
        await store.saveOpenVpnRenewalDeviceId('d2', csrSha256: fingerprint);
        if (clear) await store.saveLocationMigration(marker);

        final original = Map.of(disk);
        var committed = false;
        failNextRead = true;
        try {
          await update(store);
          committed = true;
        } on PlatformException catch (error) {
          expect(error.code, 'storage_io_error');
          expect(disk, original);
        }

        expect(failNextRead, isFalse);
        final reopened = SecureStore();
        // A successful retry must have applied the requested change. A
        // rejected write must leave the previous marker intact.
        await expectMarker(reopened, present: committed ? !clear : clear);
        if (!committed) {
          await update(reopened);
          await expectMarker(SecureStore(), present: !clear);
        }
        expect(
          [
            await reopened.deviceOwner(),
            await reopened.openVpnRenewalDeviceId(),
            await reopened.openVpnRenewalCsrSha256(),
            await reopened.changeDeviceOwner('a', keepOthers: true),
          ],
          [(accountId: 'b', deviceId: 'd2'), 'd2', fingerprint, 'd1'],
        );

        for (final broken in [
          '{"version":2,"new_field":"preserve-me"}',
          '{"version":1,"device_owner_account":',
        ]) {
          disk['location_migration_state'] = broken;
          await expectLater(update(store), throwsA(isA<FormatException>()));
          expect(disk['location_migration_state'], broken);
        }
      },
    );
  }
}
