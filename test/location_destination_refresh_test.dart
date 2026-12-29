// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(() {
    for (final change in [
      'withdrawal',
      'protocol withdrawal',
      'new choice',
      'new choice during key read',
    ]) {
      test('first automatic enrollment rechecks its destination after '
          '$change', () async {
        final lab = DeviceLab();
        addTearDown(lab.close);
        lab.store
          ..preference = 'wireguard'
          ..killSwitchSetting = false;
        final app = lab.open();
        var ran = false;
        Future<void> update() async {
          if (change == 'withdrawal') {
            lab.server.hidden.add(serverA.id);
            await app.refreshLocations();
          } else if (change == 'protocol withdrawal') {
            lab.server.catalogueOverrides[serverA.id] = Location(
              id: serverA.id,
              city: serverA.city,
              countryCode: serverA.countryCode,
              displayName: serverA.displayName,
              supportedProtocols: const {VpnProtocol.openVpn},
            );
            await app.refreshLocations();
          } else {
            await app.prepareLocationChange(serverB);
          }
          ran = true;
        }

        if (change == 'new choice during key read') {
          lab.server.beforeRequest['identity'] = update;
        } else {
          lab.store.afterEnrollmentWrite = update;
        }
        await app.initialize();
        await pumpEventQueue(times: 200);
        expect(ran, isTrue);
        expect(lab.server.requests, isNot(contains('register source')));
        expect(
          lab.computers.any((device) => device.location == serverA.id),
          isFalse,
        );
        expect(
          await lab.store.pendingDeviceEnrollment(accountA.userId),
          isNull,
        );
        if (change == 'withdrawal') {
          expect(app.selectedLocation, isNull);
        } else if (change == 'protocol withdrawal') {
          expect(app.selectedLocation?.supportedProtocols, {
            VpnProtocol.openVpn,
          });
        } else {
          expect(app.selectedLocation, serverB);
        }
        await app.prepareLocationChange(serverB);
        await app.quickConnect();
        await pumpEventQueue(times: 200);
        expect(app.tunnelLocationId, serverB.id);
        expect(lab.computers.single.location, serverB.id);
        expect(lab.server.requests, isNot(contains('register source')));
      });
    }
  });

  for (final preference in VpnProtocolPreference.values) {
    for (final stage in [
      'subscription',
      'release amneziawg',
      if (preference != VpnProtocolPreference.openVpn) 'identity',
      if (preference == VpnProtocolPreference.amneziaWg) 'device refresh',
    ]) {
      for (final connected in [false, if (stage != 'subscription') true]) {
        test('a server withdrawn during $stage is not contacted '
            '(${preference.name}, connected: $connected)', () async {
          withHostPlatform(HostPlatform.macos);
          final lab = DeviceLab();
          addTearDown(lab.close);
          lab.openVpn.available = true;
          lab.store.preference = preference == VpnProtocolPreference.automatic
              ? 'auto'
              : preference.name.toLowerCase();
          final app = lab.open();
          await app.initialize();
          await pumpEventQueue(times: 200);
          await app.quickConnect();
          await pumpEventQueue(times: 200);
          expect(app.tunnelLocationId, serverA.id, reason: app.errorMessage);
          if (!connected) await app.disconnectVpn();
          await app.prepareLocationChange(serverB);
          if (!connected) expect(app.selectedLocation?.id, serverB.id);
          lab.server.requests.clear();
          var refreshed = false;
          Future<void> withdraw() async {
            lab.server.hidden.add(serverB.id);
            await app.refreshLocations();
            refreshed = true;
          }

          if (stage == 'device refresh') {
            lab.server.beforeAnswer['release amneziawg'] = () {
              lab.server.beforeRequest['devices'] = () {
                lab.server.beforeRequest['devices'] = withdraw;
              };
            };
          } else if (stage == 'release amneziawg') {
            lab.server.beforeAnswer[stage] = withdraw;
          } else {
            lab.server.beforeRequest[stage] = withdraw;
          }
          if (connected) {
            await app.confirmLocationChange(serverB);
          } else {
            await app.quickConnect();
          }
          await pumpEventQueue(times: 200);
          expect(refreshed, isTrue);
          if (connected) {
            expect(app.tunnelLocationId, serverA.id, reason: app.errorMessage);
            expect(app.selectedLocation?.id, serverA.id);
          } else {
            expect(app.selectedLocation, isNull);
            expect(app.tunnelLocationId, isNot(serverB.id));
          }
          if (stage == 'subscription') {
            expect(lab.server.requests, isNot(contains('release amneziawg')));
          }
          expect(
            lab.server.requests.where((r) => r.contains('target')),
            isEmpty,
          );
        });
      }
    }
  }
}
