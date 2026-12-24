// SPDX-License-Identifier: MPL-2.0
// A server change confirmed from a working tunnel, while the service is down
// or refuses the destination: the connection the user had is not lost.
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _accountRefusals = [
  ('subscription_required', DeviceEnrollmentIssueKind.subscriptionRequired),
  (
    'email_verification_required',
    DeviceEnrollmentIssueKind.emailVerificationRequired,
  ),
];

const _failed = 'Le changement de serveur n’a pas pu être effectué.';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<void> settle() => pumpEventQueue(times: 200);

  /// One computer connected to [serverA].
  Future<DeviceLab> connected({
    VpnProtocolPreference preference = VpnProtocolPreference.automatic,
    bool killSwitch = true,
  }) async {
    final lab = DeviceLab();
    addTearDown(lab.close);
    lab.store.preference = switch (preference) {
      VpnProtocolPreference.automatic => 'auto',
      final other => other.name.toLowerCase(),
    };
    lab.store.killSwitchSetting = killSwitch;
    final app = lab.open();
    await app.initialize();
    await settle();
    await app.selectLocation(serverA);
    await app.quickConnect();
    await settle();
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(app.tunnelLocationId, serverA.id);
    return lab;
  }

  Future<void> changeTo(AppController app, Location location) async {
    expect(
      await app.prepareLocationChange(location),
      LocationChangePreparation.confirmationRequired,
    );
    await app.confirmPreparedLocationChange();
    await settle();
  }

  void expectOn(DeviceLab lab, Location location) {
    final app = lab.app;
    expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
    expect(app.tunnelLocationId, location.id);
    expect(app.selectedLocation?.id, location.id);
    expect(app.realDeviceLocation?.id, location.id);
    expect(lab.store.location, location.id);
    expect(lab.computers.single.location, location.id);
    expect(lab.bridge.connected, isTrue);
  }

  desktopPlatforms(() {
    for (final preference in const [
      VpnProtocolPreference.automatic,
      VpnProtocolPreference.wireGuard,
    ]) {
      for (final killSwitch in const [true, false]) {
        group('${preference.name}, kill switch $killSwitch:', () {
          test('a service that is down leaves the tunnel alone', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            final attempts = [...h.bridge.attempts];
            final requests = [...h.server.requests];
            h.server.beforeRequest['devices'] = () =>
                throw refusal(HttpStatus.serviceUnavailable, 'server_error');

            await changeTo(h.app, serverB);

            expectOn(h, serverA);
            expect(h.bridge.attempts, attempts);
            expect(h.server.requests, requests);
            expect(h.app.errorMessage, _failed);
            expect(h.app.pendingTargetLocation, isNull);
          });

          for (final status in const [
            HttpStatus.forbidden,
            HttpStatus.tooManyRequests,
          ]) {
            test('a service that refuses to answer ($status) leaves the '
                'tunnel alone', () async {
              final h = await connected(
                preference: preference,
                killSwitch: killSwitch,
              );
              final attempts = [...h.bridge.attempts];
              h.server.beforeRequest['devices'] = () =>
                  throw refusal(status, 'synthetic');

              await changeTo(h.app, serverB);

              expectOn(h, serverA);
              expect(h.bridge.attempts, attempts);
              expect(h.app.errorMessage, _failed);
              expect(h.app.accountSessionExpired, isFalse);
            });
          }

          for (final (code, kind) in _accountRefusals) {
            test('an account refused by the check ($code) is told so and '
                'keeps the tunnel', () async {
              final h = await connected(
                preference: preference,
                killSwitch: killSwitch,
              );
              final attempts = [...h.bridge.attempts];
              h.server.beforeRequest['devices'] = () =>
                  throw refusal(HttpStatus.forbidden, code);

              await changeTo(h.app, serverB);

              expectOn(h, serverA);
              expect(h.bridge.attempts, attempts);
              expect(h.app.deviceEnrollmentIssue?.kind, kind);
            });
          }

          test('a session refused by the check ends over the tunnel', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            final attempts = [...h.bridge.attempts];
            h.server.beforeRequest['devices'] = () =>
                throw refusal(HttpStatus.unauthorized, 'unauthorized');

            await changeTo(h.app, serverB);

            expect(h.app.vpnStatus, VpnStatus.connected);
            expect(h.app.tunnelLocationId, serverA.id);
            expect(h.bridge.connected, isTrue);
            expect(h.bridge.attempts, attempts);
            expect(h.store.location, serverA.id);
            expect(h.store.savedToken, isNull);
            expect(h.app.errorMessage, _failed);
            expect(h.app.accountSessionExpired, isTrue);
            expect(h.app.signInKeepsVpn, PlatformFeatures.apiUnderKillSwitch);
          });

          test('without an account, the change asks for one and the tunnel '
              'stays', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            await h.app.prepareLocationChange(serverB);
            // The session ends while the dialog is open.
            h.server.beforeRequest['devices'] = () =>
                throw refusal(HttpStatus.unauthorized, 'unauthorized');
            await h.app.refreshDevices();
            final attempts = [...h.bridge.attempts];
            h.app.pendingTargetLocation = serverB;
            await h.app.confirmPreparedLocationChange();
            await settle();

            expect(h.app.vpnStatus, VpnStatus.connected);
            expect(h.app.tunnelLocationId, serverA.id);
            expect(h.bridge.connected, isTrue);
            expect(h.bridge.attempts, attempts);
            expect(h.app.errorMessage, _failed);

            expect(
              await h.app.prepareLocationChange(serverB),
              LocationChangePreparation.signInRequired,
            );
            expect(h.app.pendingTargetLocation, isNull);
          });

          test('a service that cannot be reached brings it back', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            h.server.offline = true;

            await changeTo(h.app, serverB);

            expectOn(h, serverA);
            expect(h.app.errorMessage, _failed);
          });

          for (final answered in const [true, false]) {
            test('a service lost once the tunnel is stopped brings it back '
                '(answered: $answered)', () async {
              final h = await connected(
                preference: preference,
                killSwitch: killSwitch,
              );
              h.server.beforeRequest['register target'] = () {
                h.server.offline = true;
                if (answered) {
                  throw refusal(HttpStatus.serviceUnavailable, 'server_error');
                }
              };

              await changeTo(h.app, serverB);

              expectOn(h, serverA);
              expect(h.app.errorMessage, _failed);
              expect(h.app.deviceEnrollmentIssue, isNull);
            });
          }

          test('a full destination keeps the previous server', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            h.server.beforeRequest['register target'] = () =>
                throw refusal(HttpStatus.conflict, 'server_full');

            await changeTo(h.app, serverB);

            expectOn(h, serverA);
            expect(
              h.app.deviceEnrollmentIssue?.kind,
              DeviceEnrollmentIssueKind.serverFull,
            );

            await h.app.disconnectVpn();
            expect(h.app.vpnStatus, VpnStatus.disconnected);
            await h.app.quickConnect();
            await settle();
            expectOn(h, serverA);

            await h.app.disconnectVpn();
            h.store.autoConnect = true;
            await h.open().initialize();
            await settle();
            expectOn(h, serverA);
          });

          test('a change whose answer is lost still ends there', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            h.server.beforeAnswer['register target'] = () =>
                throw const ApiException(
                  statusCode: HttpStatus.requestTimeout,
                  errorCode: 'request_timeout',
                );

            await changeTo(h.app, serverB);

            expectOn(h, serverB);
            expect(h.app.errorMessage, isNull);
          });

          test('a server that no longer answers can be left', () async {
            final h = await connected(
              preference: preference,
              killSwitch: killSwitch,
            );
            h.server.beforeRequest['devices'] = () =>
                throw const SocketException('synthetic');

            await changeTo(h.app, serverB);

            expectOn(h, serverB);
            expect(h.app.errorMessage, isNull);
          });
        });
      }
    }

    for (final preference in const [
      VpnProtocolPreference.amneziaWg,
      VpnProtocolPreference.stealth,
    ]) {
      test('${preference.name}: a service out of reach or a full destination '
          'keeps the previous server', () async {
        final h = await connected(preference: preference);
        final protocol = h.app.activeProtocol;
        h.server.offline = true;
        await changeTo(h.app, serverB);
        expectOn(h, serverA);
        expect(h.app.activeProtocol, protocol);
        expect(h.app.errorMessage, _failed);

        h.server.offline = false;
        h.server.beforeRequest['register target'] = () =>
            throw refusal(HttpStatus.conflict, 'server_full');
        await changeTo(h.app, serverB);
        expectOn(h, serverA);
        expect(h.app.activeProtocol, protocol);
      });
    }

    test('a Disconnect during the check wins', () async {
      final h = await connected();
      final checking = Completer<void>();
      final answer = Completer<void>();
      h.server.beforeRequest['devices'] = () {
        checking.complete();
        return answer.future;
      };
      await h.app.prepareLocationChange(serverB);
      final changing = h.app.confirmPreparedLocationChange();
      await checking.future;
      // It does not wait for the answer.
      await h.app.disconnectVpn().timeout(const Duration(seconds: 2));
      await changing;
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      answer.complete();
      await settle();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.bridge.protectionActive, isFalse);
      expect(h.server.requests, isNot(contains('register target')));
    });

    test('a refusal of the account is not worked around', () async {
      final h = await connected();
      final attempts = h.bridge.attempts.length;
      h.server.beforeRequest['register target'] = () =>
          throw refusal(HttpStatus.forbidden, 'subscription_required');

      await changeTo(h.app, serverB);

      expect(h.app.vpnStatus, isNot(VpnStatus.connected));
      expect(h.bridge.attempts, hasLength(attempts));
      expect(
        h.app.deviceEnrollmentIssue?.kind,
        DeviceEnrollmentIssueKind.subscriptionRequired,
      );
    });
  });
}
