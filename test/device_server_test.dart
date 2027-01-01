// SPDX-License-Identifier: MPL-2.0
// This PC's device as the service holds it against what the application
// remembers: moves whose answer is cancelled or lost, activations a server
// no longer accepts, devices that are gone, sign-out and account changes.
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

/// The ways the answer to a request the service carried out goes missing.
enum Cut { cancelled, timedOut, dropped }

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<DeviceLab> lab({
    VpnProtocolPreference preference = VpnProtocolPreference.automatic,
    bool killSwitch = true,
    int otherComputers = 0,
  }) async {
    final lab = DeviceLab();
    addTearDown(lab.close);
    lab.store.preference = switch (preference) {
      VpnProtocolPreference.automatic => 'auto',
      final other => other.name.toLowerCase(),
    };
    lab.store.killSwitchSetting = killSwitch;
    for (var index = 0; index < otherComputers; index++) {
      lab.server.addOtherComputer();
    }
    return lab;
  }

  Future<void> settle() => pumpEventQueue(times: 200);

  Future<void> connectTo(AppController app, Location location) async {
    if (app.requiresExplicitDisconnect) await app.disconnectVpn();
    await app.selectLocation(location);
    await app.quickConnect();
    await settle();
  }

  void expectOn(DeviceLab lab, Location location) {
    expect(
      lab.app.vpnStatus,
      VpnStatus.connected,
      reason: lab.app.errorMessage,
    );
    expect(lab.app.tunnelLocationId, location.id);
    expect(lab.computers.single.location, location.id);
    expect(lab.app.realDeviceLocation?.id, location.id);
    expect(lab.app.currentDeviceId, lab.computers.single.id);
    expect(lab.store.deviceId, lab.computers.single.id);
  }

  /// Loses the answer to [request], which the service carries out.
  void cut(DeviceLab lab, String request, Cut kind) {
    lab.server.beforeAnswer[request] = switch (kind) {
      Cut.cancelled => () => unawaited(lab.app.disconnectVpn()),
      Cut.timedOut => () => throw const ApiException(
        statusCode: HttpStatus.requestTimeout,
        errorCode: 'request_timeout',
      ),
      Cut.dropped => () => throw const HttpException('Connection closed'),
    };
  }

  const tryAgainLater =
      'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.';

  desktopPlatforms(() {
    for (final killSwitch in const [true, false]) {
      test('WireGuard asks to try again when the OpenVPN profile of this '
          'computer cannot be given back (kill switch $killSwitch)', () async {
        final h = await lab(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: killSwitch,
        );
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();
        h.computers.single.openVpn = true;
        h.server.beforeRequest['release openvpn'] = () =>
            throw refusal(HttpStatus.serviceUnavailable, 'node_unavailable');
        await connectTo(app, serverB);
        expect(h.server.beforeRequest, isEmpty, reason: 'refused once');
        expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
        // Removing the device would be useless: the service only failed once.
        expect(app.deviceEnrollmentIssue?.message, tryAgainLater);
        expect(h.computers.single.location, serverA.id);
        await app.retryConnection();
        await settle();
        expectOn(h, serverB);
      });
    }

    group('a server change whose answer is missing', () {
      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.stealth,
      ]) {
        for (final killSwitch in const [true, false]) {
          for (final kind in Cut.values) {
            test('${preference.name}, kill switch $killSwitch, ${kind.name}: '
                'the previous server still connects', () async {
              final h = await lab(
                preference: preference,
                killSwitch: killSwitch,
              );
              final app = h.open();
              await app.initialize();
              await settle();
              await connectTo(app, serverA);
              expectOn(h, serverA);

              if (app.requiresExplicitDisconnect) await app.disconnectVpn();
              await app.selectLocation(serverB);
              cut(h, 'register target', kind);
              await app.quickConnect();
              await settle();
              expect(h.server.requests, contains('register target'));
              expect(h.computers.single.location, serverB.id);

              h.bridge.attempts.clear();
              await connectTo(app, serverA);
              expectOn(h, serverA);
              // Not first with the configuration of before the move.
              expect(h.bridge.attempts, hasLength(1));
            });
          }
        }
      }

      for (final kind in const [Cut.timedOut, Cut.dropped]) {
        test('OpenVPN, ${kind.name}: WireGuard still connects to the previous '
            'server', () async {
          final h = await lab(preference: VpnProtocolPreference.wireGuard);
          h.openVpn.available = true;
          final app = h.open();
          await app.initialize();
          await settle();
          await connectTo(app, serverA);
          await app.disconnectVpn();
          await app.setProtocolPreference(VpnProtocolPreference.openVpn);
          cut(h, 'migrate target', kind);
          await connectTo(app, serverB);
          expect(h.computers.single.location, serverB.id);

          if (app.requiresExplicitDisconnect) await app.disconnectVpn();
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
          await connectTo(app, serverA);
          expectOn(h, serverA);
        });
      }

      test(
        'an enrollment answered after the stop is kept, tunnel aside',
        () async {
          final h = await lab();
          final app = h.open();
          await app.initialize();
          await settle();
          await connectTo(app, serverA);
          await app.disconnectVpn();
          await app.selectLocation(serverB);
          cut(h, 'register target', Cut.cancelled);
          await app.quickConnect();
          await settle();

          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(h.bridge.connected, isFalse);
          expect(app.realDeviceLocation?.id, serverB.id);
          expect(h.store.cache?.location.id, serverB.id);
          expect(h.store.cache?.configuration.endpoint, '198.51.100.20:51820');
        },
      );

      test('the previous server connects offline when the service never '
          'received the request', () async {
        final h = await lab();
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();

        h.server.offline = true;
        await connectTo(app, serverB);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        await connectTo(app, serverA);
        expectOn(h, serverA);
      });

      test('a device list that never answers delays the activation by five '
          'seconds at most', () async {
        final h = await lab();
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();
        await app.selectLocation(serverB);
        h.server.beforeRequest['register target'] = () =>
            throw const SocketException('Simulated');
        await app.quickConnect();
        await app.disconnectVpn();

        final never = Completer<void>();
        h.server.beforeRequest['devices'] = () => never.future;
        await app.selectLocation(serverA);
        final waited = Stopwatch()..start();
        await app.quickConnect();
        expect(waited.elapsed, lessThan(const Duration(seconds: 8)));
        expectOn(h, serverA);
        // The late answer changes nothing under the tunnel.
        never.complete();
        await settle();
        expectOn(h, serverA);
      });

      test('a refusal the service sent leaves the previous activation '
          'trusted', () async {
        final h = await lab();
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();
        await app.selectLocation(serverB);
        h.server.beforeRequest['register target'] = () =>
            throw refusal(HttpStatus.conflict, 'server_full');
        await app.quickConnect();
        await app.disconnectVpn();
        await settle();
        final reads = h.server.deviceReads;
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expect(h.server.deviceReads, reads);
      });
    });

    group('a device binding that could not be stored', () {
      test('revocation still retires the pending first enrollment', () async {
        final h = await lab(killSwitch: false);
        h.store.failDeviceIdWrite = true;
        final app = h.open();
        await app.initialize();
        await settle();
        await app.refreshDevices();
        await settle();
        expect(app.currentDeviceId, h.computers.single.id);
        expect(h.store.deviceId, isNull);
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        expect(await h.store.pendingDeviceEnrollment(accountA.userId), isNull);
        expect(h.computers, isEmpty);
      });

      test('an answer after cancellation cannot bypass '
          'durable storage', () async {
        final h = await lab(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: false,
        );
        h.openVpn.available = true;
        h.store.removedDeviceAccountValue = accountA.userId;
        h.store.failDeviceIdWrite = true;
        final app = h.open();
        await app.initialize();
        await settle();
        cut(h, 'register source', Cut.cancelled);
        await app.quickConnect();
        await settle();
        expect(app.currentDeviceId, h.computers.single.id);
        expect(h.store.deviceId, isNull);
        expect(h.store.cache, isNotNull);
        expect(app.canResumeOffline, isTrue);
        final cancelled = h.store.deviceIdWrites;
        await app.quickConnect();
        await settle();
        expect(h.bridge.attempts, isEmpty);
        expect(h.store.deviceIdWrites, greaterThan(cancelled));
        expect(app.vpnStatus, VpnStatus.error);

        final attempts = h.store.deviceIdWrites;
        await app.renewOpenVpnProfile();
        expect(h.store.deviceIdWrites, greaterThan(attempts));
        expect(h.openVpn.importCalls, 0);
        expect(app.vpnStatus, VpnStatus.error);

        h.store.failDeviceIdWrite = false;
        await connectTo(app, serverA);
        expectOn(h, serverA);
      });

      for (final recalled in [false, true]) {
        test('OpenVPN waits for a successful write after '
            '${recalled ? 'recall' : 'background preparation'}', () async {
          final h = await lab(killSwitch: false);
          h.openVpn.available = true;
          if (recalled) {
            await h.open().initialize();
            await settle();
            expect(h.store.deviceId, h.computers.single.id);
            expect((await h.store.deviceOwner())?.deviceId, h.store.deviceId);
            h.store.deviceId = null;
          }
          h.store.failDeviceIdWrite = true;
          final before = h.store.deviceIdWrites;
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.currentDeviceId, h.computers.single.id);
          expect(h.store.deviceIdWrites, greaterThan(before));
          expect(h.store.deviceId, isNull);

          await app.setProtocolPreference(VpnProtocolPreference.openVpn);
          await settle();
          final attempts = h.store.deviceIdWrites;
          await app.quickConnect();
          await settle();
          expect(h.store.deviceIdWrites, greaterThan(attempts));
          expect(h.store.deviceId, isNull);
          expect(h.server.openVpnRequests, 0);
          expect(h.openVpn.importCalls, 0);
          expect(app.vpnStatus, VpnStatus.error);

          h.store.failDeviceIdWrite = false;
          await app.retryConnection();
          await settle();
          expectOn(h, serverA);
          expect(app.activeProtocol, VpnProtocol.openVpn);
          expect(h.openVpn.importCalls, 1);
        });
      }
    });

    group('a first enrollment whose answer is missing', () {
      for (final removed in [false, true]) {
        test('automatic AmneziaWG can recover the original WireGuard '
            'enrollment but cannot replace it (removed: $removed)', () async {
          final h = await lab(
            preference: VpnProtocolPreference.amneziaWg,
            killSwitch: false,
          );
          cut(h, 'register source', Cut.dropped);
          await h.open().initialize();
          await settle();
          final original = h.computers.single.id;
          expect(h.store.deviceId, isNull);
          expect(h.store.removedDeviceAccountValue, isNull);
          expect(await h.store.pendingDeviceEnrollment(accountA.userId), (
            protocol: VpnProtocol.wireGuard,
            locationId: serverA.id,
          ));
          if (removed) {
            h.server.removeDevice(original);
            // The list alone cannot distinguish keys on the same node.
            h.server.addOtherComputer();
            h.server.devicesOfAccount.single.wireGuardKey = 'another-key';
          }
          h.store.autoConnect = true;
          final app = h.open();
          await app.initialize();
          await settle();
          if (removed) {
            expect(h.computers, isEmpty);
            expect(app.currentDeviceId, isNull);
            expect(h.bridge.attempts, isEmpty);
            expect(app.vpnStatus, isNot(VpnStatus.connected));
            await connectTo(app, serverA);
            expect(h.computers.single.id, isNot(original));
          } else {
            expect(h.computers.single.id, original);
          }
          expectOn(h, serverA);
          expect(app.activeProtocol, VpnProtocol.amneziaWg);
        });
      }

      test('no request is sent without a durable first enrollment', () async {
        final h = await lab(preference: VpnProtocolPreference.wireGuard);
        h.store.failEnrollmentJournal = true;
        final app = h.open();
        await app.initialize();
        await settle();
        await app.quickConnect();
        await settle();
        expect(h.server.requests, isEmpty);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        h.store.failEnrollmentJournal = false;
        await connectTo(app, serverA);
        expectOn(h, serverA);
      });

      test('WireGuard then AmneziaWG after a restart '
          'share the same device', () async {
        final h = await lab(preference: VpnProtocolPreference.wireGuard);
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        cut(h, 'register source', Cut.dropped);
        await app.quickConnect();
        await settle();
        expect(h.computers, hasLength(1));
        expect(app.currentDeviceId, isNull);
        if (app.requiresExplicitDisconnect) await app.disconnectVpn();
        final reopened = h.open();
        await reopened.initialize();
        await settle();
        expect(reopened.currentDeviceId, isNull);
        await reopened.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await connectTo(reopened, serverA);
        expectOn(h, serverA);
        expect(reopened.activeProtocol, VpnProtocol.amneziaWg);
        expect(h.computers.single.wireGuardKey, isNotNull);
        expect(h.computers.single.amneziaKey, isNotNull);
      });

      test('a WireGuard enrollment that never reached the service '
          'allows an AmneziaWG-only destination', () async {
        final h = await lab(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: false,
        );
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        h.server.beforeRequest['register source'] = () =>
            throw const SocketException('Simulated');
        await app.quickConnect();
        await settle();
        expect(h.computers, isEmpty);
        final reopened = h.open();
        await reopened.initialize();
        await settle();
        await reopened.setProtocolPreference(VpnProtocolPreference.amneziaWg);
        await settle();
        const only = Location(
          id: 'target',
          city: 'Target',
          countryCode: 'DE',
          displayName: 'Target',
          supportedProtocols: {VpnProtocol.amneziaWg},
        );
        reopened.locations = const [serverA, only];
        await connectTo(reopened, only);
        expectOn(h, only);
        expect(reopened.activeProtocol, VpnProtocol.amneziaWg);
        expect(h.server.requests, isNot(contains('register target')));
      });

      for (final kind in Cut.values) {
        test(
          'then AmneziaWG: this computer takes one place (${kind.name})',
          () async {
            final h = await lab(
              preference: VpnProtocolPreference.wireGuard,
              otherComputers: 1,
            );
            h.server.limit = 2;
            // Removed from the account: the preparation enrolls nothing.
            h.store.removedDeviceAccountValue = accountA.userId;
            final app = h.open();
            await app.initialize();
            await settle();
            expect(h.computers, isEmpty);
            cut(h, 'register source', kind);
            await app.quickConnect();
            await settle();
            expect(h.computers, hasLength(1));

            if (app.requiresExplicitDisconnect) await app.disconnectVpn();
            await app.setProtocolPreference(VpnProtocolPreference.amneziaWg);
            await app.quickConnect();
            await settle();
            expect(app.activeProtocol, VpnProtocol.amneziaWg);
            expectOn(h, serverA);
            expect(h.computers.single.amneziaKey, isNotNull);
          },
        );
      }

      test('an AmneziaWG enrollment answered after the stop is kept', () async {
        final h = await lab(preference: VpnProtocolPreference.amneziaWg);
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        cut(h, 'create amneziawg source', Cut.cancelled);
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.currentDeviceId, h.computers.single.id);

        await connectTo(app, serverB);
        expectOn(h, serverB);
      });
    });

    group('an AmneziaWG enrollment this computer does not know of', () {
      /// The first enrollment, on A, is carried out without an answer.
      Future<DeviceLab> unanswered({int otherComputers = 0}) async {
        final h = await lab(
          preference: VpnProtocolPreference.amneziaWg,
          otherComputers: otherComputers,
        );
        h.server.limit = otherComputers + 1;
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        cut(h, 'create amneziawg source', Cut.dropped);
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(app.currentDeviceId, isNull);
        expect(h.computers, hasLength(1));
        if (app.requiresExplicitDisconnect) await app.disconnectVpn();
        return h;
      }

      test('audit quota - restart after lost response and change protocol', () async {
        final h = await unanswered(otherComputers: 1);
        final app = h.open();
        await app.initialize();
        await settle();
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(h.server.devicesOfAccount, hasLength(2));
      });

      for (final status in [HttpStatus.unauthorized, HttpStatus.forbidden]) {
        test('a cancelled replay ignores a late HTTP$status', () async {
          final h = await unanswered();
          final app = h.open();
          await app.initialize();
          await settle();
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
          final pending = await h.store.pendingDeviceEnrollment(
            accountA.userId,
          );
          final replay = Completer<void>();
          final answer = Completer<void>();
          h.server.beforeRequest['create amneziawg source'] = () async {
            replay.complete();
            await answer.future;
            throw status == HttpStatus.unauthorized
                ? refusal(status, 'unauthorized')
                : refusal(status, 'subscription_required');
          };
          final connecting = app.quickConnect();
          await replay.future;
          final stopping = app.disconnectVpn();
          answer.complete();
          await Future.wait([connecting, stopping]);
          await settle();
          expect(app.profile, accountA);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.subscriptionErrorMessage, isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(h.computers, hasLength(1));
          expect(
            await h.store.pendingDeviceEnrollment(accountA.userId),
            pending,
          );
          await connectTo(app, serverA);
          expectOn(h, serverA);
        });
      }

      for (final restart in [false, true]) {
        test('two lost responses never consume the spare place '
            '(restart: $restart)', () async {
          final h = await unanswered();
          h.server.limit = 2;
          if (restart) {
            // Only the journal can prevent background preparation here.
            h.store.removedDeviceAccountValue = null;
            await h.open().initialize();
            await settle();
            expect(h.computers, hasLength(1));
            expect(h.app.currentDeviceId, isNull);
          }
          final app = h.app;
          await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
          await settle();
          cut(h, 'create amneziawg source', Cut.timedOut);
          await connectTo(app, serverB);
          expect(h.computers, hasLength(1));
          expect(h.computers.single.wireGuardKey, isNull);
          expect(app.currentDeviceId, isNull);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(await h.store.pendingDeviceEnrollment(accountA.userId), (
            protocol: VpnProtocol.amneziaWg,
            locationId: serverA.id,
          ));

          await connectTo(app, serverB);
          expectOn(h, serverB);
          expect(app.activeProtocol, VpnProtocol.wireGuard);
          expect(
            await h.store.pendingDeviceEnrollment(accountA.userId),
            isNull,
          );
        });
      }

      for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.amneziaWg]) {
        test('a removed AmneziaWG enrollment is not recreated '
            'by automatic ${protocol.name} at restart', () async {
          final h = await unanswered();
          h.server.removeDevice(h.computers.single.id);
          h.store
            ..removedDeviceAccountValue = null
            ..preference = protocol.name.toLowerCase()
            ..autoConnect = true;
          final app = h.open();
          await app.initialize();
          await settle();
          expect(h.computers, isEmpty);
          expect(app.currentDeviceId, isNull);
          expect(h.bridge.attempts, isEmpty);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          await connectTo(app, serverA);
          expectOn(h, serverA);
          expect(app.activeProtocol, protocol);
        });
      }

      for (final otherComputers in const [0, 2]) {
        test('is found again, then moved to another server '
            '($otherComputers other computers)', () async {
          final h = await unanswered(otherComputers: otherComputers);
          await connectTo(h.app, serverB);
          expectOn(h, serverB);
          expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
          expect(h.server.devicesOfAccount, hasLength(otherComputers + 1));
        });

        test('is found again after a restart '
            '($otherComputers other computers)', () async {
          final h = await unanswered(otherComputers: otherComputers);
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.currentDeviceId, isNull);
          await connectTo(app, serverB);
          expectOn(h, serverB);
          expect(app.activeProtocol, VpnProtocol.amneziaWg);
          expect(h.server.devicesOfAccount, hasLength(otherComputers + 1));
        });
      }

      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.stealth,
      ]) {
        for (final location in const [serverA, serverB]) {
          test('takes the only place of this computer when '
              '${preference.name} connects to ${location.id}', () async {
            final h = await unanswered(otherComputers: 1);
            final app = h.app;
            await app.setProtocolPreference(preference);
            await settle();
            await connectTo(app, location);
            expectOn(h, location);
            expect(h.server.devicesOfAccount, hasLength(2));
          });
        }
      }

      for (final preference in const [
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.amneziaWg,
        VpnProtocolPreference.openVpn,
        VpnProtocolPreference.stealth,
      ]) {
        for (final received in [false, true]) {
          test('a hidden enrollment server after restart, '
              '${preference.name} (request received: $received)', () async {
            final h = await lab(
              preference: VpnProtocolPreference.amneziaWg,
              killSwitch: false,
            );
            h.server.limit = 1;
            h.store.removedDeviceAccountValue = accountA.userId;
            h.openVpn.available = true;
            final app = h.open();
            await app.initialize();
            await settle();
            if (received) {
              cut(h, 'create amneziawg source', Cut.dropped);
            } else {
              h.server.beforeRequest['create amneziawg source'] = () =>
                  throw const SocketException('Simulated');
            }
            await app.quickConnect();
            await settle();
            expect(h.computers, hasLength(received ? 1 : 0));
            h.server.hidden.add(serverA.id);
            final reopened = h.open();
            await reopened.initialize();
            await settle();
            await reopened.setProtocolPreference(preference);
            await settle();
            await connectTo(reopened, serverB);
            expectOn(h, serverB);
            if (received) {
              // The old device holds AmneziaWG alone. Giving that profile
              // back frees its single place before moving to another node.
              expect(
                h.server.requests,
                containsAllInOrder([
                  'create amneziawg source',
                  'create amneziawg source',
                  'release amneziawg',
                ]),
              );
            } else {
              expect(
                h.server.requests,
                isNot(contains('create amneziawg source')),
              );
            }
            expect(
              await h.store.pendingDeviceEnrollment(accountA.userId),
              isNull,
            );
          });
        }
      }

      test('a missing enrollment server and a different computer '
          'without AmneziaWG do not block a new enrollment', () async {
        final h = await lab(
          preference: VpnProtocolPreference.amneziaWg,
          killSwitch: false,
          otherComputers: 1,
        );
        h.server.devicesOfAccount.single.location = serverB.id;
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        h.server.beforeRequest['create amneziawg source'] = () =>
            throw const SocketException('Simulated');
        await app.quickConnect();
        await settle();
        expect(h.computers, isEmpty);
        h.server.hidden.add(serverA.id);
        final reopened = h.open();
        await reopened.initialize();
        await settle();
        await reopened.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await connectTo(reopened, serverB);
        expectOn(h, serverB);
        expect(h.server.devicesOfAccount, hasLength(2));
      });

      test('a failed enrollment check cannot rely on '
          'a cached empty list', () async {
        final h = await lab(killSwitch: false);
        h.server.hidden.add(serverA.id);
        await h.store.beginDeviceEnrollment(accountA.userId, (
          protocol: VpnProtocol.amneziaWg,
          locationId: serverA.id,
        ));
        final app = h.open();
        await app.initialize();
        await settle();
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await app.selectLocation(serverB);
        await settle();
        expect(app.devices, isEmpty);
        h.server.beforeRequest['devices'] = () =>
            throw const SocketException('Simulated');
        await app.quickConnect();
        await settle();
        expect(h.computers, isEmpty);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
        await connectTo(app, serverB);
        expectOn(h, serverB);
      });

      test('a server that left the catalogue takes one fresh list '
          'to rule out', () async {
        final h = await lab(killSwitch: false);
        h.server.hidden.add(serverA.id);
        await h.store.beginDeviceEnrollment(accountA.userId, (
          protocol: VpnProtocol.amneziaWg,
          locationId: serverA.id,
        ));
        final app = h.open();
        await app.initialize();
        await settle();
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await app.selectLocation(serverB);
        await settle();
        // Only a second list before the request to B would fail.
        h.server.beforeRequest['devices'] = () =>
            h.server.beforeRequest['devices'] = () =>
                throw const SocketException('Simulated');
        h.server.beforeRequest['register target'] = () =>
            h.server.beforeRequest.remove('devices');
        await app.quickConnect();
        await settle();
        expectOn(h, serverB);
      });

      /// The first enrollment never reached A, where the account has another
      /// computer. A then gives [answer] to the next one.
      Future<DeviceLab> neverReceived(
        VpnProtocolPreference preference, {
        required Object answer,
        String? otherKey = 'another-key',
        bool hidden = false,
      }) async {
        final h = await lab(
          preference: VpnProtocolPreference.amneziaWg,
          otherComputers: 1,
        );
        h.server.devicesOfAccount.single.wireGuardKey = otherKey;
        h.store.removedDeviceAccountValue = accountA.userId;
        h.openVpn.available = true;
        await h.open().initialize();
        await settle();
        h.server.beforeRequest['create amneziawg source'] = () =>
            throw const SocketException('Simulated');
        await h.app.quickConnect();
        await settle();
        expect(h.computers, isEmpty);
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
        if (h.app.requiresExplicitDisconnect) await h.app.disconnectVpn();
        if (hidden) h.server.hidden.add(serverA.id);
        await h.open().initialize();
        await settle();
        await h.app.setProtocolPreference(preference);
        await settle();
        h.server.beforeRequest['create amneziawg source'] = () => throw answer;
        return h;
      }

      final unavailable = refusal(
        HttpStatus.serviceUnavailable,
        'node_unavailable',
      );
      for (final (name, answer, preference, location, hidden) in [
        for (final preference in const [
          VpnProtocolPreference.automatic,
          VpnProtocolPreference.wireGuard,
          VpnProtocolPreference.amneziaWg,
          VpnProtocolPreference.openVpn,
        ])
          ('unavailable', unavailable, preference, serverB, false),
        for (final (name, answer) in [
          ('silent', const SocketException('Simulated')),
          ('full', refusal(HttpStatus.conflict, 'server_full')),
          ('over the limit', refusal(HttpStatus.conflict, 'device_limit')),
        ])
          (name, answer, VpnProtocolPreference.wireGuard, serverB, false),
        (
          'unavailable and hidden',
          unavailable,
          VpnProtocolPreference.wireGuard,
          serverB,
          true,
        ),
        // AmneziaWG alone may be out of order there.
        (
          'unavailable',
          unavailable,
          VpnProtocolPreference.wireGuard,
          serverA,
          false,
        ),
      ]) {
        test('never received by a server still $name does not hold '
            '${preference.name} on ${location.id}', () async {
          final h = await neverReceived(
            preference,
            answer: answer,
            hidden: hidden,
          );
          await connectTo(h.app, location);
          expectOn(h, location);
          expect(h.server.devicesOfAccount, hasLength(2));
          expect(
            await h.store.pendingDeviceEnrollment(accountA.userId),
            isNull,
          );
        });
      }

      test('waits for its failing server while another device there '
          'may be this computer', () async {
        final h = await neverReceived(
          VpnProtocolPreference.wireGuard,
          answer: unavailable,
          otherKey: null,
        );
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(h.computers, isEmpty);
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
      });

      for (final hidden in const [false, true]) {
        for (final preference in VpnProtocolPreference.values) {
          test('goes on with ${preference.name} when the only other AmneziaWG '
              'device is on another server (A hidden: $hidden)', () async {
            final h = await neverReceived(
              preference,
              answer: unavailable,
              otherKey: null,
              hidden: hidden,
            );
            h.server.devicesOfAccount.single
              ..location = serverB.id
              ..amneziaKey = 'another-key';
            await connectTo(h.app, serverB);
            expectOn(h, serverB);
            expect(h.server.devicesOfAccount, hasLength(2));
          });
        }
      }

      test('waits while an AmneziaWG device has no known server', () async {
        final h = await unanswered();
        h.server.hidden.add(serverA.id);
        h.server.unlocated.add(serverA.id);
        await h.open().initialize();
        await settle();
        await h.app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(h.computers.single.wireGuardKey, isNull);
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
      });

      test('removed while its server answers is not enrolled again by the '
          'same connection', () async {
        final h = await unanswered();
        await h.app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        h.server.beforeAnswer['create amneziawg source'] = () async {
          await h.app.refreshDevices();
          expect(
            await h.app.revokeDevice(h.app.devices.single),
            DeviceRevocationResult.revoked,
          );
        };
        await connectTo(h.app, serverB);
        expect(h.server.devicesOfAccount, isEmpty);
        expect(h.app.vpnStatus, VpnStatus.error);
        await connectTo(h.app, serverB);
        expectOn(h, serverB);
      });

      test('waits for its failing server when it was received', () async {
        final h = await unanswered();
        await h.app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        h.server.beforeRequest['create amneziawg source'] = () =>
            throw unavailable;
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(h.computers.single.wireGuardKey, isNull);
        await connectTo(h.app, serverB);
        expectOn(h, serverB);
        expect(h.app.activeProtocol, VpnProtocol.wireGuard);
      });

      test('is kept when the connection is cancelled while the list is '
          'read', () async {
        final h = await neverReceived(
          VpnProtocolPreference.wireGuard,
          answer: unavailable,
        );
        var cancelled = false;
        h.server.beforeRequest['create amneziawg source'] = () {
          h.server.beforeRequest['devices'] = () {
            cancelled = true;
            unawaited(h.app.disconnectVpn());
          };
          throw unavailable;
        };
        await connectTo(h.app, serverB);
        expect(cancelled, isTrue);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.computers, isEmpty);
        expect(
          await h.store.pendingDeviceEnrollment(accountA.userId),
          isNotNull,
        );
      });

      test('never received by the service is not in the way', () async {
        final h = await lab(preference: VpnProtocolPreference.amneziaWg);
        h.store.removedDeviceAccountValue = accountA.userId;
        final app = h.open();
        await app.initialize();
        await settle();
        h.server.beforeRequest['create amneziawg source'] = () =>
            throw const SocketException('Simulated');
        await app.quickConnect();
        await settle();
        expect(h.computers, isEmpty);
        if (app.requiresExplicitDisconnect) await app.disconnectVpn();
        await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
        await connectTo(app, serverB);
        expectOn(h, serverB);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
      });
    });

    group('a server change with AmneziaWG', () {
      /// Connected once to A with AmneziaWG, then stopped or not.
      Future<DeviceLab> used({
        bool killSwitch = true,
        bool withWireGuard = true,
        bool stopped = true,
      }) async {
        final h = await lab(
          preference: VpnProtocolPreference.amneziaWg,
          killSwitch: killSwitch,
        );
        if (!withWireGuard) {
          // Added by an AmneziaWG connection, not by the preparation.
          h.store.removedDeviceAccountValue = accountA.userId;
          h.bridge.stealthVersion = null;
        }
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        expect(
          h.computers.single.wireGuardKey,
          withWireGuard ? isNotNull : isNull,
        );
        if (stopped) await app.disconnectVpn();
        h.server.requests.clear();
        h.bridge.attempts.clear();
        return h;
      }

      for (final killSwitch in const [true, false]) {
        for (final stopped in const [true, false]) {
          test('gives back the OpenVPN profile that holds the device (kill '
              'switch $killSwitch, stopped $stopped)', () async {
            final h = await used(killSwitch: killSwitch, stopped: stopped);
            h.computers.single.openVpn = true;
            var opened = false;
            h.openVpn.onDisconnect = () =>
                opened = killSwitch && !h.bridge.protectionActive;
            if (stopped) {
              await connectTo(h.app, serverB);
            } else {
              await h.app.prepareLocationChange(serverB);
              await h.app.confirmPreparedLocationChange();
              await settle();
            }
            expectOn(h, serverB);
            expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
            expect(opened, isFalse, reason: 'the kill switch keeps blocking');
            expect(h.server.requests.take(5), [
              'release amneziawg',
              'register target',
              'release openvpn',
              'register target',
              'attach amneziawg',
            ]);
          });
        }
      }

      test('asks to try again when the OpenVPN profile cannot be given '
          'back', () async {
        final h = await used();
        h.computers.single.openVpn = true;
        h.server.beforeRequest['release openvpn'] = () =>
            throw refusal(HttpStatus.serviceUnavailable, 'node_unavailable');
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, isNot(VpnStatus.connected));
        expect(h.app.deviceEnrollmentIssue?.message, tryAgainLater);
        expect(h.computers.single.location, serverA.id);
        // The next attempt is not in the way of this one.
        await h.app.retryConnection();
        await settle();
        expectOn(h, serverB);
      });

      for (final request in ['release amneziawg', 'release openvpn']) {
        for (final status in [HttpStatus.unauthorized, HttpStatus.forbidden]) {
          test('$request preserves the HTTP$status account refusal', () async {
            final h = await used();
            h.computers.single.openVpn = request == 'release openvpn';
            await h.app.refreshSubscription();
            expect(h.app.subscription?.hasAccess, isTrue);
            h.server.beforeRequest[request] = () =>
                throw status == HttpStatus.unauthorized
                    ? refusal(status, 'unauthorized')
                    : refusal(status, 'subscription_required');
            await connectTo(h.app, serverB);
            expect(h.computers.single.location, serverA.id);
            expect(h.bridge.attempts, isEmpty);
            expect(h.app.isConnectionBusy, isFalse);
            expect(h.app.vpnStatus, isNot(VpnStatus.connected));
            if (status == HttpStatus.unauthorized) {
              expect(h.app.profile, isNull);
              expect(h.app.subscription, isNull);
            } else {
              expect(h.app.profile, accountA);
              expect(h.app.subscriptionErrorMessage, 'Abonnement requis');
              expect(
                h.app.deviceEnrollmentIssue?.kind,
                DeviceEnrollmentIssueKind.subscriptionRequired,
              );
              await h.app.refreshSubscription();
              expect(h.app.deviceEnrollmentIssue, isNull);
              await connectTo(h.app, serverB);
              expectOn(h, serverB);
            }
          });
        }
      }

      for (final killSwitch in const [true, false]) {
        for (final failure in <Object>[
          const SocketException('Simulated'),
          const HttpException('Connection closed'),
          const ApiException(
            statusCode: HttpStatus.requestTimeout,
            errorCode: 'request_timeout',
          ),
        ]) {
          test('ends on a failure when the move has no answer '
              '(${failure.runtimeType}, kill switch $killSwitch)', () async {
            final h = await used(killSwitch: killSwitch);
            h.server.beforeRequest['register target'] = () => throw failure;
            await connectTo(h.app, serverB);
            expect(h.app.isConnectionBusy, isFalse);
            expect(h.app.vpnStatus, VpnStatus.error);
            expect(
              h.app.errorMessage ?? h.app.deviceEnrollmentIssue?.message,
              isNotNull,
            );
            await h.app.retryConnection();
            await settle();
            expectOn(h, serverB);
          });
        }
      }

      for (final withWireGuard in const [true, false]) {
        final device = withWireGuard ? 'WireGuard too' : 'AmneziaWG alone';
        test('connects at once when the first answer to the withdrawal is '
            'lost ($device)', () async {
          final h = await used(withWireGuard: withWireGuard);
          cut(h, 'release amneziawg', Cut.dropped);
          await connectTo(h.app, serverB);
          expectOn(h, serverB);
          expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
        });

        test('connects at the next attempt when the withdrawal timed out '
            '($device)', () async {
          final h = await used(withWireGuard: withWireGuard);
          cut(h, 'release amneziawg', Cut.timedOut);
          await connectTo(h.app, serverB);
          expect(h.app.vpnStatus, isNot(VpnStatus.connected));
          await connectTo(h.app, serverB);
          expectOn(h, serverB);
          expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
        });

        for (final kind in const [Cut.cancelled, Cut.timedOut]) {
          for (final preference in const [
            VpnProtocolPreference.amneziaWg,
            VpnProtocolPreference.automatic,
          ]) {
            test('goes back to the first server after a withdrawal without '
                'answer ($device, ${kind.name}, ${preference.name})', () async {
              final h = await used(withWireGuard: withWireGuard);
              cut(h, 'release amneziawg', kind);
              await connectTo(h.app, serverB);
              expect(h.app.vpnStatus, isNot(VpnStatus.connected));
              expect(h.computers, hasLength(withWireGuard ? 1 : 0));
              if (h.app.requiresExplicitDisconnect) {
                await h.app.disconnectVpn();
              }
              await h.app.setProtocolPreference(preference);
              await connectTo(h.app, serverA);
              expectOn(h, serverA);
              if (preference == VpnProtocolPreference.amneziaWg) {
                expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
              }
              expect(h.app.deviceEnrollmentIssue, isNull);

              await connectTo(h.app, serverB);
              expectOn(h, serverB);
            });
          }
        }
      }

      test('goes back offline when the withdrawal never left this '
          'computer', () async {
        final h = await used();
        h.server.offline = true;
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, isNot(VpnStatus.connected));
        await connectTo(h.app, serverA);
        expectOn(h, serverA);
        expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
      });

      test('of a device that held AmneziaWG alone marks no removal', () async {
        final h = await used(withWireGuard: false);
        h.server.beforeRequest['create amneziawg target'] = () =>
            throw refusal(HttpStatus.serviceUnavailable, 'node_unavailable');
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, isNot(VpnStatus.connected));
        expect(h.computers, isEmpty);
        expect(h.store.removedDeviceAccountValue, isNull);
      });
    });

    test('a refreshed device list replaces the AmneziaWG configuration the '
        'service changed', () async {
      final h = await lab(preference: VpnProtocolPreference.amneziaWg);
      final app = h.open();
      await app.initialize();
      await settle();
      await connectTo(app, serverA);
      await app.disconnectVpn();
      h.bridge.attempts.clear();
      h.server.requests.clear();
      h.server.generation++;
      await app.refreshDevices();
      await settle();
      await connectTo(app, serverA);
      expectOn(h, serverA);
      expect(h.bridge.attempts, ['amneziawg source']);
      expect(h.server.requests, isEmpty, reason: 'the profile was only read');
    });

    group('a computer removed from the account, with Stealth', () {
      /// Connected once with Stealth, then removed by another client.
      Future<DeviceLab> removed({required bool expired}) async {
        final h = await lab(preference: VpnProtocolPreference.stealth);
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        await app.disconnectVpn();
        if (expired) h.now = h.server.stealthIssued = DateTime.utc(2030, 2);
        h.server.removeDevice(h.computers.single.id);
        return h;
      }

      for (final expired in const [true, false]) {
        test('is added again by one connection (entries expired '
            '$expired)', () async {
          final h = await removed(expired: expired);
          await h.app.quickConnect();
          await settle();
          expectOn(h, serverA);
          expect(h.app.activeProtocol, VpnProtocol.stealth);
        });

        test('is added again at the next connection when the list could not '
            'be read (entries expired $expired)', () async {
          final h = await removed(expired: expired);
          h.server.beforeRequest['devices'] = () =>
              throw const SocketException('Simulated');
          await h.app.quickConnect();
          await settle();
          expect(h.app.vpnStatus, VpnStatus.blocked);
          await h.app.retryConnection();
          await settle();
          expectOn(h, serverA);
          expect(h.app.activeProtocol, VpnProtocol.stealth);
        });
      }
    });

    // The answer to an attachment does not name the server of the device.
    group('a device moved by another client during an attachment', () {
      Future<DeviceLab> withoutActivation() async {
        final h = await lab(preference: VpnProtocolPreference.stealth);
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();
        h.close();
        h.store.cache = null;
        return h;
      }

      /// The list, read again meanwhile, names the new server.
      Future<void> move(DeviceLab h) async {
        h.computers.single
          ..location = serverB.id
          ..amneziaKey = null;
        await h.app.refreshDevices();
      }

      void expectServerAnswering(DeviceLab h) => expect(
        h.store.cache?.configuration.endpoint,
        h.server.configurationOf(h.computers.single).endpoint,
      );

      test('by the background preparation', () async {
        final h = await withoutActivation();
        h.server.beforeRequest['attach'] = () => move(h);
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.realDeviceLocation?.id, serverB.id);
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expectServerAnswering(h);
      });

      test('by the connection', () async {
        final h = await withoutActivation();
        h.server.beforeRequest['attach'] = () =>
            throw const SocketException('Simulated');
        final app = h.open();
        await app.initialize();
        await settle();
        expect(h.store.cache, isNull);
        h.server.beforeRequest['attach'] = () => move(h);
        await connectTo(app, serverA);
        expect(h.server.beforeRequest, isEmpty);
        expectOn(h, serverA);
        expectServerAnswering(h);
      });

      test('before the connection, while the list cannot be read', () async {
        final h = await withoutActivation();
        h.server.beforeRequest['devices'] = () =>
            throw const SocketException('Simulated');
        final app = h.open();
        await app.initialize();
        await settle();
        h.computers.single
          ..location = serverB.id
          ..amneziaKey = null;
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expectServerAnswering(h);
      });
    });

    group('an activation no server answers any more', () {
      const wireGuardBased = [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.stealth,
      ];

      Future<DeviceLab> connected(
        VpnProtocolPreference preference, {
        bool killSwitch = true,
      }) async {
        final h = await lab(preference: preference, killSwitch: killSwitch);
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        await app.disconnectVpn();
        h.bridge.attempts.clear();
        h.server.requests.clear();
        return h;
      }

      for (final preference in wireGuardBased) {
        for (final killSwitch in const [true, false]) {
          test('${preference.name}, kill switch $killSwitch: a new server key '
              'is asked for, and connects', () async {
            final h = await connected(preference, killSwitch: killSwitch);
            h.server.generation++;
            await h.app.quickConnect();
            await settle();
            expectOn(h, serverA);
            expect(h.server.requests, ['attach']);
            expect(
              h.store.cache?.configuration.serverPublicKey,
              h.server.configurationOf(h.computers.single).serverPublicKey,
            );
          });

          test('${preference.name}, kill switch $killSwitch: a computer '
              'removed by another client is added again', () async {
            final h = await connected(preference, killSwitch: killSwitch);
            h.server.removeDevice(h.computers.single.id);
            await h.app.quickConnect();
            await settle();
            expectOn(h, serverA);
            expect(h.server.requests.where((r) => r.startsWith('register')), [
              'register source',
              'register source',
            ], reason: 'the withdrawn key is refused once, then replaced');
          });
        }

        test('${preference.name}: a device moved by another client is brought '
            'back', () async {
          final h = await connected(preference);
          h.computers.single
            ..location = serverB.id
            ..amneziaKey = null;
          await h.app.quickConnect();
          await settle();
          expectOn(h, serverA);
        });

        test('${preference.name}: an activation that still holds is not '
            'started again', () async {
          final h = await connected(preference);
          h.bridge
            ..wireGuardBlocked = true
            ..amneziaBlocked = true
            ..stealthBlocked = true;
          await h.app.quickConnect();
          await settle();
          expect(h.app.vpnStatus, VpnStatus.blocked);
          expect(h.app.errorMessage, isNotNull);
          expect(
            h.bridge.attempts.toSet(),
            hasLength(h.bridge.attempts.length),
          );
          expect(h.server.requests, ['attach']);
          expect(h.bridge.protectionActive, isTrue);
        });

        test('${preference.name}: without the service, the failure stays the '
            'one of the tunnel', () async {
          final h = await connected(preference);
          h.server
            ..generation += 1
            ..offline = true;
          final cached = h.store.cache;
          await h.app.quickConnect();
          await settle();
          expect(h.app.vpnStatus, VpnStatus.blocked);
          expect(
            h.bridge.attempts.toSet(),
            hasLength(h.bridge.attempts.length),
          );
          expect(h.store.cache, same(cached));

          h.server.offline = false;
          await h.app.retryConnection();
          await settle();
          expectOn(h, serverA);
        });

        test('${preference.name}: a stop while the service is asked is '
            'kept', () async {
          final h = await connected(preference);
          h.server.generation++;
          h.server.beforeAnswer['attach'] = () =>
              unawaited(h.app.disconnectVpn());
          await h.app.quickConnect();
          await settle();
          expect(h.app.vpnStatus, VpnStatus.disconnected);
          expect(h.bridge.connected, isFalse);
          expect(h.bridge.protectionActive, isFalse);
        });
      }

      test('AmneziaWG: a new server key is read, and connects', () async {
        final h = await connected(VpnProtocolPreference.amneziaWg);
        h.server.generation++;
        await h.app.quickConnect();
        await settle();
        expectOn(h, serverA);
        expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
        expect(h.bridge.attempts, ['amneziawg source', 'amneziawg source']);
      });

      test('AmneziaWG: a computer removed by another client is added '
          'again', () async {
        final h = await connected(VpnProtocolPreference.amneziaWg);
        h.server.removeDevice(h.computers.single.id);
        await h.app.quickConnect();
        await settle();
        expectOn(h, serverA);
        expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
      });

      test(
        'AmneziaWG: a profile that still holds is not started again',
        () async {
          final h = await connected(VpnProtocolPreference.amneziaWg);
          h.bridge.amneziaBlocked = true;
          await h.app.quickConnect();
          await settle();
          expect(h.app.vpnStatus, VpnStatus.blocked);
          expect(h.bridge.attempts, ['amneziawg source']);
          expect(h.computers, hasLength(1));
        },
      );

      test('a refusal the service then gives is shown', () async {
        final h = await connected(VpnProtocolPreference.wireGuard);
        h.server.generation++;
        h.server.beforeRequest['attach'] = () =>
            throw refusal(HttpStatus.forbidden, 'subscription_required');
        await h.app.quickConnect();
        await settle();
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(
          h.app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.subscriptionRequired,
        );
      });
    });

    group('an automatic reconnection no server answers', () {
      /// Lets the fake time pass until [command] ends.
      Future<void> run(WidgetTester tester, Future<void> command) async {
        var done = false;
        unawaited(command.whenComplete(() => done = true));
        for (var tick = 0; tick < 200 && !done; tick++) {
          await tester.pump(const Duration(milliseconds: 100));
        }
        expect(done, isTrue, reason: 'the command never ended');
        await tester.pump();
      }

      Future<DeviceLab> dropped(
        WidgetTester tester,
        VpnProtocolPreference preference,
        void Function(DeviceLab h) change,
      ) async {
        final h = await lab(preference: preference);
        final app = h.open();
        await run(tester, app.initialize());
        await run(tester, app.quickConnect());
        expect(app.vpnStatus, VpnStatus.connected);
        h.bridge.attempts.clear();
        h.server.requests.clear();
        change(h);
        h.bridge.connected = false;
        await run(tester, app.checkTunnelHealthNow());
        await run(tester, app.checkTunnelHealthNow());
        expect(app.vpnStatus, VpnStatus.blocked);
        for (final delay in const [3, 6, 12, 24, 48, 96]) {
          await tester.pump(Duration(seconds: delay));
          await tester.pump();
          expect(h.bridge.protectionActive, isTrue);
        }
        return h;
      }

      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.stealth,
        VpnProtocolPreference.amneziaWg,
      ]) {
        testWidgets('${preference.name}: asks for the new server key', (
          tester,
        ) async {
          final h = await dropped(
            tester,
            preference,
            (h) => h.server.generation++,
          );
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.server.requests, [
            if (preference != VpnProtocolPreference.amneziaWg) 'attach',
          ]);
          h.close();
        });

        testWidgets('${preference.name}: never adds a removed computer again '
            'by itself', (tester) async {
          final h = await dropped(
            tester,
            preference,
            (h) => h.server.removeDevice(h.computers.single.id),
          );
          expect(h.app.vpnStatus, VpnStatus.blocked);
          expect(h.computers, isEmpty);
          expect(
            h.app.deviceEnrollmentIssue?.message,
            'Cet appareil a été retiré de votre compte. Relancez la '
            'connexion pour l’ajouter de nouveau.',
          );
          final attempts = h.bridge.attempts.length;
          for (var minute = 0; minute < 11; minute++) {
            await run(tester, h.app.checkTunnelHealthNow());
            await tester.pump(const Duration(minutes: 1));
          }
          expect(h.bridge.attempts, hasLength(attempts));

          await run(tester, h.app.retryConnection());
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.computers, hasLength(1));
          h.close();
        });
      }
    });

    group('a device the service no longer has', () {
      /// This computer, removed from the account, tries AmneziaWG first: the
      /// tunnel fails and the device made for it is given back.
      Future<DeviceLab> returned(Cut kind) async {
        final h = await lab(preference: VpnProtocolPreference.amneziaWg);
        h.store.removedDeviceAccountValue = accountA.userId;
        h.bridge.amneziaBlocked = true;
        final app = h.open();
        await app.initialize();
        await settle();
        cut(h, 'release amneziawg', kind);
        await app.quickConnect();
        await settle();
        expect(h.server.requests, contains('release amneziawg'));
        expect(h.computers, isEmpty);
        if (app.requiresExplicitDisconnect) await app.disconnectVpn();
        return h;
      }

      for (final kind in Cut.values) {
        test('after an AmneziaWG device was given back (${kind.name}), '
            'Automatic connects', () async {
          final h = await returned(kind);
          await h.app.setProtocolPreference(VpnProtocolPreference.automatic);
          await h.app.quickConnect();
          await settle();
          expectOn(h, serverA);
        });
      }

      test('a device given back is forgotten although the connection was '
          'cancelled', () async {
        final h = await returned(Cut.cancelled);
        expect(h.app.currentDeviceId, isNull);
        expect(h.store.deviceId, isNull);
      });

      test('an attachment refused because the device is gone enrolls this '
          'computer once', () async {
        final h = await lab(preference: VpnProtocolPreference.stealth);
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        await app.disconnectVpn();
        h.close();
        h.store.cache = null;
        h.server.beforeRequest['attach'] = () =>
            throw const SocketException('Simulated');
        final next = h.open();
        await next.initialize();
        await settle();
        expect(h.store.cache, isNull);
        h.server.beforeRequest['attach'] = () =>
            h.server.removeDevice(h.computers.single.id);
        await connectTo(next, serverA);
        expectOn(h, serverA);
      });
    });

    group('removing this computer', () {
      /// Connected once to A, then disconnected.
      Future<DeviceLab> used({
        VpnProtocolPreference preference = VpnProtocolPreference.automatic,
        bool killSwitch = true,
        int otherComputers = 0,
      }) async {
        final h = await lab(
          preference: preference,
          killSwitch: killSwitch,
          otherComputers: otherComputers,
        );
        h.openVpn.available = preference == VpnProtocolPreference.openVpn;
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        await app.disconnectVpn();
        await app.refreshDevices();
        return h;
      }

      VpnDevice listed(DeviceLab h) => h.app.devices.singleWhere(
        (item) => item.deviceId == h.app.currentDeviceId,
      );

      for (final killSwitch in const [true, false]) {
        test('during an enrollment leaves no computer on the account (kill '
            'switch $killSwitch)', () async {
          final h = await used(
            preference: VpnProtocolPreference.wireGuard,
            killSwitch: killSwitch,
          );
          final reached = Completer<void>();
          final held = Completer<void>();
          h.server.beforeRequest['register target'] = () {
            reached.complete();
            return held.future;
          };
          await h.app.selectLocation(serverB);
          final connecting = h.app.quickConnect();
          await reached.future;
          h.server.beforeAnswer['remove'] = () async {
            if (!held.isCompleted) held.complete();
            await settle();
          };
          final removal = h.app.revokeDevice(listed(h));
          await settle();
          expect(h.app.vpnStatus, VpnStatus.disconnecting);
          if (!held.isCompleted) held.complete();

          expect(await removal, DeviceRevocationResult.revoked);
          await connecting;
          await settle();
          expect(h.computers, isEmpty);
          expect(h.server.requests.last, 'remove');
          expect(h.app.currentDeviceId, isNull);
          expect(h.store.deviceId, isNull);
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(h.app.vpnStatus, VpnStatus.disconnected);
          expect(h.app.requiresExplicitDisconnect, isFalse);
        });

        test('after a Disconnect during an enrollment waits for its answer '
            '(kill switch $killSwitch)', () async {
          final h = await used(
            preference: VpnProtocolPreference.wireGuard,
            killSwitch: killSwitch,
          );
          final reached = Completer<void>();
          final held = Completer<void>();
          h.server.beforeRequest['register target'] = () {
            reached.complete();
            return held.future;
          };
          await h.app.selectLocation(serverB);
          final connecting = h.app.quickConnect();
          await reached.future;
          final stopping = h.app.disconnectVpn();
          final removal = h.app.revokeDevice(listed(h));
          await settle();
          expect(h.server.requests, isNot(contains('remove')));
          held.complete();

          expect(await removal, DeviceRevocationResult.revoked);
          await Future.wait([connecting, stopping]);
          await settle();
          expect(h.server.requests.last, 'remove');
          expect(h.computers, isEmpty);
          expect(h.app.currentDeviceId, isNull);
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(h.app.vpnStatus, VpnStatus.disconnected);
          expect(h.app.isConnectionBusy, isFalse);
        });

        test('that fails during a connection leaves the native state (kill '
            'switch $killSwitch)', () async {
          final h = await used(
            preference: VpnProtocolPreference.wireGuard,
            killSwitch: killSwitch,
          );
          final reached = Completer<void>();
          final held = Completer<void>();
          h.server.beforeRequest['register target'] = () {
            reached.complete();
            return held.future;
          };
          await h.app.selectLocation(serverB);
          final connecting = h.app.quickConnect();
          await reached.future;
          h.server.offline = true;
          final removal = h.app.revokeDevice(listed(h));
          await settle();
          held.complete();

          expect(await removal, DeviceRevocationResult.failed);
          await connecting;
          await settle();
          expect(h.app.deviceErrorMessage, isNotNull);
          expect(
            h.app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
          );
          expect(h.bridge.protectionActive, killSwitch);
          expect(h.app.isConnectionBusy, isFalse);

          h.server.offline = false;
          await h.app.selectLocation(serverA);
          await h.app.retryConnection();
          await settle();
          if (h.app.vpnStatus != VpnStatus.connected) {
            await h.app.quickConnect();
          }
          expectOn(h, serverA);
        });
      }

      for (final kind in const [Cut.timedOut, Cut.dropped]) {
        test(
          'again after a lost answer erases its identity (${kind.name})',
          () async {
            final h = await used();
            cut(h, 'remove', kind);
            expect(
              await h.app.revokeDevice(listed(h)),
              DeviceRevocationResult.failed,
            );
            expect(h.computers, isEmpty);
            expect(h.app.currentDeviceId, isNotNull);
            expect(h.bridge.hasWireGuardKey, isTrue);

            expect(
              await h.app.revokeDevice(listed(h)),
              DeviceRevocationResult.revoked,
            );
            expect(h.app.deviceErrorMessage, isNull);
            expect(h.app.currentDeviceId, isNull);
            expect(h.bridge.hasWireGuardKey, isFalse);
            expect(h.store.removedDeviceAccountValue, accountA.userId);
          },
        );

        test('with a lost answer erases its identity once the list tells '
            '(${kind.name})', () async {
          final h = await used();
          cut(h, 'remove', kind);
          expect(
            await h.app.revokeDevice(listed(h)),
            DeviceRevocationResult.failed,
          );
          await h.app.refreshDevices();
          await settle();
          expect(h.app.currentDeviceId, isNull);
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(h.app.deviceErrorMessage, isNull);
          expect(h.app.isLoadingDevices, isFalse);
          expect(h.store.removedDeviceAccountValue, accountA.userId);
        });

        test('with a lost answer stops no tunnel when the list tells '
            '(${kind.name})', () async {
          final h = await used();
          await h.app.quickConnect();
          await settle();
          cut(h, 'remove', kind);
          expect(
            await h.app.revokeDevice(listed(h)),
            DeviceRevocationResult.failed,
          );
          await h.app.refreshDevices();
          await settle();
          expect(h.app.currentDeviceId, isNull);
          expect(h.bridge.protectionActive, isTrue);
          expect(h.app.vpnStatus, VpnStatus.connected);
        });
      }

      for (final killSwitch in const [true, false]) {
        for (final started in const [
          'a connection',
          'a stop',
          'nothing',
          'a connection that waits for it',
        ]) {
          test('and signing out during its first enrollment leaves no '
              'computer on the account ($started, kill switch '
              '$killSwitch)', () async {
            final h = await lab(killSwitch: killSwitch);
            final reached = Completer<void>();
            final held = Completer<void>();
            h.server.beforeRequest['register source'] = () {
              reached.complete();
              return held.future;
            };
            // Without a connection, the preparation enrolls this computer.
            final prepared =
                started == 'nothing' ||
                started == 'a connection that waits for it';
            if (!prepared) {
              h.store.removedDeviceAccountValue = accountA.userId;
            }
            final app = h.open();
            await app.initialize();
            await settle();
            final commands = [
              if (started != 'nothing') app.quickConnect(),
              if (started == 'a stop')
                reached.future.then((_) => app.disconnectVpn()),
            ];
            await reached.future;
            await settle();
            expect(app.currentDeviceId, isNull);
            final forgetting = app.signOutAndForgetDevice();
            await settle();
            expect(app.profile, isNotNull);
            // The window says that the VPN stops, and connects nothing.
            expect(app.vpnStatus, VpnStatus.disconnecting);
            expect(app.isConnectionBusy, isTrue);
            commands.add(app.quickConnect());
            await settle();
            expect(h.bridge.attempts, isEmpty);
            held.complete();

            expect(await forgetting, DeviceForgetResult.forgotten);
            await Future.wait(commands);
            await settle();
            expect(h.computers, isEmpty);
            expect(h.server.requests.last, 'remove');
            expect(app.profile, isNull);
            expect(h.store.deviceId, isNull);
            expect(h.bridge.hasWireGuardKey, isFalse);
            expect(h.bridge.protectionActive, isFalse);
            expect(app.vpnStatus, VpnStatus.disconnected);
            expect(app.isConnectionBusy, isFalse);
            expect(app.errorMessage, isNull);
          });
        }

        test('and signing out during a first enrollment the service refuses '
            'erases its identity (kill switch $killSwitch)', () async {
          final h = await lab(killSwitch: killSwitch);
          h.store.removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await settle();
          final reached = Completer<void>();
          final held = Completer<void>();
          h.server.beforeRequest['register source'] = () async {
            reached.complete();
            await held.future;
            throw refusal(HttpStatus.conflict, 'device_limit');
          };
          final connecting = app.quickConnect();
          await reached.future;
          final forgetting = app.signOutAndForgetDevice();
          await settle();
          held.complete();

          expect(await forgetting, DeviceForgetResult.forgottenLocallyOnly);
          await connecting;
          await settle();
          expect(app.profile, isNull);
          expect(h.computers, isEmpty);
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(h.bridge.protectionActive, isFalse);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.isConnectionBusy, isFalse);
        });

        test('and signing out during a first enrollment, when the removal '
            'fails, keeps the session (kill switch $killSwitch)', () async {
          final h = await lab(killSwitch: killSwitch);
          h.store.removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await settle();
          final reached = Completer<void>();
          final held = Completer<void>();
          h.server
            ..beforeRequest['register source'] = () {
              reached.complete();
              return held.future;
            }
            ..beforeRequest['remove'] = () =>
                throw const SocketException('Simulated');
          final connecting = app.quickConnect();
          await reached.future;
          final forgetting = app.signOutAndForgetDevice();
          await settle();
          held.complete();

          expect(await forgetting, DeviceForgetResult.failed);
          await connecting;
          await settle();
          expect(app.profile, isNotNull);
          expect(app.deviceErrorMessage, isNotNull);
          expect(app.currentDeviceId, h.computers.single.id);
          expect(
            app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.disconnected,
          );
          expect(h.bridge.protectionActive, killSwitch);
          expect(app.isConnectionBusy, isFalse);

          await connectTo(app, serverA);
          expectOn(h, serverA);
        });
      }

      for (final killSwitch in const [true, false]) {
        test(
          'and signing out during a first enrollment never undoes a '
          'Disconnect asked for meanwhile (kill switch $killSwitch)',
          () async {
            final h = await lab(killSwitch: killSwitch);
            final reached = Completer<void>();
            final held = Completer<void>();
            h.server
              ..beforeRequest['register source'] = () {
                reached.complete();
                return held.future;
              }
              ..beforeRequest['remove'] = () =>
                  throw const SocketException('Simulated');
            final app = h.open();
            await app.initialize();
            final connecting = app.quickConnect();
            await reached.future;
            final forgetting = app.signOutAndForgetDevice();
            await settle();
            expect(app.canDisconnectVpn, isTrue);
            final stopping = app.disconnectVpn();
            await settle();
            held.complete();

            // The service refused the removal: the Disconnect holds.
            expect(await forgetting, DeviceForgetResult.failed);
            await Future.wait([connecting, stopping]);
            await settle();
            expect(app.profile, isNotNull);
            expect(app.vpnStatus, VpnStatus.disconnected);
            expect(h.bridge.protectionActive, isFalse);
            expect(app.isConnectionBusy, isFalse);
          },
        );
      }

      for (final running in const ['a cleanup', 'a setting being saved']) {
        test('and signing out waits for $running when the account does not '
            'hold it', () async {
          final h = await lab();
          h.store.removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.currentDeviceId, isNull);
          final held = Completer<void>();
          final Future<void> other;
          if (running == 'a cleanup') {
            app.diagnosticResults = {
              'runtime': {
                'presence': 'present',
                'cleanup_eligible': true,
                'owned_by_another_user': false,
              },
            };
            h.bridge.disconnectGate = held;
            other = app.repairDiagnosticCleanup();
          } else {
            h.store.settingGate = held;
            other = app.setDnsProtection(false);
          }
          await settle();
          expect(app.isConnectionBusy, isTrue);
          final forgetting = app.signOutAndForgetDevice();
          await settle();
          expect(app.profile, isNotNull);
          held.complete();

          expect(await forgetting, DeviceForgetResult.forgottenLocallyOnly);
          await other;
          await settle();
          expect(app.profile, isNull);
          expect(app.errorMessage, isNull);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.isConnectionBusy, isFalse);
        });
      }

      test('then forgetting it succeeds after a lost answer', () async {
        final h = await used();
        cut(h, 'remove', Cut.dropped);
        expect(await h.app.signOutAndForgetDevice(), DeviceForgetResult.failed);
        expect(h.app.profile, isNotNull);
        expect(
          await h.app.signOutAndForgetDevice(),
          DeviceForgetResult.forgotten,
        );
        expect(h.bridge.hasWireGuardKey, isFalse);
      });

      for (final refused in [true, false]) {
        test('forget owns a concurrent sign-out and a repeated forget '
            '(refused: $refused)', () async {
          final h = await used();
          final started = Completer<void>();
          final release = Completer<void>();
          h.server.beforeRequest['remove'] = () async {
            started.complete();
            await release.future;
            if (refused) {
              throw refusal(HttpStatus.serviceUnavailable, 'server_error');
            }
          };
          final first = h.app.signOutAndForgetDevice();
          await started.future;
          final second = h.app.signOutAndForgetDevice();
          final signOut = h.app.signOut();
          expect(h.app.isRemovingDevice, isTrue);
          expect(h.app.isSigningOut, isFalse);
          expect(second, same(first));
          release.complete();
          await signOut;
          final result = await first;
          expect(await second, result);
          expect(h.app.isRemovingDevice, isFalse);
          if (refused) {
            expect(result, DeviceForgetResult.failed);
            expect(h.app.profile, accountA);
            expect(h.app.deviceErrorMessage, contains('pu être retiré'));
            expect(h.computers, hasLength(1));
          } else {
            expect(result, DeviceForgetResult.forgotten);
            expect(h.app.profile, isNull);
            expect(h.computers, isEmpty);
            expect(h.server.requests.where((r) => r == 'remove'), hasLength(1));
          }
        });
      }

      for (final stage in ['lost', 'refused', 'quota', 'lost AWG']) {
        test('A01 local forget blocks automatic re-enrollment ($stage)', () async {
          final awg = stage == 'lost AWG';
          final h = await lab(
            preference: awg
                ? VpnProtocolPreference.amneziaWg
                : VpnProtocolPreference.wireGuard,
            killSwitch: false,
          );
          if (awg) {
            h.bridge.stealthVersion = null;
            cut(h, 'create amneziawg source', Cut.dropped);
          } else if (stage == 'lost') {
            cut(h, 'register source', Cut.dropped);
          } else if (stage == 'refused') {
            h.server.beforeRequest['register source'] = () =>
                throw refusal(HttpStatus.conflict, 'device_limit');
          } else {
            h.server.limit = 1;
            h.server.addOtherComputer();
          }
          var app = h.open();
          await app.initialize();
          await settle();
          if (awg) {
            await app.quickConnect();
            await settle();
          }
          expect(app.currentDeviceId, isNull);
          final lost = stage.startsWith('lost');
          expect(h.computers, hasLength(lost ? 1 : 0));
          expect(
            await h.store.pendingDeviceEnrollment(accountA.userId),
            lost ? isNotNull : isNull,
          );
          final old = h.computers.firstOrNull?.id;
          final other = (protocol: VpnProtocol.wireGuard, locationId: serverB.id);
          await h.store.beginDeviceEnrollment(accountB.userId, other);
          expect(
            await app.signOutAndForgetDevice(),
            DeviceForgetResult.forgottenLocallyOnly,
          );
          expect(h.store.removedDeviceAccountValue, accountA.userId);
          expect(await h.store.pendingDeviceEnrollment(accountA.userId), isNull);
          expect(await h.store.pendingDeviceEnrollment(accountB.userId), other);
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(h.server.requests, isNot(contains('remove')));
          if (stage == 'quota') {
            h.server.removeDevice(h.server.accounts.single.id);
            h.server.limit = 5;
          }
          final before = h.server.requests.toList();
          expect(
            await app.signIn(email: accountA.email, password: 'synthetic'),
            isTrue,
          );
          await settle();
          expect(app.currentDeviceId, isNull);
          h.store.autoConnect = true;
          app = h.open();
          await app.initialize();
          await settle();
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(app.currentDeviceId, isNull);
          expect(h.server.requests, before);
          expect(h.computers.firstOrNull?.id, old);

          await connectTo(app, serverA);
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(app.currentDeviceId, isNot(old));
          expect(h.computers, hasLength(lost ? 2 : 1));
          expect(h.computers.last.id, app.currentDeviceId);
          expect(h.store.removedDeviceAccountValue, isNull);
        });
      }

      for (final failure in ['withdrawal', 'journal']) {
        test('A01 failed $failure write preserves the unbound key', () async {
          final h = await lab(killSwitch: false);
          cut(h, 'register source', Cut.dropped);
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.currentDeviceId, isNull);
          final pending = await h.store.pendingDeviceEnrollment(accountA.userId);
          expect(pending, isNotNull);
          final key = h.computers.single.wireGuardKey;
          h.store
            ..failRemovalWrite = failure == 'withdrawal'
            ..failEnrollmentClear = failure == 'journal';
          expect(await app.signOutAndForgetDevice(), DeviceForgetResult.failed);
          expect(app.deviceErrorMessage, isNotNull);
          expect(app.profile?.userId, accountA.userId);
          expect(app.isConnectionBusy, isFalse);
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(h.bridge.hasWireGuardKey, isTrue);
          expect(
            await h.bridge.getOrCreatePublicKey(accountId: accountA.userId),
            key,
          );
          expect(await h.store.pendingDeviceEnrollment(accountA.userId), pending);
          h.store
            ..failRemovalWrite = false
            ..failEnrollmentClear = false;
          expect(
            await app.signOutAndForgetDevice(),
            DeviceForgetResult.forgottenLocallyOnly,
          );
          expect(h.bridge.hasWireGuardKey, isFalse);
          expect(await h.store.pendingDeviceEnrollment(accountA.userId), isNull);
          expect(h.store.removedDeviceAccountValue, accountA.userId);
        });
      }

      test('A01 failed withdrawal write prevents the DELETE', () async {
        final h = await used();
        h.store.failRemovalWrite = true;
        expect(await h.app.signOutAndForgetDevice(), DeviceForgetResult.failed);
        expect(h.server.requests, isNot(contains('remove')));
        expect(h.app.currentDeviceId, h.computers.single.id);
        expect(h.bridge.hasWireGuardKey, isTrue);
        h.store.failRemovalWrite = false;
        expect(
          await h.app.signOutAndForgetDevice(),
          DeviceForgetResult.forgotten,
        );
        expect(h.computers, isEmpty);
      });

      test('A01 a failed removal read prevents background creation', () async {
        final h = await lab();
        h.store
          ..removedDeviceAccountValue = accountA.userId
          ..failRemovalRead = true;
        final app = h.open();
        await app.initialize();
        await settle();
        await app.prepareConnectionProfiles();
        expect(h.computers, isEmpty);
        expect(h.store.removedDeviceAccountValue, accountA.userId);
      });

      test('A01 failed write retains evidence of a remote removal', () async {
        final h = await used();
        final id = h.computers.single.id;
        h.store.failRemovalWrite = true;
        h.server.removeDevice(id);
        await h.app.refreshDevices();
        await settle();
        expect(h.store.owner?.deviceId, id);
        expect(h.computers, isEmpty);
        h.store.failRemovalWrite = false;
        final app = h.open();
        await app.initialize();
        await settle();
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        expect(h.computers, isEmpty);
      });

      test('A01 failed withdrawal write recovers on refresh', () async {
        final h = await used();
        h.store.failRemovalWrite = true;
        h.server.removeDevice(h.computers.single.id);
        await h.app.refreshDevices();
        await settle();
        expect(h.computers, isEmpty);
        h.store.failRemovalWrite = false;
        await h.app.refreshDevices();
        await settle();
        expect(h.computers, isEmpty);
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        await connectTo(h.app, serverB);
        expectOn(h, serverB);
      });

      test('A04 cleanup waits for a connected tunnel to stop', () async {
        final h = await used();
        await h.app.quickConnect();
        await settle();
        cut(h, 'remove', Cut.dropped);
        expect(
          await h.app.revokeDevice(listed(h)),
          DeviceRevocationResult.failed,
        );
        await h.app.refreshDevices();
        await settle();
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.currentDeviceId, isNull);
        expect(h.bridge.hasWireGuardKey, isTrue);
        await h.app.disconnectVpn();
        await settle();
        expect(h.bridge.hasWireGuardKey, isFalse);
        await h.open().initialize();
        await settle();
        expect(h.computers, isEmpty);
        expect(h.bridge.hasWireGuardKey, isFalse);
      });

      test('A04 cleanup survives restart before the confirming GET', () async {
        final h = await used();
        cut(h, 'remove', Cut.dropped);
        expect(
          await h.app.revokeDevice(listed(h)),
          DeviceRevocationResult.failed,
        );
        expect(h.bridge.hasWireGuardKey, isTrue);
        await h.open().initialize();
        await settle();
        expect(h.app.currentDeviceId, isNull);
        expect(h.bridge.hasWireGuardKey, isFalse);
        expect(h.computers, isEmpty);
      });

      test('A04 local forget erases AWG without its runtime', () async {
        final h = await used();
        final old = h.computers.single.amneziaKey;
        expect(old, isNotNull);
        h.server.removeDevice(h.computers.single.id);
        h.bridge.awgAvailable = false;
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.currentDeviceId, isNull);
        expect(
          await app.signOutAndForgetDevice(),
          DeviceForgetResult.forgottenLocallyOnly,
        );
        expect(
          await h.bridge.getOrCreateAmneziaWgPublicKey(accountA.userId),
          isNot(old),
        );
      });

      test('A04 unavailable runtime at restart still erases AWG', () async {
        final h = await used();
        final old = h.computers.single.amneziaKey;
        expect(old, isNotNull);
        cut(h, 'remove', Cut.dropped);
        expect(
          await h.app.revokeDevice(listed(h)),
          DeviceRevocationResult.failed,
        );
        h.bridge.awgAvailable = false;
        await h.open().initialize();
        await settle();
        expect(h.bridge.hasWireGuardKey, isFalse);
        expect(
          await h.bridge.getOrCreateAmneziaWgPublicKey(accountA.userId),
          isNot(old),
        );
      });

      for (final preference in [
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.amneziaWg,
        VpnProtocolPreference.openVpn,
        VpnProtocolPreference.stealth,
      ]) {
        test(
          'A07 lost POST after DELETE blocks ${preference.name} on launch',
          () async {
            final h = await lab(preference: preference, killSwitch: false);
            h.openVpn.available = true;
            final held = Completer<void>();
            final registered = Completer<void>();
            h.server.beforeAnswer['register source'] = () async {
              registered.complete();
              await held.future;
              throw const HttpException('Connection closed');
            };
            final app = h.open();
            await app.initialize();
            await registered.future;
            await app.refreshDevices();
            expect(app.currentDeviceId, isNull);
            expect(
              await app.revokeDevice(app.devices.single),
              DeviceRevocationResult.revoked,
            );
            await app.refreshDevices();
            expect(app.devices, isEmpty);
            held.complete();
            await settle();
            h.store.autoConnect = true;
            await h.open().initialize();
            await settle();
            expect(h.app.currentDeviceId, isNull);
            expect(h.app.vpnStatus, isNot(VpnStatus.connected));
            expect(h.computers, isEmpty);
            expect(h.bridge.attempts, isEmpty);
          },
        );

        for (final refresh in [true, false]) {
          test(
            'A07 lost DELETE before late ${preference.name} response, '
            'refresh $refresh',
            () async {
              final h = await lab(preference: preference, killSwitch: false);
              h.store.removedDeviceAccountValue = accountA.userId;
              h.openVpn.available = true;
              final app = h.open();
              await app.initialize();
              await settle();
              final registered = Completer<void>();
              final held = Completer<void>();
              final request = preference == VpnProtocolPreference.amneziaWg
                  ? 'create amneziawg source'
                  : 'register source';
              h.server.beforeAnswer[request] = () {
                registered.complete();
                return held.future;
              };
              final command = app.quickConnect();
              await registered.future;
              await app.refreshDevices();
              expect(app.currentDeviceId, isNull);
              cut(h, 'remove', Cut.dropped);
              expect(
                await app.revokeDevice(app.devices.single),
                DeviceRevocationResult.failed,
              );
              if (refresh) {
                await app.refreshDevices();
                expect(app.devices, isEmpty);
              }
              held.complete();
              await command;
              await settle();
              expect(h.bridge.attempts, isEmpty);
              expect(h.server.openVpnRequests, 0);
              expect(app.currentDeviceId, isNull);
              expect(h.store.deviceId, isNull);
              expect(h.computers, isEmpty);
              expect(app.isConnectionBusy, isFalse);
            },
          );
        }
      }

      test('A07 deleting a different device allows the POST to bind', () async {
        final h = await lab(otherComputers: 1);
        final registered = Completer<void>();
        final held = Completer<void>();
        h.server.beforeAnswer['register source'] = () {
          registered.complete();
          return held.future;
        };
        final app = h.open();
        await app.initialize();
        await registered.future;
        await app.refreshDevices();
        final other = app.devices.firstWhere((d) => d.deviceId == 'other-0');
        expect(await app.revokeDevice(other), DeviceRevocationResult.revoked);
        held.complete();
        await settle();
        expect(app.currentDeviceId, h.computers.single.id);
        expect(h.store.removedDeviceAccountValue, isNull);
      });

      test('A07 lost first AWG POST after removal blocks auto start', () async {
        final h = await lab(
          preference: VpnProtocolPreference.amneziaWg,
          killSwitch: false,
        );
        h.bridge.stealthVersion = null;
        final registered = Completer<void>();
        final held = Completer<void>();
        h.server.beforeAnswer['create amneziawg source'] = () async {
          registered.complete();
          await held.future;
          throw const HttpException('Connection closed');
        };
        final app = h.open();
        await app.initialize();
        await settle();
        final command = app.quickConnect();
        await registered.future;
        await app.refreshDevices();
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        held.complete();
        await command;
        await settle();
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        h.store.autoConnect = true;
        await h.open().initialize();
        await settle();
        expect(h.computers, isEmpty);
        expect(h.app.currentDeviceId, isNull);
      });

      test('A07 revoke before the enrollment response arrives', () async {
        final h = await lab();
        final held = Completer<void>();
        final registered = Completer<void>();
        h.server.beforeAnswer['register source'] = () {
          registered.complete();
          return held.future;
        };
        final app = h.open();
        await app.initialize();
        await registered.future;
        await app.refreshDevices();
        expect(app.currentDeviceId, isNull);
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        held.complete();
        await settle();
        await app.prepareConnectionProfiles();
        expect(app.currentDeviceId, isNull);
        expect(h.store.deviceId, isNull);
        expect(h.computers, isEmpty);
      });

      test('a computer the list lost without a request here keeps its '
          'identity', () async {
        final h = await used();
        // The service refuses the removal, then another client carries it out.
        h.server.beforeRequest['remove'] = () =>
            throw refusal(HttpStatus.forbidden, 'forbidden');
        await h.app.revokeDevice(listed(h));
        h.server.removeDevice(h.computers.single.id);
        await h.app.refreshDevices();
        await settle();
        expect(h.app.currentDeviceId, isNull);
        expect(h.bridge.hasWireGuardKey, isTrue);
        expect(h.server.requests, isNot(contains('remove')));
      });

      test('another computer already gone counts as removed', () async {
        final h = await used(otherComputers: 1);
        final other = h.app.devices.singleWhere(
          (item) => item.deviceId == 'other-0',
        );
        h.server.removeDevice('other-0');
        expect(await h.app.revokeDevice(other), DeviceRevocationResult.revoked);
        expect(h.app.devices, hasLength(1));
        expect(h.app.currentDeviceId, isNotNull);
        expect(h.bridge.hasWireGuardKey, isTrue);
      });

      test(
        'AmneziaWG connects again without stopping its own tunnel',
        () async {
          final h = await used(preference: VpnProtocolPreference.amneziaWg);
          expect(
            await h.app.revokeDevice(listed(h)),
            DeviceRevocationResult.revoked,
          );
          await h.app.quickConnect();
          await settle();
          expect(h.app.activeProtocol, VpnProtocol.amneziaWg);
          expect(h.bridge.hasWireGuardKey, isTrue);
          expect(h.bridge.connected, isTrue);
        },
      );

      test('no key is created for it in the background', () async {
        final h = await used();
        await h.app.revokeDevice(listed(h));
        await h.app.refreshDevices();
        await h.app.prepareConnectionProfiles();
        await settle();
        expect(h.bridge.hasWireGuardKey, isFalse);
        expect(h.computers, isEmpty);
      });

      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.openVpn,
        VpnProtocolPreference.amneziaWg,
      ]) {
        test('during a connection at launch does not add it again '
            '(${preference.name})', () async {
          final h = await used(
            preference: preference,
            killSwitch: preference != VpnProtocolPreference.wireGuard,
          );
          h.close();
          h.store
            ..cache = null
            ..autoConnect = true;
          var requests = 0;
          void remove() {
            requests++;
            if (h.computers.isNotEmpty) {
              h.server.removeDevice(h.computers.single.id);
            }
          }

          // By another client, once this launch has read the list.
          for (final request in const [
            'register source',
            'attach',
            'attach amneziawg',
            'openvpn',
          ]) {
            h.server.beforeRequest[request] = remove;
          }
          final app = h.open();
          await app.initialize();
          await settle();
          h.server.beforeRequest.clear();
          expect(requests, greaterThan(0));
          expect(h.computers, isEmpty);
          expect(app.currentDeviceId, isNull);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(app.isConnectionBusy, isFalse);
          expect(
            app.deviceEnrollmentIssue?.message,
            'Cet appareil a été retiré de votre compte. Relancez la '
            'connexion pour l’ajouter de nouveau.',
          );

          if (app.canRetryConnection) {
            await app.retryConnection();
          } else {
            await app.quickConnect();
          }
          await settle();
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
          expect(h.computers, hasLength(1));
        });
      }

      for (final killSwitch in const [true, false]) {
        test('during the handshake that follows its enrollment ends the '
            'attempt (kill switch $killSwitch)', () async {
          final h = await lab(killSwitch: killSwitch);
          // Nothing enrolls this computer before the user connects.
          h.store.removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await settle();
          expect(h.computers, isEmpty);
          h.bridge
            ..wireGuardBlocked = true
            ..duringHandshake = () async {
              h.server.removeDevice(h.computers.single.id);
              await app.refreshDevices();
            };
          await app.quickConnect();
          await settle();
          expect(h.bridge.duringHandshake, isNull);
          expect(app.isConnectionBusy, isFalse);
          expect(
            app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          expect(
            app.errorMessage ?? app.deviceEnrollmentIssue?.message,
            isNotNull,
          );

          h.bridge.wireGuardBlocked = false;
          await app.retryConnection();
          await settle();
          expectOn(h, serverA);
        });
      }
    });

    for (final status in [
      HttpStatus.forbidden,
      HttpStatus.unauthorized,
      HttpStatus.serviceUnavailable,
    ]) {
      test('automatic mode handles HTTP$status when attaching AmneziaWG '
          'after a direct timeout', () async {
        final h = await lab(killSwitch: false);
        h.store.removedDeviceAccountValue = accountA.userId;
        h.bridge.wireGuardBlocked = true;
        final app = h.open();
        await app.initialize();
        await settle();
        h.server.beforeRequest['attach amneziawg'] = () =>
            throw refusal(status, switch (status) {
              HttpStatus.forbidden => 'subscription_required',
              HttpStatus.unauthorized => 'unauthorized',
              _ => 'server_error',
            });
        await app.quickConnect();
        await settle();
        expect(h.server.beforeRequest, isEmpty);
        expect(app.isConnectionBusy, isFalse);
        if (status == HttpStatus.serviceUnavailable) {
          expect(app.activeProtocol, VpnProtocol.stealth);
          expect(app.profile, accountA);
        } else {
          expect(h.bridge.attempts, hasLength(1));
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          if (status == HttpStatus.unauthorized) {
            expect(app.profile, isNull);
          } else {
            expect(app.subscriptionErrorMessage, 'Abonnement requis');
            expect(
              app.deviceEnrollmentIssue?.kind,
              DeviceEnrollmentIssueKind.subscriptionRequired,
            );
          }
        }
      });
    }

    test('no key is created while the VPN of another user runs', () async {
      final h = await lab();
      h.bridge
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
      final app = h.open();
      await app.initialize();
      await settle();
      await app.prepareConnectionProfiles();
      await settle();
      expect(h.bridge.hasWireGuardKey, isFalse);
      expect(h.bridge.connected, isTrue);
      expect(h.computers, isEmpty);
    });

    group('the device limit reached under the kill switch', () {
      test('keeps its card until a place is free, then connects without a '
          'Disconnect', () async {
        final h = await lab(otherComputers: 5);
        final app = h.open();
        await app.initialize();
        await settle();
        await app.quickConnect();
        await settle();
        expect(app.vpnStatus, VpnStatus.blocked);
        const limit = DeviceEnrollmentIssueKind.deviceLimit;
        expect(app.deviceEnrollmentIssue?.kind, limit);

        final other = app.devices.first;
        h.server.offline = true;
        expect(await app.revokeDevice(other), DeviceRevocationResult.failed);
        expect(app.deviceEnrollmentIssue?.kind, limit);

        h.server.offline = false;
        expect(await app.revokeDevice(other), DeviceRevocationResult.revoked);
        expect(app.deviceEnrollmentIssue, isNull);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(app.canRetryWhileBlocked, isTrue);

        await app.retryConnection();
        await settle();
        expectOn(h, serverA);
        expect(h.bridge.disconnectCalls, 0);
        expect(h.openVpn.disconnectCalls, 0);
      });
    });

    for (final explicit in [false, true]) {
      test('a protocol change can replace only an incompatible suggestion '
          '(explicit $explicit)', () async {
        final h = await lab(preference: VpnProtocolPreference.wireGuard);
        h.bridge.stealthVersion = null;
        h.openVpn.available = true;
        h.store.location = explicit ? serverA.id : null;
        h.server.catalogueOverrides[serverA.id] = const Location(
          id: 'source',
          city: 'Source',
          countryCode: 'DE',
          displayName: 'Source',
          supportedProtocols: {VpnProtocol.wireGuard},
        );
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.selectedLocation?.id, serverA.id);
        await app.setProtocolPreference(VpnProtocolPreference.openVpn);
        expect(app.selectedLocation?.id, explicit ? serverA.id : serverB.id);
        expect(h.store.location, explicit ? serverA.id : null);
        await app.quickConnect();
        if (explicit) {
          expect(app.locationRefusal, isNotNull);
          expect(h.server.requests, isEmpty);
        } else {
          expectOn(h, serverB);
        }
      });
    }

    for (final preference in VpnProtocolPreference.values) {
      for (final explicit in [false, true]) {
        test('catalogue changes after choosing ${preference.name} '
            '(explicit $explicit)', () async {
          final h = await lab(preference: VpnProtocolPreference.wireGuard);
          h.openVpn.available = true;
          h.store.location = explicit ? serverA.id : null;
          // Keep the first suggestion free of an existing device or grant.
          h.store.removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await settle();
          await app.setProtocolPreference(preference);
          expect(app.selectedLocation?.id, serverA.id);
          h.server.catalogueOverrides[serverA.id] = Location(
            id: serverA.id,
            city: serverA.city,
            countryCode: serverA.countryCode,
            displayName: serverA.displayName,
            supportedProtocols: {
              if (preference == VpnProtocolPreference.openVpn)
                VpnProtocol.wireGuard
              else
                VpnProtocol.openVpn,
            },
          );
          await app.refreshLocations();
          await settle();
          expect(app.selectedLocation?.id, explicit ? serverA.id : serverB.id);
          expect(h.store.location, explicit ? serverA.id : null);
          await app.quickConnect();
          await settle();
          if (explicit) {
            expect(app.locationRefusal, isNotNull);
            expect(h.server.requests, isEmpty);
          } else {
            expectOn(h, serverB);
          }
        });
      }
    }

    for (final (source, last) in [
      ('locations', 'locations'),
      ('locations', 'stealth'),
      ('devices', 'devices'),
      ('devices', 'stealth'),
    ]) {
      for (final explicit in [false, true]) {
        test('Stealth availability revises a suggestion '
            '($source refresh, $last last, explicit $explicit)', () async {
          final h = await lab(preference: VpnProtocolPreference.wireGuard);
          h.store
            ..location = explicit ? serverA.id : null
            ..removedDeviceAccountValue = accountA.userId;
          final app = h.open();
          await app.initialize();
          await app.setProtocolPreference(VpnProtocolPreference.stealth);
          expect(app.selectedLocation, serverA);
          expect(app.currentDeviceId, isNull);

          // Both public nodes still offer WireGuard. Only Stealth changed.
          h.server.stealthLocations = [serverB.id];
          final gate = Completer<void>();
          h.server.beforeRequest[last] = () => gate.future;
          final read = source == 'devices'
              ? app.refreshDevices()
              : app.refreshLocations();
          await settle();
          gate.complete();
          await read;
          await settle();
          expect(h.server.beforeRequest, isEmpty);
          expect(app.orderedLocations, [serverB]);
          expect(app.selectedLocation?.id, explicit ? serverA.id : serverB.id);
          expect(h.store.location, explicit ? serverA.id : null);
          await app.quickConnect();
          await settle();
          if (explicit) {
            expect(app.locationRefusal, isNotNull);
            expect(h.server.requests, isEmpty);
          } else {
            expectOn(h, serverB);
            expect(app.activeProtocol, VpnProtocol.stealth);
          }
        });
      }
    }

    group('a full server, with OpenVPN', () {
      test('a server vanishes while the first enrollment is in flight',
          () async {
        final h = await lab(preference: VpnProtocolPreference.openVpn);
        h.bridge.stealthVersion = null;
        h.openVpn.available = true;
        h.store.location = null;
        final app = h.open();
        await app.initialize();
        h.server.beforeAnswer['register source'] = () async {
          h.server.hidden.add(serverA.id);
          await app.refreshLocations();
        };
        await app.quickConnect();
        await settle();
        expectOn(h, serverA);
        await app.disconnectVpn();
        expect(app.locations, [serverB]);
        expect(app.selectedLocation, serverA);
        await app.quickConnect();
        await settle();
        expectOn(h, serverA);
        expect(h.server.openVpnRequests, 2);
        expect(h.store.location, isNull);
      });

      for (final timing in [
        'restart',
        'empty catalogue',
        'manual refresh',
        'cancel',
        'retry',
        'connected',
      ]) {
        test('checks the inventory before following a public suggestion '
            '($timing)', () async {
          final h = await lab(
            preference: VpnProtocolPreference.openVpn,
            killSwitch: false,
          );
          h.bridge.stealthVersion = null;
          h.openVpn.available = true;
          h.store.location = null;
          var app = h.open();
          await app.initialize();
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          if (timing != 'connected') await app.disconnectVpn();
          h.server.hidden.add(serverA.id);
          if (timing == 'empty catalogue') h.server.hidden.add(serverB.id);
          void failInventory() => throw const SocketException('unavailable');
          if (timing != 'connected') {
            h.server.beforeRequest['devices'] = failInventory;
          }
          if (timing == 'manual refresh' || timing == 'connected') {
            await app.refreshDevices();
            await app.refreshLocations();
            if (timing == 'connected') await app.disconnectVpn();
          } else {
            app = h.open();
            await app.initialize();
          }
          if (timing != 'connected') expect(app.devicesReachable, isFalse);
          if (timing == 'cancel') {
            final gate = Completer<void>();
            h.server.beforeRequest['devices'] = () => gate.future;
            final attempt = app.quickConnect();
            await settle();
            expect(h.server.beforeRequest, isEmpty);
            final stop = app.disconnectVpn();
            await settle();
            gate.complete();
            await stop;
            await attempt;
          } else if (timing == 'retry') {
            h.server.beforeRequest['devices'] = failInventory;
            await app.quickConnect();
            expect(app.errorMessage, isNotNull);
          }
          await settle();
          expect(h.store.location, isNull);
          expect(h.server.openVpnRequests, 1);
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          expect(h.server.openVpnRequests, 2);
          expect(h.store.location, isNull);
        });
      }

      for (final timing in ['enrollment', 'inventory', 'restart', 'alone']) {
        for (final explicit in [false, true]) {
          test('keeps the admitted suggestion without a cache '
              '($timing, newer choice $explicit)', () async {
            final h = await lab(preference: VpnProtocolPreference.openVpn);
            h.bridge.stealthVersion = null;
            h.openVpn.available = true;
            h.store.location = null;
            var app = h.open();
            await app.initialize();
            await app.quickConnect();
            await settle();
            expectOn(h, serverA);
            expect(h.store.cache, isNull);
            expect(h.store.location, isNull);
            await app.disconnectVpn();
            if (explicit) await app.prepareLocationChange(serverB);
            h.server.hidden.add(serverA.id);
            if (timing == 'alone') h.server.hidden.add(serverB.id);
            if (timing == 'inventory') await app.refreshDevices();
            if (timing == 'restart') {
              app = h.open();
              await app.initialize();
            } else {
              await app.refreshLocations();
            }
            await settle();
            expect(app.orderedLocations, contains(serverA));
            expect(h.store.location, explicit ? serverB.id : null);
            if (explicit) {
              expect(app.selectedLocation, timing == 'alone' ? isNull : serverB);
              return;
            }
            expect(app.selectedLocation, serverA);
            await app.quickConnect();
            await settle();
            expectOn(h, serverA);
            expect(h.server.openVpnRequests, 2);
            expect(h.store.location, isNull);
          });
        }
      }

      for (final explicit in [false, true]) {
        test('the inventory publishes a withdrawal and readmission '
            '(explicit $explicit)', () async {
          final h = await lab(preference: VpnProtocolPreference.openVpn);
          h.bridge.stealthVersion = null;
          h.openVpn.available = true;
          h.store.location = explicit ? serverA.id : null;
          final app = h.open();
          await app.initialize();
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          await app.disconnectVpn();
          h.server.hidden.add(serverA.id);
          await app.refreshLocations();
          expect(app.selectedLocation, serverA);

          String? published;
          app.addListener(() => published = app.selectedLocation?.id);
          h.server.deviceOverrides[serverA.id] = const Location(
            id: 'source',
            city: 'Source',
            countryCode: 'DE',
            displayName: 'Source',
            supportedProtocols: {VpnProtocol.wireGuard},
          );
          await app.refreshDevices();
          expect(app.orderedLocations, [serverB]);
          expect(app.selectedLocation?.id, explicit ? null : serverB.id);
          expect(published, app.selectedLocation?.id);
          h.server.deviceOverrides.clear();
          await app.refreshDevices();
          expect(app.selectedLocation, serverA);
          expect(published, serverA.id);
          expect(h.store.location, explicit ? serverA.id : null);
        });
      }

      test('keeps a newly enrolled device before its first inventory row',
          () async {
        final h = await lab(preference: VpnProtocolPreference.openVpn);
        h.bridge.stealthVersion = null;
        h.openVpn.available = true;
        final app = h.open();
        await app.initialize();
        await app.quickConnect();
        await settle();
        expectOn(h, serverA);
        expect(app.devices, isEmpty);
        expect(h.store.cache, isNull);
        await app.disconnectVpn();
        h.server.hidden.add(serverA.id);
        await app.refreshLocations();
        expect(app.selectedLocation?.id, serverA.id);
        expect(
          app.orderedLocations.map((node) => node.id),
          contains(serverA.id),
        );
        final reads = h.server.deviceReads;
        await app.quickConnect();
        await settle();
        expect(h.server.deviceReads, greaterThan(reads));
        expect(h.server.openVpnRequests, 2);
        expectOn(h, serverA);
      });

      for (final changed in [false, true]) {
        test('a refusal after signing in again preserves a choice that '
            '${changed ? "changed" : "could not be read"}', () async {
          final h = await lab(
            preference: VpnProtocolPreference.openVpn,
            killSwitch: false,
          );
          h.openVpn.available = true;
          h.bridge.stealthVersion = null;
          const ordered = '{"version":1,"id":"source","after":"previous"}';
          h.store.location = ordered;
          final app = h.open();
          await app.initialize();
          await settle();
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          await app.disconnectVpn();
          await app.signOut();
          expect(
            await app.signIn(email: accountA.email, password: 'synthetic'),
            isTrue,
          );
          await settle();
          h.server.full.add(serverA.id);
          var reads = 0;
          h.store.readLocation = () async {
            reads++;
            if (!changed) throw StateError('unavailable choice');
            return h.store.location = serverB.id;
          };
          await app.quickConnect();
          await settle();
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.serverFull,
          );
          expect(reads, 1);
          expect(h.store.location, changed ? serverB.id : ordered);
        });
      }

      for (final (cached, signInAgain) in [
        (false, false),
        (true, false),
        (false, true),
        (true, true),
      ]) {
        test('a successful readmission clears the old refusal across launches '
            '(cached $cached, sign in again $signInAgain)', () async {
          final h = await lab(
            preference: VpnProtocolPreference.openVpn,
            killSwitch: false,
          );
          h.openVpn.available = true;
          if (!cached) h.bridge.stealthVersion = null;
          final choice = switch ((cached, signInAgain)) {
            (false, _) => '{"version":1,"id":"source","after":"previous"}',
            (true, true) => '{"version":1,"id":"source","reading":"device-1"}',
            _ => serverA.id,
          };
          h.store.location = choice;
          final app = h.open();
          await app.initialize();
          await settle();
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          await app.disconnectVpn();
          await app.refreshDevices();
          h.server.hidden.add(serverA.id);
          h.server.full.add(serverA.id);
          await app.refreshLocations();
          await app.quickConnect();
          await settle();
          expect(
            app.deviceEnrollmentIssue?.kind,
            DeviceEnrollmentIssueKind.serverFull,
          );
          expect(h.store.location, contains('"full":true'));
          if (signInAgain) {
            await app.signOut();
            expect(
              await app.signIn(email: accountA.email, password: 'synthetic'),
              isTrue,
            );
            await settle();
            expect(app.selectedLocation, isNull);
          }
          h.server.hidden.clear();
          h.server.full.clear();
          await app.refreshLocations();
          // Discovery alone cannot prove this device was readmitted.
          expect(h.store.location, contains('"full":true'));
          await app.quickConnect();
          await settle();
          expectOn(h, serverA);
          expect(h.store.location, choice);
          await app.disconnectVpn();
          h.server.hidden.add(serverA.id);
          await app.refreshLocations();
          expect(app.selectedLocation?.id, serverA.id);
          final reopened = h.open();
          await reopened.initialize();
          await settle();
          expect(reopened.selectedLocation?.id, serverA.id);
          await reopened.quickConnect();
          await settle();
          expectOn(h, serverA);
          expect(h.server.openVpnRequests, 4);
        });
      }

      test('changing protocol resolves an unlisted server from the inventory',
          () async {
        final h = await lab(preference: VpnProtocolPreference.wireGuard);
        h.bridge.stealthVersion = null;
        h.openVpn.available = true;
        final first = h.open();
        await first.initialize();
        await connectTo(first, serverA);
        await first.disconnectVpn();
        h.server.hidden.add(serverA.id);
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.selectedLocation, isNull);
        expect(h.store.cache, isNull);
        final reads = h.server.deviceReads;
        await app.setProtocolPreference(VpnProtocolPreference.openVpn);
        expect(app.selectedLocation?.id, serverA.id);
        expect(h.server.deviceReads, reads);
        await app.quickConnect();
        expectOn(h, serverA);
      });

      Future<DeviceLab> hidden({bool full = false}) async {
        final h = await lab(preference: VpnProtocolPreference.openVpn);
        h.openVpn.available = true;
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        await app.disconnectVpn();
        h.server.hidden.add(serverA.id);
        if (full) h.server.full.add(serverA.id);
        return h;
      }

      test('stays the choice of the computer it holds', () async {
        final h = await hidden();
        await h.app.refreshLocations();
        expect(h.app.selectedLocation?.id, serverA.id);
        await h.app.quickConnect();
        await settle();
        expectOn(h, serverA);
        await h.app.disconnectVpn();

        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.selectedLocation?.id, serverA.id);
        await app.quickConnect();
        await settle();
        expectOn(h, serverA);
      });

      test('that refuses this computer is not asked again unasked', () async {
        final h = await hidden(full: true);
        await h.app.refreshLocations();
        await h.app.quickConnect();
        await settle();
        expect(
          h.app.deviceEnrollmentIssue?.kind,
          DeviceEnrollmentIssueKind.serverFull,
        );
        expect(h.app.selectedLocation, isNull);
        final requests = h.server.openVpnRequests;
        await h.app.refreshLocations();
        expect(h.app.selectedLocation, isNull);
        if (h.app.requiresExplicitDisconnect) await h.app.disconnectVpn();
        await h.app.quickConnect();
        await settle();
        expect(h.server.openVpnRequests, requests);

        await connectTo(h.app, serverB);
        expect(h.app.selectedLocation?.id, serverB.id);
      });
    });

    group('signing in again', () {
      Future<void> signIn(AppController app, UserProfile account) async {
        expect(
          await app.signIn(email: account.email, password: 'synthetic'),
          isTrue,
          reason: app.errorMessage,
        );
        await settle();
      }

      /// Connected once to A, with the AmneziaWG profile that holds the
      /// device there, then disconnected.
      Future<AppController> used(DeviceLab h) async {
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverA);
        expectOn(h, serverA);
        expect(h.computers.single.amneziaKey, isNotNull);
        await app.disconnectVpn();
        return app;
      }

      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
      ]) {
        test('to the same account at its device limit, another server '
            'connects (${preference.name})', () async {
          final h = await lab(preference: preference, otherComputers: 1);
          h.server.limit = 2;
          final app = await used(h);
          await app.signOut();
          expect(h.store.deviceId, isNull);
          expect(app.currentDeviceId, isNull);
          await signIn(app, accountA);
          expect(app.currentDeviceId, h.computers.single.id);
          await connectTo(app, serverB);
          expectOn(h, serverB);
        });

        test('after a session refused while connecting to another server, it '
            'connects (${preference.name})', () async {
          final h = await lab(preference: preference);
          final app = await used(h);
          h.server.beforeRequest['subscription'] = () =>
              throw refusal(HttpStatus.unauthorized, 'unauthorized');
          await connectTo(app, serverB);
          expect(app.profile, isNull);
          expect(h.store.deviceId, isNull);
          if (app.requiresExplicitDisconnect) await app.disconnectVpn();
          await signIn(app, accountA);
          await connectTo(app, serverB);
          expectOn(h, serverB);
        });
      }

      test('with another server chosen before the sign-out, it connects, '
          'even after a restart', () async {
        final h = await lab();
        var app = await used(h);
        await app.selectLocation(serverB);
        await app.signOut();
        app = h.open();
        await app.initialize();
        await signIn(app, accountA);
        await connectTo(app, serverB);
        expectOn(h, serverB);
      });

      test('to another account enrolls this computer there, and marks no '
          'removal', () async {
        final h = await lab();
        final app = await used(h);
        await app.signOut();
        await signIn(app, accountB);
        expect(h.store.removedDeviceAccountValue, isNull);
        expect(h.store.owner?.accountId, accountB.userId);
        expect(h.computers, hasLength(2));
        expect(h.computers.last.account, accountB.userId);
        expect(app.currentDeviceId, h.computers.last.id);
        // Its place on the first account needs the keys left there.
        await app.signOut();
        await signIn(app, accountA);
        expect(
          app.currentDeviceId,
          PlatformFeatures.identityPerAccount
              ? h.computers.first.id
              : isNot(h.computers.first.id),
        );
      });

      for (final preference in const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.amneziaWg,
      ]) {
        test('to two accounts in turn takes one place on each '
            '(${preference.name})', () async {
          final h = await lab(preference: preference);
          h.server
            ..limit = PlatformFeatures.identityPerAccount ? 2 : 9
            ..addOtherComputer()
            ..addOtherComputer(account: accountB.userId);
          final app = await used(h);
          var there = serverB;
          for (final account in [accountB, accountA, accountB, accountA]) {
            await app.signOut();
            await signIn(app, account);
            // Another server each time: the device is found, not guessed.
            await connectTo(app, there);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.tunnelLocationId, there.id);
            final device = h.computers.singleWhere(
              (item) => item.id == app.currentDeviceId,
            );
            expect(device.account, account.userId);
            expect(device.location, there.id);
            await app.disconnectVpn();
            there = there == serverA ? serverB : serverA;
          }
          expect(
            h.computers,
            hasLength(PlatformFeatures.identityPerAccount ? 2 : 5),
          );
        });
      }

      test('to another account, then forgetting this computer there, leaves '
          'the device of the first one', () async {
        final h = await lab();
        final app = await used(h);
        final first = h.computers.single;
        await app.signOut();
        await signIn(app, accountB);
        await connectTo(app, serverB);
        await app.disconnectVpn();
        expect(
          await app.signOutAndForgetDevice(),
          DeviceForgetResult.forgotten,
        );
        expect(h.computers, [first]);
        await signIn(app, accountA);
        await connectTo(app, serverB);
        if (PlatformFeatures.identityPerAccount) {
          expectOn(h, serverB);
          expect(app.currentDeviceId, first.id);
        } else {
          expect(h.computers, hasLength(2));
        }
      });

      test('to another account after a session refused at launch enrolls '
          'this computer there, and marks no removal', () async {
        final h = await lab();
        await used(h);
        h.server.beforeRequest['me'] = () =>
            throw refusal(HttpStatus.unauthorized, 'unauthorized');
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.profile, isNull);
        expect(h.store.deviceId, isNotNull);
        await signIn(app, accountB);
        expect(h.store.removedDeviceAccountValue, isNull);
        expect(h.computers.last.account, accountB.userId);
        expect(app.currentDeviceId, h.computers.last.id);
      });

      for (final account in const [accountA, accountB]) {
        test('to ${account.userId} after an upgrade and a session refused at '
            'launch marks no removal', () async {
          final h = await lab();
          await used(h);
          final device = h.computers.single.id;
          h.close();
          // As left by a version that kept no owner.
          h.store
            ..owner = null
            ..autoConnect = true;
          h.server.beforeRequest['me'] = () =>
              throw refusal(HttpStatus.unauthorized, 'unauthorized');
          var app = h.open();
          await app.initialize();
          await settle();
          expect(app.profile, isNull);
          await signIn(app, account);
          expect(h.store.removedDeviceAccountValue, isNull);
          expect(
            app.currentDeviceId,
            account == accountA ? device : h.computers.last.id,
          );
          expect(h.computers.last.account, account.userId);

          app = h.open();
          await app.initialize();
          await settle();
          expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
        });
      }

      test('is not asked for when the device left the account before the '
          'first launch of an upgrade: the removal holds', () async {
        final h = await lab();
        await used(h);
        h.close();
        h.store
          ..owner = null
          ..autoConnect = true;
        h.server.removeDevice(h.computers.single.id);
        final app = h.open();
        await app.initialize();
        await settle();
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        expect(h.computers, isEmpty);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
      });

      test('to the same account after a session refused at launch keeps the '
          'device', () async {
        final h = await lab();
        await used(h);
        h.server.beforeRequest['me'] = () =>
            throw refusal(HttpStatus.unauthorized, 'unauthorized');
        final app = h.open();
        await app.initialize();
        await settle();
        await signIn(app, accountA);
        await connectTo(app, serverB);
        expectOn(h, serverB);
      });

      test('A01 two voluntary removals survive a restart independently', () async {
        final h = await lab();
        var app = await used(h);
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.forgotten);
        await signIn(app, accountB);
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.forgotten);
        app = h.open();
        await app.initialize();
        await signIn(app, accountA);
        expect(h.computers, isEmpty);
        await connectTo(app, serverA);
        expectOn(h, serverA);
        await app.disconnectVpn();
        await app.signOut();
        await signIn(app, accountB);
        expect(app.currentDeviceId, isNull);
        expect(h.computers.single.account, accountA.userId);
      });

      for (final cleared in [false, true]) {
        test('A05 restart with B token and A owner, cleared id $cleared', () async {
          final h = await lab();
          await used(h);
          final id = h.computers.single.id;
          h.close();
          h.server.signedIn = accountB;
          await h.bridge.prepareIdentityForAccount(accountB.userId);
          h.store.savedToken = 'synthetic-B';
          if (cleared) h.store.deviceId = null;
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.profile?.userId, accountB.userId);
          expect(h.store.removedDeviceAccountValue, isNull);
          expect(h.store.owner?.accountId, accountB.userId);
          expect(app.currentDeviceId, isNot(id));
          expect(app.currentDeviceId, h.server.devicesOfAccount.single.id);
          expect(h.computers.first.id, id);
        });
      }

      for (final cache in [true, false]) {
        test('A05 unowned id cannot mark B removed (cache $cache)', () async {
          final h = await lab();
          await used(h);
          final id = h.computers.single.id;
          h.close();
          h.store.owner = null;
          if (!cache) h.store.cache = null;
          h.server.signedIn = accountB;
          await h.bridge.prepareIdentityForAccount(accountB.userId);
          h.store.savedToken = 'synthetic-B';
          final app = h.open();
          await app.initialize();
          await settle();
          expect(app.profile?.userId, accountB.userId);
          expect(h.store.removedDeviceAccountValue, isNull);
          expect(app.currentDeviceId, h.server.devicesOfAccount.single.id);
          expect(app.currentDeviceId, isNot(id));
        });
      }

      test('A05 interrupt a legacy sign-in before B lists devices', () async {
        final h = await lab();
        await used(h);
        h.close();
        h.store.owner = null;
        h.server.beforeRequest['me'] = () =>
            throw refusal(HttpStatus.unauthorized, 'unauthorized');
        var app = h.open();
        await app.initialize();
        await settle();
        expect(app.profile, isNull);
        expect(h.store.deviceId, isNotNull);
        final reading = Completer<void>();
        final held = Completer<void>();
        h.server.beforeRequest['devices'] = () {
          reading.complete();
          return held.future;
        };
        final command = app.signIn(email: accountB.email, password: 'synthetic');
        await reading.future;
        h.close();
        held.complete();
        await command;
        app = h.open();
        await app.initialize();
        await settle();
        expect(app.profile?.userId, accountB.userId);
        expect(h.store.removedDeviceAccountValue, isNull);
        expect(app.currentDeviceId, h.server.devicesOfAccount.single.id);
      });

      test('A06 retry a transient id read in the same session', () async {
        final h = await lab();
        h.store.failDeviceRead = true;
        final app = h.open();
        await app.initialize();
        await settle();
        expect(h.computers, isEmpty);
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.failed);
        h.store.failDeviceRead = false;
        await app.refreshDevices();
        await settle();
        await connectTo(app, serverB);
        expectOn(h, serverB);
      });

      test('A06 an old read failure does not follow a new session', () async {
        final h = await lab();
        h.store.failDeviceRead = true;
        final app = h.open();
        await app.initialize();
        await settle();
        h.store.failDeviceRead = false;
        await app.signOut();
        await signIn(app, accountB);
        await connectTo(app, serverB);
        expectOn(h, serverB);
      });

      test('A06 the owner recovers the unreadable id at quota', () async {
        final h = await lab();
        h.server.limit = 1;
        await used(h);
        h.store.failDeviceRead = true;
        final app = h.open();
        await app.initialize();
        await settle();
        expect(app.currentDeviceId, h.computers.single.id);
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.forgotten);
        expect(h.computers, isEmpty);
      });

      test('A06 unknown owner and id never authorize local erasure', () async {
        final h = await lab();
        await used(h);
        h.store
          ..failDeviceRead = true
          ..failOwnerRead = true;
        final app = h.open();
        await app.initialize();
        await settle();
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.failed);
        expect(app.deviceErrorMessage, isNotNull);
        expect(h.bridge.hasWireGuardKey, isTrue);
        expect(h.store.owner?.deviceId, h.computers.single.id);
        expect(h.server.requests, isNot(contains('remove')));
      });

      test('A07 lost POST after deletion survives a key change', () async {
        final h = await lab(
          preference: VpnProtocolPreference.wireGuard,
          killSwitch: false,
        );
        final registered = Completer<void>();
        final held = Completer<void>();
        h.server.beforeAnswer['register source'] = () async {
          registered.complete();
          await held.future;
          throw const HttpException('Connection closed');
        };
        final app = h.open();
        await app.initialize();
        await registered.future;
        await app.refreshDevices();
        expect(
          await app.revokeDevice(app.devices.single),
          DeviceRevocationResult.revoked,
        );
        held.complete();
        await settle();
        await app.signOut();
        await signIn(app, accountB);
        await app.signOut();
        await signIn(app, accountA);
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        h.store.autoConnect = true;
        await h.open().initialize();
        await settle();
        expect(h.server.devicesOfAccount, isEmpty);
        expect(h.app.currentDeviceId, isNull);
      });

      for (final restart in [true, false]) {
        test(
          'A01 storage recovers after sign-out before B, restart $restart',
          () async {
            final h = await lab();
            var app = await used(h);
            h.store.failRemovalWrite = true;
            h.server.removeDevice(h.computers.single.id);
            await app.refreshDevices();
            await settle();
            await app.signOut();
            expect(await h.store.deferredDeviceRemovals(), {accountA.userId});
            h.store.failRemovalWrite = false;
            if (restart) {
              app = h.open();
              await app.initialize();
              await settle();
            }
            await signIn(app, accountB);
            expect(h.server.devicesOfAccount, hasLength(1));
            expect(await h.store.deferredDeviceRemovals(), isEmpty);
            app = h.open();
            await app.initialize();
            await settle();
            await app.signOut();
            await signIn(app, accountA);
            expect(h.server.devicesOfAccount, isEmpty);
            expect(h.store.removedDeviceAccountValue, accountA.userId);
          },
        );
      }

      test('A01 failed withdrawal write survives B and restart', () async {
        final h = await lab();
        var app = await used(h);
        h.store.failRemovalWrite = true;
        h.server.removeDevice(h.computers.single.id);
        await app.refreshDevices();
        await settle();
        h.store.failRemovalWrite = false;
        await app.signOut();
        await signIn(app, accountB);
        expect(h.server.devicesOfAccount, hasLength(1));
        app = h.open();
        await app.initialize();
        await settle();
        await app.signOut();
        await signIn(app, accountA);
        expect(h.server.devicesOfAccount, isEmpty);
        expect(h.store.removedDeviceAccountValue, accountA.userId);
      });

      test('audit device removal survives signing in to another account', () async {
        final h = await lab();
        final app = await used(h);
        h.server.removeDevice(h.computers.single.id);
        await app.refreshDevices();
        await settle();
        expect(h.computers, isEmpty);
        expect(h.store.removedDeviceAccountValue, accountA.userId);

        await app.signOut();
        await signIn(app, accountB);
        expect(h.computers.single.account, accountB.userId);
        await app.signOut();

        // No VPN connection was requested on account A after removal.
        await signIn(app, accountA);
        expect(h.computers.where((d) => d.account == accountA.userId), isEmpty);
        expect(app.currentDeviceId, isNull);
      });

      test('audit forget - a voluntary withdrawal survives a switch to B', () async {
        final h = await lab();
        final app = await used(h);
        expect(await app.signOutAndForgetDevice(), DeviceForgetResult.forgotten);
        expect(h.computers, isEmpty);
        expect(h.store.removedDeviceAccountValue, accountA.userId);
        await signIn(app, accountB);
        expect(h.computers.single.account, accountB.userId);
        await app.signOut();
        await signIn(app, accountA);
        expect(h.computers.where((d) => d.account == accountA.userId), isEmpty);
        expect(app.currentDeviceId, isNull);
      });

      test('a removed or forgotten computer is not found again', () async {
        final h = await lab();
        final app = await used(h);
        expect(h.store.owner?.deviceId, h.computers.single.id);
        // By another client.
        h.server.removeDevice(h.computers.single.id);
        await app.refreshDevices();
        await settle();
        expect(h.store.owner, isNull);
        expect(h.store.removedDeviceAccountValue, accountA.userId);

        await connectTo(app, serverA);
        expectOn(h, serverA);
        expect(h.store.owner?.deviceId, h.computers.single.id);
        await app.disconnectVpn();
        expect(
          await app.signOutAndForgetDevice(),
          DeviceForgetResult.forgotten,
        );
        expect(h.computers, isEmpty);
        expect(h.store.owner, isNull);
      });

      test('a device held by a server this computer no longer knows names '
          'the way out', () async {
        final h = await lab(otherComputers: 1);
        h.server.limit = 2;
        await used(h);
        h.close();
        // As left by a version that kept no owner.
        h.store
          ..owner = null
          ..deviceId = null
          ..cache = null;
        final app = h.open();
        await app.initialize();
        await settle();
        await connectTo(app, serverB);
        expect(
          app.deviceEnrollmentIssue?.message,
          'Cet appareil est encore lié à son serveur précédent. '
          'Connectez-vous une fois à ce serveur, ou retirez cet appareil dans '
          '« Appareils », puis réessayez.',
        );
      });
    });
  });
}
