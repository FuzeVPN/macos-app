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

  desktopPlatforms(() {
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

    group('a first enrollment whose answer is missing', () {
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

      test('keeps the refusal of the service when the OpenVPN profile cannot '
          'be given back', () async {
        final h = await used();
        h.computers.single.openVpn = true;
        h.server.beforeRequest['release openvpn'] = () =>
            throw refusal(HttpStatus.serviceUnavailable, 'node_unavailable');
        await connectTo(h.app, serverB);
        expect(h.app.vpnStatus, isNot(VpnStatus.connected));
        expect(h.app.deviceEnrollmentIssue, isNotNull);
        expect(h.computers.single.location, serverA.id);
        // The next attempt is not in the way of this one.
        await h.app.retryConnection();
        await settle();
        expectOn(h, serverB);
      });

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

    group('a full server, with OpenVPN', () {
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
