// SPDX-License-Identifier: MPL-2.0
// The list of locations is read again when a launch could not read it, when
// it is old and when the service refuses a location it names. The list shown
// stays in place meanwhile. Synthetic values only.

import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_tests);
}

const _listUnavailable =
    'La liste des emplacements ne peut pas être chargée pour le moment.';
const _locationGone =
    'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';

AppController? _running;

void _end() {
  _running?.dispose();
  _running = null;
}

void _tests() {
  tearDown(_end);

  group('a launch that could not read the list', () {
    test('reads it when the user signs in', () async {
      final h = await _start(signedIn: false, listFails: true);
      expect(h.app.profile, isNull);
      expect(h.app.locations, isEmpty);

      h.api.listFails = false;
      expect(await h.app.signIn(email: 'a@example.invalid', password: 'x'), isTrue);
      expect(h.app.locations, [source, target]);
      expect(h.app.selectedLocation, source);
      expect(h.app.apiReachable, isTrue);

      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
    });

    test('reads it when the service refused the saved session', () async {
      final h = await _start(listFails: true, sessionRefused: true);
      expect(h.app.profile, isNull);
      h.api
        ..listFails = false
        ..sessionRefused = false;
      expect(await h.app.signIn(email: 'a@example.invalid', password: 'x'), isTrue);
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
    });

    testWidgets('tries again by itself once the account is loaded', (
      tester,
    ) async {
      final h = await _start(listFails: true);
      expect(h.app.profile, account);
      expect(h.app.locations, isEmpty);
      h.api.listFails = false;
      await tester.pump(const Duration(milliseconds: 500));
      await tester.pump();
      expect(h.app.locations, [source, target]);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      _end();
    });

    testWidgets('reads it again when the user connects', (tester) async {
      final h = await _start(listFails: true);
      // Every attempt of the launch failed.
      await _elapse(tester, const Duration(seconds: 10));
      final reads = h.api.listReads;
      await _elapse(tester, const Duration(minutes: 1));
      expect(h.api.listReads, reads);

      await h.app.quickConnect();
      expect(h.api.listReads, reads + 1);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, _listUnavailable);

      h.api.listFails = false;
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
      _end();
    });

    testWidgets('a cancelled Connect does not wait for the list', (
      tester,
    ) async {
      final h = await _start(listFails: true);
      await _elapse(tester, const Duration(seconds: 10));
      h.api.listGate = Completer<void>();
      final connecting = h.app.quickConnect();
      await tester.pump();
      expect(h.app.vpnStatus, VpnStatus.preparing);
      await h.app.disconnectVpn();
      await connecting;
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      h.api.listGate!.complete();
      await tester.pump();
      expect(h.wireGuard.connectCalls, 0);
      _end();
    });

    for (final event in WindowsConnectivityEvent.values) {
      testWidgets('reads it after a ${event.name}', (tester) async {
        final h = await _start(listFails: true);
        await _elapse(tester, const Duration(seconds: 10));
        h.api.listFails = false;
        await h.window.listener!(event);
        await tester.pump();
        expect(h.app.locations, [source, target]);
        _end();
      });
    }

    testWidgets('a late list still lets the launch connect', (tester) async {
      final h = await _start(listFails: true, autoConnect: true);
      // Longer than every attempt of the launch.
      await _elapse(tester, const Duration(minutes: 20));
      expect(h.wireGuard.connectCalls, 0);
      h.api.listFails = false;
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, const Duration(seconds: 2));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      _end();
    });
  });

  group('an old list', () {
    test('is read again without hiding the one shown', () async {
      final h = await _start();
      h.clock.now = h.clock.now.add(const Duration(hours: 5));
      h.app.refreshLocationsIfStale();
      expect(h.api.listReads, 1);

      h.clock.now = h.clock.now.add(const Duration(hours: 1));
      h.api
        ..list = const [source, _added]
        ..listGate = Completer<void>();
      h.app
        ..refreshLocationsIfStale()
        ..refreshLocationsIfStale();
      expect(h.api.listReads, 2);
      expect(h.app.isLoadingLocations, isFalse);
      expect(h.app.locations, [source, target]);
      h.api.listGate!.complete();
      await pumpEventQueue();
      expect(h.app.locations, [source, _added]);
      expect(h.app.selectedLocation, source);

      h.app.refreshLocationsIfStale();
      expect(h.api.listReads, 2);
    });

    test('stays usable when the service does not answer', () async {
      final h = await _start();
      h.clock.now = h.clock.now.add(const Duration(days: 9));
      h.api.listFails = true;
      h.app.refreshLocationsIfStale();
      await pumpEventQueue();
      expect(h.api.listReads, 2);
      expect(h.app.locations, [source, target]);
      expect(h.app.selectedLocation, source);
      expect(h.app.apiReachable, isTrue);
    });

    for (final reason in ['page', 'wake']) {
      test('is read again on a $reason', () async {
        final h = await _start();
        h.clock.now = h.clock.now.add(const Duration(days: 1));
        h.api.list = const [source, _added];
        if (reason == 'page') {
          h.app.selectSection(AppSection.locations);
        } else {
          await h.window.listener!(WindowsConnectivityEvent.systemResumed);
        }
        await pumpEventQueue();
        expect(h.app.locations, [source, _added]);
      });
    }

    test('leaves the server of this computer selected', () async {
      // A full server leaves the list, not the devices already on it.
      final h = await _start();
      h.clock.now = h.clock.now.add(const Duration(days: 1));
      h.api.list = const [target];
      h.app.refreshLocationsIfStale();
      await pumpEventQueue();
      expect(h.app.locations, [target]);
      expect(h.app.selectedLocation, source);
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
    });

    test('says that the chosen server is gone', () async {
      final h = await _start();
      await h.app.prepareLocationChange(target);
      h.clock.now = h.clock.now.add(const Duration(days: 1));
      h.api.list = const [source];
      h.app.refreshLocationsIfStale();
      await pumpEventQueue();
      await h.app.quickConnect();
      expect(h.app.errorMessage, _locationGone);
      expect(h.wireGuard.connectCalls, 0);
    });
  });

  group('a location that the service no longer knows', () {
    for (final (status, code) in const [
      (400, 'invalid_location'),
      (404, 'not_found'),
      (503, 'node_unavailable'),
    ]) {
      test('leaves the list after the refusal ($code)', () async {
        final h = await _start();
        await h.app.prepareLocationChange(target);
        h.api
          ..list = const [source]
          ..registerError = ApiException(
            statusCode: status,
            observedHttpStatus: status,
            errorCode: code,
          );
        await h.app.quickConnect();
        await pumpEventQueue();
        expect(h.api.listReads, 2);
        expect(h.app.locations, [source]);
        expect(h.app.isLoadingLocations, isFalse);
        expect(h.app.selectedLocation, isNull);

        h.api.registerError = null;
        await h.app.disconnectVpn();
        await h.app.quickConnect();
        expect(h.app.errorMessage, _locationGone);
        await h.app.prepareLocationChange(source);
        await h.app.quickConnect();
        expect(h.app.vpnStatus, VpnStatus.connected);
      });
    }
  });
}

const _added = Location(
  id: 'added',
  city: 'Added',
  countryCode: 'NL',
  displayName: 'Added',
);

class _Clock {
  DateTime now = DateTime.utc(2030);
}

typedef _Harness = ({
  AppController app,
  _Api api,
  ProbeWireGuard wireGuard,
  ProbeWindow window,
  _Clock clock,
});

Future<_Harness> _start({
  bool signedIn = true,
  bool listFails = false,
  bool sessionRefused = false,
  bool autoConnect = false,
}) async {
  final api = _Api()
    ..listFails = listFails
    ..sessionRefused = sessionRefused;
  final wireGuard = _WireGuard();
  final window = ProbeWindow();
  final clock = _Clock();
  final app = AppController(
    api: api,
    store: _Store(signedIn ? 'synthetic-token' : null)
      ..autoConnect = autoConnect,
    wireguard: wireGuard,
    openVpn: ProbeOpenVpn(),
    window: window,
    updates: _NoUpdates(),
    now: () => clock.now,
  );
  _running = app;
  await app.initialize();
  return (
    app: app,
    api: api,
    wireGuard: wireGuard,
    window: window,
    clock: clock,
  );
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

class _Api extends ProbeApi {
  List<Location> list = const [source, target];
  bool listFails = false;
  bool sessionRefused = false;
  int listReads = 0;
  Completer<void>? listGate;

  @override
  Future<List<Location>> locations() async {
    listReads++;
    final answer = list;
    await listGate?.future;
    if (listFails) throw const SocketException('Simulated failure');
    return answer;
  }

  @override
  Future<UserProfile> me(String token) async {
    if (sessionRefused) {
      throw const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    }
    return super.me(token);
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic-token');
}

class _Store extends ProbeStore {
  _Store(this.savedToken);

  String? savedToken;
  String selected = source.id;

  @override
  Future<String?> token() async => savedToken;
  @override
  Future<void> saveToken(String value) async => savedToken = value;
  @override
  Future<void> clearToken() async => savedToken = null;
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<String?> selectedLocation() async => selected;
  @override
  Future<void> saveSelectedLocation(String value) async => selected = value;
}

class _WireGuard extends ProbeWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
