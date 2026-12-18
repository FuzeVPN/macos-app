// SPDX-License-Identifier: MPL-2.0
// A connect the service cancelled (L-Cancel, code connection_cancelled) is a
// calm outcome: no error alert, no protocol fallback, no automatic retry,
// and a prepared kill switch is shown as such until the explicit Disconnect.
// Synthetic bridge doubles only: no network, no Windows change.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/vpn_notification_policy.dart';

import 'automatic_protocol_test.dart' as fixtures;

const _location = Location(
  id: 'frankfurt-01',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Frankfurt 1',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

class _ElevationDeclinedWireGuard extends fixtures.AutomaticWireGuard {
  @override
  Future<void> prepareNetworkProtection() async {
    throw PlatformException(
      code: connectionCancelledCode,
      details: const {'stage': 'broker_connection', 'win32_error': 1223},
    );
  }
}

class _CancelledWireGuard extends fixtures.AutomaticWireGuard {
  /// The kill switch the attempt prepared, still applied after the cancel.
  bool keepProtection = false;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    protectionActive = keepProtection;
    throw PlatformException(
      code: connectionCancelledCode,
      message: 'La connexion VPN a été annulée.',
    );
  }
}

class _CancelledOpenVpn extends fixtures.AutomaticOpenVpn {
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    throw PlatformException(code: connectionCancelledCode);
  }
}

/// The user's own Cancel: the service interrupts the connect in flight
/// (cancelConnect answers true), which then fails with connection_cancelled
/// for an operation the stop already superseded.
class _UserCancelledWireGuard extends fixtures.AutomaticWireGuard {
  final connectReached = Completer<void>();
  final _interrupted = Completer<void>();
  int cancelCalls = 0;

  @override
  Future<bool> cancelConnect() async {
    cancelCalls++;
    if (!_interrupted.isCompleted) _interrupted.complete();
    return true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    if (!connectReached.isCompleted) connectReached.complete();
    await _interrupted.future;
    throw PlatformException(code: connectionCancelledCode);
  }
}

/// Connects normally until [cancelNext]: the next connect is then cancelled
/// by the service.
class _ReconnectCancelledWireGuard extends fixtures.AutomaticWireGuard {
  bool cancelNext = false;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    if (!cancelNext) return super.connect(configuration);
    connectCalls++;
    throw PlatformException(code: connectionCancelledCode);
  }
}

/// Records what would become a support incident.
class _Diagnostics extends DiagnosticsController {
  _Diagnostics() : super(api: fixtures.AutomaticApi());
  final errors = <DiagnosticError>[];
  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) {
    errors.add(error);
  }
}

AppController _controller({
  required fixtures.AutomaticWireGuard wireGuard,
  required fixtures.AutomaticOpenVpn openVpn,
  VpnProtocolPreference preference = VpnProtocolPreference.automatic,
  _Diagnostics? diagnostics,
}) =>
    AppController(
        api: fixtures.AutomaticApi(),
        store: fixtures.AutomaticStore(),
        wireguard: wireGuard,
        openVpn: openVpn,
        diagnostics: diagnostics,
      )
      ..profile = const UserProfile(
        userId: 'user-cancelled',
        email: 'cancelled@example.invalid',
        firstName: 'Test',
        emailVerified: true,
      )
      ..locations = const [_location]
      ..selectedLocation = _location
      ..openVpnRuntimeAvailable = true
      ..protocolPreference = preference
      ..vpnProtocol = preference == VpnProtocolPreference.openVpn
          ? VpnProtocol.openVpn
          : VpnProtocol.wireGuard;

void main() {
  group('native error vocabulary', () {
    test('connection_cancelled has its own calm message on both engines', () {
      expect(
        wireGuardPlatformErrorMessage(connectionCancelledCode),
        connectionCancelledMessage,
      );
      expect(
        openVpnPlatformErrorMessage(connectionCancelledCode),
        connectionCancelledMessage,
      );
    });

    test('runner codes that used to fall back to the generic text are '
        'mapped', () {
      for (final code in const [
        'tunnel_handshake_timeout',
        'runtime_unavailable',
        'runtime_status_unavailable',
        'runtime_detection_failed',
        'broker_busy',
        'maintenance_in_progress',
        'service_configuration_mismatch',
        'service_install_failed',
        'tunnel_active',
      ]) {
        expect(
          wireGuardPlatformErrorMessage(code),
          isNot(wireGuardUnidentifiedErrorMessage),
          reason: code,
        );
      }
      for (final code in const [
        'openvpn_connection_failed',
        'invalid_configuration',
        'runtime_status_unavailable',
        'broker_busy',
        'tunnel_active',
      ]) {
        expect(
          openVpnPlatformErrorMessage(code),
          isNot(openVpnUnidentifiedErrorMessage),
          reason: code,
        );
      }
    });

    test(
      'a cancellation is recorded as such, never as an engine failure',
      () async {
        final codes = <String?>[];
        final stop = DiagnosticLog.observe((area, event, code) {
          if (area == 'wireguard') codes.add(code);
        });
        addTearDown(stop);
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'native_connect_cancelled',
          error: PlatformException(code: connectionCancelledCode),
        );
        expect(codes, [connectionCancelledCode]);
      },
    );
  });

  group('cancelled connect', () {
    test('dismissed Windows elevation stops the connect during preparation',
        () async {
      final diagnostics = _Diagnostics();
      final wireGuard = _ElevationDeclinedWireGuard();
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = _controller(
        wireGuard: wireGuard,
        openVpn: openVpn,
        diagnostics: diagnostics,
      )..killSwitchEnabled = true;
      addTearDown(controller.dispose);

      await controller.quickConnect();

      expect(wireGuard.connectCalls, 0);
      expect(openVpn.importCalls, 0);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
      expect(controller.deviceEnrollmentIssue, isNull);
      expect(diagnostics.errors, isEmpty);
    });

    test('ends disconnected, with no alert and no OpenVPN fallback', () async {
      final wireGuard = _CancelledWireGuard();
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = _controller(wireGuard: wireGuard, openVpn: openVpn);
      addTearDown(controller.dispose);

      await controller.quickConnect();

      expect(wireGuard.connectCalls, 1);
      expect(openVpn.importCalls, 0, reason: 'never a protocol fallback');
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
      expect(controller.deviceEnrollmentIssue, isNull);
      expect(controller.requiresExplicitDisconnect, isFalse);
      expect(controller.activeProtocol, isNull);
    });

    test(
      'keeps a retained kill switch visible, calmly, until Disconnect',
      () async {
        final wireGuard = _CancelledWireGuard()..keepProtection = true;
        final openVpn = fixtures.AutomaticOpenVpn();
        final controller = _controller(wireGuard: wireGuard, openVpn: openVpn);
        addTearDown(controller.dispose);

        await controller.quickConnect();

        expect(openVpn.importCalls, 0);
        expect(controller.vpnStatus, VpnStatus.blocked);
        expect(controller.errorMessage, connectionCancelledBlockedMessage);
        expect(controller.requiresExplicitDisconnect, isTrue);
        expect(controller.retainsBlockingProtection, isTrue);
      },
    );

    test('an OpenVPN connect cancelled ends disconnected too', () async {
      final openVpn = _CancelledOpenVpn();
      final controller = _controller(
        wireGuard: fixtures.AutomaticWireGuard(),
        openVpn: openVpn,
        preference: VpnProtocolPreference.openVpn,
      );
      addTearDown(controller.dispose);

      await controller.quickConnect();

      expect(openVpn.importCalls, 1);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
      expect(controller.requiresExplicitDisconnect, isFalse);
    });

    test('raises no support incident', () async {
      final diagnostics = _Diagnostics();
      final wireGuard = _CancelledWireGuard()..keepProtection = true;
      final controller = _controller(
        wireGuard: wireGuard,
        openVpn: fixtures.AutomaticOpenVpn(),
        diagnostics: diagnostics,
      );
      addTearDown(controller.dispose);

      await controller.quickConnect();

      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(controller.connectCancelledWhileBlocked, isTrue);
      expect(diagnostics.errors, isEmpty);
    });

    test("the user's Cancel interrupts the connect in flight and ends "
        'calmly with one explicit disconnect', () async {
      final diagnostics = _Diagnostics();
      final wireGuard = _UserCancelledWireGuard();
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = _controller(
        wireGuard: wireGuard,
        openVpn: openVpn,
        diagnostics: diagnostics,
      );
      addTearDown(controller.dispose);

      final connecting = controller.quickConnect();
      await wireGuard.connectReached.future;
      expect(controller.canDisconnectVpn, isTrue);
      await controller.disconnectVpn();
      await connecting;

      expect(wireGuard.cancelCalls, 1);
      expect(wireGuard.connectCalls, 1, reason: 'never retried');
      expect(openVpn.importCalls, 0, reason: 'never a protocol fallback');
      // The explicit stop's own disconnect, addressed to both engines once.
      expect(wireGuard.disconnectCalls, 1);
      expect(openVpn.disconnectCalls, lessThanOrEqualTo(1));
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
      expect(controller.deviceEnrollmentIssue, isNull);
      expect(controller.requiresExplicitDisconnect, isFalse);
      expect(controller.isConnectionBusy, isFalse);
      expect(diagnostics.errors, isEmpty);
    });

    testWidgets('an automatic reconnect whose full connect is cancelled ends '
        'calmly and schedules no further attempt', (tester) async {
      final diagnostics = _Diagnostics();
      final wireGuard = _ReconnectCancelledWireGuard();
      final openVpn = fixtures.AutomaticOpenVpn();
      final controller = _controller(
        wireGuard: wireGuard,
        openVpn: openVpn,
        diagnostics: diagnostics,
      );
      addTearDown(controller.dispose);

      await tester.runAsync(controller.quickConnect);
      expect(controller.vpnStatus, VpnStatus.connected);
      expect(wireGuard.connectCalls, 1);

      // The tunnel drops with nothing retained: an automatic reconnect is
      // scheduled. The native resume fails, so it falls back to a full
      // connect, which the service cancels.
      wireGuard
        ..connected = false
        ..protectionActive = false
        ..cancelNext = true;
      // In the test's fake time, so that the reconnect timer is fake too.
      await controller.checkTunnelHealthNow();
      await controller.checkTunnelHealthNow();
      expect(controller.vpnStatus, VpnStatus.disconnected);

      await tester.pump(const Duration(seconds: 3));
      for (var i = 0; i < 20 && wireGuard.connectCalls < 2; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      for (var i = 0; i < 20 && controller.isConnectionBusy; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      expect(wireGuard.connectCalls, 2);
      expect(controller.isConnectionBusy, isFalse);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
      expect(openVpn.importCalls, 0, reason: 'never a protocol fallback');
      expect(diagnostics.errors, isEmpty);

      // No timer is left: the whole reconnect schedule passes with no
      // further attempt.
      for (final seconds in const [6, 12, 24, 48, 96]) {
        await tester.pump(Duration(seconds: seconds));
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
      }
      expect(wireGuard.connectCalls, 2);
      expect(controller.vpnStatus, VpnStatus.disconnected);
      expect(controller.errorMessage, isNull);
    });
  });

  group('notification of a cancelled connect', () {
    test('a kept kill switch is reported calmly, never as a failure', () {
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.connecting,
          current: VpnStatus.blocked,
          initialized: true,
          enabled: true,
          cancelled: true,
        ),
        VpnNotificationEvent.cancelledWhileBlocked,
      );
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.preparing,
          current: VpnStatus.blocked,
          initialized: true,
          enabled: true,
          cancelled: true,
        ),
        VpnNotificationEvent.cancelledWhileBlocked,
      );
      // A real failure keeps its alert.
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.connecting,
          current: VpnStatus.blocked,
          initialized: true,
          enabled: true,
        ),
        VpnNotificationEvent.failedWhileBlocked,
      );
      // A cancel that leaves nothing running is not notified at all.
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.connecting,
          current: VpnStatus.disconnected,
          initialized: true,
          enabled: true,
          cancelled: true,
        ),
        isNull,
      );
    });
  });
}
