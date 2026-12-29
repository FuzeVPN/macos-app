// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/connection_state_machine.dart';
import 'package:fuzevpn_macos/core/models.dart';

void main() {
  test('each command releases its own waiters, including on success', () async {
    final machine = VpnConnectionStateMachine();
    var released = 0;
    for (var i = 0; i < 500; i++) {
      final operation = machine.begin(VpnStatus.preparing);
      final signal = machine.operationEnded;
      unawaited(
        signal.then((_) {
          released++;
        }),
      );
      await Future.any([Future<void>.value(), signal]);
      expect(released, i);
      machine.finish(operation);
      await Future<void>.value();
      expect(released, i + 1);
    }
    final cancelled = machine.begin(VpnStatus.preparing);
    final pending = machine.operationEnded;
    machine.invalidate(state: VpnStatus.disconnected);
    final next = machine.begin(VpnStatus.preparing);
    final current = machine.operationEnded;
    unawaited(
      current.then((_) {
        released++;
      }),
    );
    machine.finish(cancelled);
    await pending;
    expect(released, 500);
    machine.finish(next);
    await current;
    expect(released, 501);
  });

  test('suit le cycle explicite de connexion et de déconnexion', () {
    final machine = VpnConnectionStateMachine();

    final connect = machine.begin(VpnStatus.preparing);
    expect(machine.transition(connect, VpnStatus.connecting), isTrue);
    expect(machine.transition(connect, VpnStatus.connected), isTrue);
    machine.finish(connect);

    final disconnect = machine.begin(VpnStatus.disconnecting);
    expect(machine.transition(disconnect, VpnStatus.disconnected), isTrue);
    machine.finish(disconnect);

    expect(machine.state, VpnStatus.disconnected);
    expect(machine.isBusy, isFalse);
  });

  test('refuse deux opérations simultanées', () {
    final machine = VpnConnectionStateMachine();
    machine.begin(VpnStatus.preparing);

    expect(() => machine.begin(VpnStatus.preparing), throwsStateError);
  });

  test('ignore la réponse tardive d’une opération invalidée', () {
    final machine = VpnConnectionStateMachine();
    final obsolete = machine.begin(VpnStatus.preparing);
    machine.invalidate(state: VpnStatus.disconnected);
    final current = machine.begin(VpnStatus.preparing);

    expect(machine.transition(obsolete, VpnStatus.connected), isFalse);
    expect(machine.state, VpnStatus.preparing);
    expect(machine.transition(current, VpnStatus.connecting), isTrue);
  });

  test('reste bloqué après un échec puis autorise la déconnexion', () {
    final machine = VpnConnectionStateMachine();
    final reconnect = machine.begin(VpnStatus.preparing);

    expect(machine.transition(reconnect, VpnStatus.connecting), isTrue);
    expect(machine.transition(reconnect, VpnStatus.blocked), isTrue);
    machine.finish(reconnect);

    final disconnect = machine.begin(VpnStatus.disconnecting);
    expect(machine.transition(disconnect, VpnStatus.disconnected), isTrue);
    machine.finish(disconnect);
    expect(machine.state, VpnStatus.disconnected);
  });

  test('montre un tunnel encore actif après une préparation échouée', () {
    final machine = VpnConnectionStateMachine()
      ..restore(VpnStatus.connected);
    final reconnect = machine.begin(VpnStatus.preparing);
    // The attempt failed before its native connect; the runtime still
    // reports the previous tunnel up.
    expect(machine.transition(reconnect, VpnStatus.connected), isTrue);
    expect(machine.state, VpnStatus.connected);
  });
}
