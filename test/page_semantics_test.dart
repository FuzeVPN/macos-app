// SPDX-License-Identifier: MPL-2.0
// A control that is not a node of its own gives its action to the card or to
// the window around it: a screen reader then acts on the wrong element.

import 'dart:ui' show Tristate;

import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

Future<void> _pump(WidgetTester tester, AppSection section) async {
  withHostPlatform(HostPlatform.macos);
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1080, 1400);
  addTearDown(tester.view.reset);
  final app = ConnectionUxController()..section = section;
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
}

List<SemanticsNode> _nodes(WidgetTester tester) {
  final nodes = <SemanticsNode>[];
  void visit(SemanticsNode node) {
    nodes.add(node);
    node.visitChildren((child) {
      visit(child);
      return true;
    });
  }

  visit(tester.getSemantics(find.byType(MaterialApp)));
  return nodes;
}

void main() {
  testWidgets('the window has no action and the sidebar has its buttons', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await _pump(tester, AppSection.connection);
    final window = tester.view.physicalSize;
    for (final node in _nodes(tester)) {
      if (node.rect.size != window) continue;
      final data = node.getSemanticsData();
      expect(data.hasAction(SemanticsAction.tap), isFalse);
      expect(data.label, isEmpty);
    }
    for (final (label, selected) in [
      ('Connexion', true),
      ('Emplacements', false),
      ('Appareils', false),
      ('Réglages', false),
      ('Diagnostic', false),
    ]) {
      final data = tester
          .getSemantics(find.widgetWithText(InkWell, label))
          .getSemanticsData();
      expect(data.label, label);
      expect(data.flagsCollection.isButton, isTrue, reason: label);
      expect(
        data.flagsCollection.isSelected,
        selected ? Tristate.isTrue : Tristate.isFalse,
        reason: label,
      );
      expect(data.hasAction(SemanticsAction.tap), isTrue, reason: label);
    }
    final account = tester
        .getSemantics(find.widgetWithText(InkWell, 'Mon compte'))
        .getSemanticsData();
    expect(account.label, 'Test\nMon compte');
    expect(account.flagsCollection.isButton, isTrue);
    expect(account.hasAction(SemanticsAction.tap), isTrue);
    handle.dispose();
  });

  testWidgets('no settings card takes the action of one of its controls', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await _pump(tester, AppSection.settings);
    for (final (category, titles) in [
      ('Général', ['Général', 'macOS']),
      ('Connexion', ['Connexion', 'Protocole VPN']),
      ('Sécurité', ['Sécurité', 'Tunnel fractionné']),
    ]) {
      await tester.tap(find.text(category).last);
      await tester.pumpAndSettle();
      final cards = [
        for (final node in _nodes(tester))
          if (titles.any((title) => node.label.startsWith('$title\n')))
            node.getSemanticsData(),
      ];
      expect(cards, hasLength(titles.length), reason: category);
      for (final card in cards) {
        expect(
          card.hasAction(SemanticsAction.tap),
          isFalse,
          reason: card.label,
        );
        expect(card.flagsCollection.isButton, isFalse, reason: card.label);
      }
    }

    await tester.tap(find.text('Général').first);
    await tester.pumpAndSettle();
    final removal = tester
        .getSemantics(
          find.byKey(const ValueKey('settings-uninstall-network-extension')),
        )
        .getSemanticsData();
    expect(removal.label, 'Désinstaller l’extension réseau');
    expect(removal.flagsCollection.isButton, isTrue);
    handle.dispose();
  });
}
