// SPDX-License-Identifier: MPL-2.0
// The menu bar of the macOS application speaks the language of the interface,
// and the bundle declares every language of the catalogs.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

const _channel = MethodChannel('fuzevpn/window');

/// The entries of a `[String: String]` table of the runner's MenuTitles.
Map<String, String> _table(String name) {
  final source = File('macos/Runner/Platform/AppLifecycle.swift')
      .readAsStringSync();
  final body = RegExp(
    'static let $name: \\[String: String\\] = \\[(.*?)\\n    \\]',
    dotAll: true,
  ).firstMatch(source)![1]!;
  return {
    for (final entry in RegExp(r'"([^"]+)": "([^"]+)"').allMatches(body))
      entry[1]!: entry[2]!,
  };
}

void main() {
  /// Records the titles sent to the runner while [body] runs.
  Future<List<Map<Object?, Object?>>> titles(
    WidgetTester tester,
    Future<void> Function(ConnectionUxController app) body,
  ) async {
    final sent = <Map<Object?, Object?>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'setMenuTitles') {
        sent.add(call.arguments! as Map<Object?, Object?>);
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(_channel, null));
    final app = ConnectionUxController()..language = AppLanguage.french;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
    await body(app);
    await tester.pumpWidget(const SizedBox.shrink());
    return sent;
  }

  testWidgets('the menu bar follows the language of the interface', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final sent = await titles(tester, (app) async {
      // Nothing is sent again while the language stays.
      app.notifyListeners();
      await tester.pump();
      app
        ..language = AppLanguage.german
        ..notifyListeners();
      await tester.pump();
      await tester.pump();
    });
    expect(sent, hasLength(2));
    final [french, german] = sent;
    expect(french['quit'], 'Quitter FuzeVPN');
    expect(french['settings'], 'Réglages…');
    expect(french['copy'], 'Copier');
    expect(french['edit'], 'Édition');
    expect(german['quit'], 'FuzeVPN beenden');
    expect(german['copy'], 'Kopieren');
    // Each title has its item, and each item its title.
    expect(french.keys.toSet(), {
      ..._table('items').values,
      ..._table('menus').values,
      'services',
      'help',
    });
  });

  testWidgets('Windows has no such menu', (tester) async {
    withHostPlatform(HostPlatform.windows);
    expect(await titles(tester, (_) async {}), isEmpty);
  });

  test('the runner can name every item of the menu bar', () {
    final xib = File('macos/Runner/Base.lproj/MainMenu.xib').readAsStringSync();
    final actions = {
      for (final match in RegExp(r'<action selector="([^"]+)"').allMatches(xib))
        match[1]!,
    };
    // AppKit names the full screen item itself.
    expect(
      actions.difference({'toggleFullScreen:'}),
      _table('items').keys.toSet(),
    );
    expect(actions, containsAll(_table('menus').keys));
    // The submenus: the application, Services, Edit, View, Window and Help.
    expect(RegExp('key="submenu"').allMatches(xib), hasLength(6));
  });

  test('the bundle declares the languages of the catalogs', () {
    final plist = File('macos/Runner/Info.plist').readAsStringSync();
    final declared = RegExp(
      r'<key>CFBundleLocalizations</key>\s*<array>(.*?)</array>',
      dotAll: true,
    ).firstMatch(plist)![1]!;
    expect(
      {
        for (final match in RegExp(
          '<string>(.+?)</string>',
        ).allMatches(declared))
          match[1]!,
      },
      {
        for (final language in AppLanguage.values)
          if (language != AppLanguage.system)
            language.storageValue.replaceAll('_', '-'),
      },
    );
  });
}
