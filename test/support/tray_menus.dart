// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

/// The keys of each menu that the menu bar or the notification area shows, in
/// order.
List<List<Object?>> recordTrayMenus(WidgetTester tester) {
  final menus = <List<Object?>>[];
  final messenger = tester.binding.defaultBinaryMessenger;
  const channel = MethodChannel('tray_manager');
  messenger.setMockMethodCallHandler(channel, (call) async {
    if (call.method == 'setContextMenu') {
      final menu = (call.arguments as Map)['menu']! as Map;
      menus.add([
        for (final item in menu['items']! as List) (item as Map)['key'],
      ]);
    }
    return null;
  });
  addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  return menus;
}

/// A window whose tray icon changes nothing outside the test.
class TrayTestWindow extends WindowBridge {
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
}
