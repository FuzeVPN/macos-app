import 'package:menu_base/menu_base.dart';

abstract mixin class TrayListener {
  /// Windows could not create or restore the notification-area icon, or
  /// macOS hid the menu bar item.
  void onTrayIconUnavailable() {}
  /// Windows restored the icon after an Explorer restart or resume, or macOS
  /// showed the menu bar item again.
  void onTrayIconAvailable() {}

  /// Emitted when the mouse clicks the tray icon. Not emitted on macOS
  /// (FuzeVPN fork): a click opens the context menu directly.
  void onTrayIconMouseDown() {}

  /// Emitted when the mouse is released from clicking the tray icon.
  void onTrayIconMouseUp() {}

  void onTrayIconRightMouseDown() {}

  void onTrayIconRightMouseUp() {}

  void onTrayMenuItemClick(MenuItem menuItem) {}
}
