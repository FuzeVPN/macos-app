#include "include/tray_manager/tray_manager_plugin.h"

// This must be included before many other Windows headers.
#include <stdio.h>
#include <windows.h>

#include <shellapi.h>
#include <strsafe.h>

#include <flutter/method_channel.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>

#include <algorithm>
#include <codecvt>
#include <map>
#include <memory>
#include <sstream>
#include <vector>
#include "tray_icon_state.h"

#define WM_MYMESSAGE (WM_USER + 1)
// FuzeVPN patch: the icon callback is a registered message, so that an
// elevated UI can let it through without opening WM_USER + 1 on the Flutter
// window. WM_MYMESSAGE remains the fallback, never opened.
#define FUZEVPN_TRAY_CALLBACK_MESSAGE L"FuzeVPN.TrayManager.IconCallback"

namespace {

// Retries showing the icon after a failure (FuzeVPN patch).
constexpr UINT_PTR kTrayRetryTimer = 0x46565452;  // "FVTR"

// FuzeVPN patch: true when this process runs elevated (a user chose "Run as
// administrator"; the manifest asks for asInvoker). Unknown counts as not
// elevated, which leaves the message filters untouched.
bool ProcessIsElevated() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  TOKEN_ELEVATION elevation{};
  DWORD size = 0;
  const bool elevated =
      GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation),
                          &size) != FALSE &&
      elevation.TokenIsElevated != 0;
  CloseHandle(token);
  return elevated;
}

// The icon with [badge] drawn over it, owned by the caller; a plain copy for
// no badge. Null on failure.
HICON ComposeBadgedIcon(HICON base, fuzevpn_tray::Badge badge) {
  if (base == nullptr) return nullptr;
  const UINT32 color = fuzevpn_tray::BadgeColor(badge);
  if (color == 0) return CopyIcon(base);
  ICONINFO info{};
  if (!GetIconInfo(base, &info)) return nullptr;
  HICON composed = nullptr;
  BITMAP bitmap{};
  if (info.hbmColor != nullptr &&
      GetObject(info.hbmColor, sizeof(bitmap), &bitmap) == sizeof(bitmap) &&
      bitmap.bmWidth >= 8 && bitmap.bmHeight >= 8 &&
      bitmap.bmWidth <= 256 && bitmap.bmHeight <= 256) {
    const int width = bitmap.bmWidth;
    const int height = bitmap.bmHeight;
    BITMAPINFO format{};
    format.bmiHeader.biSize = sizeof(format.bmiHeader);
    format.bmiHeader.biWidth = width;
    format.bmiHeader.biHeight = -height;  // top-down
    format.bmiHeader.biPlanes = 1;
    format.bmiHeader.biBitCount = 32;
    format.bmiHeader.biCompression = BI_RGB;
    const size_t count = static_cast<size_t>(width) * height;
    std::vector<UINT32> pixels(count);
    HDC screen = GetDC(nullptr);
    if (screen != nullptr) {
      BITMAPINFO read_format = format;
      bool read = GetDIBits(screen, info.hbmColor, 0, height, pixels.data(),
                            &read_format, DIB_RGB_COLORS) == height;
      bool has_alpha = false;
      for (const UINT32 pixel : pixels) has_alpha |= (pixel >> 24) != 0;
      if (read && !has_alpha && info.hbmMask != nullptr) {
        // An icon without alpha: its mask says which pixels are transparent.
        std::vector<UINT32> mask(count);
        BITMAPINFO mask_format = format;
        read = GetDIBits(screen, info.hbmMask, 0, height, mask.data(),
                         &mask_format, DIB_RGB_COLORS) == height;
        for (size_t i = 0; read && i < count; ++i) {
          const UINT32 alpha = (mask[i] & 0x00FFFFFFu) != 0 ? 0u : 0xFFu;
          pixels[i] = (pixels[i] & 0x00FFFFFFu) | (alpha << 24);
        }
      }
      void* bits = nullptr;
      HBITMAP color_bitmap =
          read ? CreateDIBSection(screen, &format, DIB_RGB_COLORS, &bits,
                                  nullptr, 0)
               : nullptr;
      ReleaseDC(nullptr, screen);
      if (color_bitmap != nullptr && bits != nullptr) {
        fuzevpn_tray::PaintBadge(pixels.data(), width, height, color);
        memcpy(bits, pixels.data(), count * sizeof(UINT32));
        // The alpha channel decides transparency; the mask stays empty.
        std::vector<BYTE> empty_mask(
            static_cast<size_t>((width + 15) / 16) * 2 * height, 0);
        HBITMAP mask_bitmap =
            CreateBitmap(width, height, 1, 1, empty_mask.data());
        if (mask_bitmap != nullptr) {
          ICONINFO badged{};
          badged.fIcon = TRUE;
          badged.hbmMask = mask_bitmap;
          badged.hbmColor = color_bitmap;
          composed = CreateIconIndirect(&badged);
          DeleteObject(mask_bitmap);
        }
      }
      if (color_bitmap != nullptr) DeleteObject(color_bitmap);
    }
  }
  if (info.hbmColor != nullptr) DeleteObject(info.hbmColor);
  if (info.hbmMask != nullptr) DeleteObject(info.hbmMask);
  return composed;
}

const flutter::EncodableValue* ValueOrNull(const flutter::EncodableMap& map,
                                           const char* key) {
  auto it = map.find(flutter::EncodableValue(key));
  if (it == map.end()) {
    return nullptr;
  }
  return &(it->second);
}
std::unique_ptr<
    flutter::MethodChannel<flutter::EncodableValue>,
    std::default_delete<flutter::MethodChannel<flutter::EncodableValue>>>
    channel = nullptr;

class TrayManagerPlugin : public flutter::Plugin {
 public:
  static void RegisterWithRegistrar(flutter::PluginRegistrarWindows* registrar);

  TrayManagerPlugin(flutter::PluginRegistrarWindows* registrar);

  virtual ~TrayManagerPlugin();

 private:
  std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> g_converter;

  flutter::PluginRegistrarWindows* registrar;
  NOTIFYICONDATAW nid{};
  NOTIFYICONIDENTIFIER niif{};
  // do create pop-up menu only once.
  HMENU hMenu = CreatePopupMenu();
  bool tray_icon_setted = false;
  UINT windows_taskbar_created_message_id = 0;
  // FuzeVPN: the icon loaded by setIcon, without badge (owned). nid.hIcon is
  // the displayed copy with the current badge (owned). Both stay set while
  // Windows refuses to display them, so that a retry, a resume or an
  // Explorer restart can show them later.
  HICON base_icon = nullptr;
  fuzevpn_tray::Badge badge = fuzevpn_tray::Badge::none;
  bool retry_pending = false;
  HWND retry_window = nullptr;
  unsigned retry_attempt = 0;
  // Dart was told the icon is unavailable and has not been told otherwise.
  bool reported_unavailable = false;
  UINT tray_callback_message_id = WM_MYMESSAGE;
  // FuzeVPN: elevated UI only, the window that TaskbarCreated and the icon
  // callback were let through to.
  bool process_elevated = false;
  HWND message_filter_window = nullptr;

  // The ID of the WindowProc delegate registration.
  int window_proc_id = -1;

  void TrayManagerPlugin::_CreateMenu(HMENU menu, flutter::EncodableMap args);
  bool TrayManagerPlugin::_ApplyIcon(bool announce_success = false);
  void TrayManagerPlugin::_ScheduleRetry();
  void TrayManagerPlugin::_StopRetry();
  void TrayManagerPlugin::SetIconBadge(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  // Called for top-level WindowProc delegation.
  std::optional<LRESULT> TrayManagerPlugin::HandleWindowProc(HWND hwnd,
                                                             UINT message,
                                                             WPARAM wparam,
                                                             LPARAM lparam);
  HWND TrayManagerPlugin::GetMainWindow();
  void TrayManagerPlugin::Destroy(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void TrayManagerPlugin::SetIcon(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void TrayManagerPlugin::SetToolTip(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void TrayManagerPlugin::SetContextMenu(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void TrayManagerPlugin::PopUpContextMenu(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  void TrayManagerPlugin::GetBounds(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  // Called when a method is called on this plugin's channel from Dart.
  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
};

static bool plugin_already_registered = false;

// static
void TrayManagerPlugin::RegisterWithRegistrar(
    flutter::PluginRegistrarWindows* registrar) {
  if (plugin_already_registered) {
    // Skip registration in subwindow
    return;
  }
  
  plugin_already_registered = true;
  
  channel = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      registrar->messenger(), "tray_manager",
      &flutter::StandardMethodCodec::GetInstance());

  auto plugin = std::make_unique<TrayManagerPlugin>(registrar);

  channel->SetMethodCallHandler(
      [plugin_pointer = plugin.get()](const auto& call, auto result) {
        plugin_pointer->HandleMethodCall(call, std::move(result));
      });

  registrar->AddPlugin(std::move(plugin));
}

TrayManagerPlugin::TrayManagerPlugin(flutter::PluginRegistrarWindows* registrar)
    : registrar(registrar) {
  window_proc_id = registrar->RegisterTopLevelWindowProcDelegate(
      [this](HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
        return HandleWindowProc(hwnd, message, wparam, lparam);
      });
  windows_taskbar_created_message_id = RegisterWindowMessage(L"TaskbarCreated");
  const UINT callback = RegisterWindowMessageW(FUZEVPN_TRAY_CALLBACK_MESSAGE);
  if (callback != 0) tray_callback_message_id = callback;
  process_elevated = ProcessIsElevated();
}

TrayManagerPlugin::~TrayManagerPlugin() {
  _StopRetry();
  if (tray_icon_setted) Shell_NotifyIconW(NIM_DELETE, &nid);
  if (nid.hIcon != nullptr) DestroyIcon(nid.hIcon);
  if (base_icon != nullptr) DestroyIcon(base_icon);
  if (hMenu != nullptr) DestroyMenu(hMenu);
  registrar->UnregisterTopLevelWindowProcDelegate(window_proc_id);
}

void TrayManagerPlugin::_CreateMenu(HMENU menu, flutter::EncodableMap args) {
  flutter::EncodableList items = std::get<flutter::EncodableList>(
      args.at(flutter::EncodableValue("items")));

  int count = GetMenuItemCount(menu);
  for (int i = 0; i < count; i++) {
    // always remove at 0 because they shift every time
    DeleteMenu(menu, 0, MF_BYPOSITION);
  }

  for (flutter::EncodableValue item_value : items) {
    flutter::EncodableMap item_map =
        std::get<flutter::EncodableMap>(item_value);
    int id = std::get<int>(item_map.at(flutter::EncodableValue("id")));
    std::string type =
        std::get<std::string>(item_map.at(flutter::EncodableValue("type")));
    std::string label =
        std::get<std::string>(item_map.at(flutter::EncodableValue("label")));
    auto* checked = std::get_if<bool>(ValueOrNull(item_map, "checked"));
    bool disabled =
        std::get<bool>(item_map.at(flutter::EncodableValue("disabled")));

    UINT_PTR item_id = id;
    UINT uFlags = MF_STRING;

    if (disabled) {
      uFlags |= MF_GRAYED;
    }

    if (type.compare("separator") == 0) {
      AppendMenuW(menu, MF_SEPARATOR, item_id, NULL);
    } else {
      if (type.compare("checkbox") == 0) {
        if (checked == nullptr) {
          // skip
        } else {
          uFlags |= (*checked == true ? MF_CHECKED : MF_UNCHECKED);
        }
      } else if (type.compare("submenu") == 0) {
        uFlags |= MF_POPUP;
        HMENU sub_menu = ::CreatePopupMenu();
        _CreateMenu(sub_menu, std::get<flutter::EncodableMap>(item_map.at(
                                  flutter::EncodableValue("submenu"))));
        item_id = reinterpret_cast<UINT_PTR>(sub_menu);
      }
      AppendMenuW(menu, uFlags, item_id, g_converter.from_bytes(label).c_str());
    }
  }
}

std::optional<LRESULT> TrayManagerPlugin::HandleWindowProc(HWND hWnd,
                                                           UINT message,
                                                           WPARAM wParam,
                                                           LPARAM lParam) {
  std::optional<LRESULT> result;
  if (message == WM_TIMER && wParam == kTrayRetryTimer) {
    KillTimer(hWnd, kTrayRetryTimer);
    retry_pending = false;
    if (nid.hIcon != nullptr) _ApplyIcon();
    return 0;
  }
  if (message == WM_DESTROY) {
    _StopRetry();
    if (tray_icon_setted) {
      Shell_NotifyIcon(NIM_DELETE, &nid);
      DestroyIcon(nid.hIcon);
      nid.hIcon = nullptr;
      tray_icon_setted = false;
    }
  } else if (message == WM_COMMAND) {
    flutter::EncodableMap eventData = flutter::EncodableMap();
    eventData[flutter::EncodableValue("id")] =
        flutter::EncodableValue((int)wParam);

    channel->InvokeMethod("onTrayMenuItemClick",
                          std::make_unique<flutter::EncodableValue>(eventData));
  } else if (message == tray_callback_message_id) {
    switch (lParam) {
      case WM_LBUTTONUP:
        channel->InvokeMethod("onTrayIconMouseDown",
                              std::make_unique<flutter::EncodableValue>());
        break;
      case WM_RBUTTONUP:
        channel->InvokeMethod("onTrayIconRightMouseDown",
                              std::make_unique<flutter::EncodableValue>());
        break;
      default:
        return DefWindowProc(hWnd, message, wParam, lParam);
    };
  } else if (message == windows_taskbar_created_message_id) {
    if (windows_taskbar_created_message_id != 0 && nid.hIcon != nullptr) {
      // Restore the icon with the existing resource, including one that was
      // never displayed because its first addition failed. Dart refreshes
      // the tooltip and menu on success; a failure is retried.
      tray_icon_setted = false;
      retry_attempt = 0;
      _ApplyIcon(true);
    }
  } else if (message == WM_POWERBROADCAST) {
    // Handle power management events (sleep/wake)
    switch (wParam) {
      case PBT_APMRESUMEAUTOMATIC:
      case PBT_APMRESUMESUSPEND:
        // System is resuming from sleep/hibernation
        if (nid.hIcon != nullptr) {
          // Explorer usually retains the icon across sleep. Try MODIFY first,
          // with ADD fallback only if Windows actually lost it.
          retry_attempt = 0;
          _ApplyIcon(true);
        }
        break;
      default:
        break;
    }
  }
  return result;
}

HWND TrayManagerPlugin::GetMainWindow() {
  return ::GetAncestor(registrar->GetView()->GetNativeWindow(), GA_ROOT);
}

void TrayManagerPlugin::Destroy(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  _StopRetry();
  Shell_NotifyIcon(NIM_DELETE, &nid);
  if (nid.hIcon != nullptr) DestroyIcon(nid.hIcon);
  nid.hIcon = nullptr;
  // The base icon goes too: a later setIconBadge (a refresh racing with the
  // removal) then only records the badge and never re-adds a destroyed icon.
  // Only setIcon brings the icon back.
  if (base_icon != nullptr) DestroyIcon(base_icon);
  base_icon = nullptr;
  reported_unavailable = false;
  tray_icon_setted = false;

  result->Success(flutter::EncodableValue(true));
}

void TrayManagerPlugin::SetIcon(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableMap& args =
      std::get<flutter::EncodableMap>(*method_call.arguments());

  std::string iconPath =
      std::get<std::string>(args.at(flutter::EncodableValue("iconPath")));

  std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> converter;

  const HICON replacement = static_cast<HICON>(
      LoadImage(nullptr, (LPCWSTR)(converter.from_bytes(iconPath).c_str()),
                IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON), LR_LOADFROMFILE));

  if (replacement == nullptr) {
    result->Error("tray_icon_load_failed", "The tray icon could not be loaded.");
    return;
  }
  const HICON displayed = ComposeBadgedIcon(replacement, badge);
  if (displayed == nullptr) {
    DestroyIcon(replacement);
    result->Error("tray_icon_load_failed", "The tray icon could not be loaded.");
    return;
  }
  // The new icon is kept even when Windows refuses to display it now: a
  // failed first addition (Explorer not ready at sign-in) is retried, and
  // restored on TaskbarCreated, instead of leaving no icon to restore.
  if (base_icon != nullptr) DestroyIcon(base_icon);
  base_icon = replacement;
  if (nid.hIcon != nullptr) DestroyIcon(nid.hIcon);
  nid.hIcon = displayed;
  if (!_ApplyIcon()) {
    result->Error("tray_icon_unavailable", "Windows could not display the tray icon.");
    return;
  }

  result->Success(flutter::EncodableValue(true));
}

void TrayManagerPlugin::SetIconBadge(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto* args = std::get_if<flutter::EncodableMap>(method_call.arguments());
  const auto* value =
      args == nullptr ? nullptr
                      : std::get_if<std::string>(ValueOrNull(*args, "badge"));
  fuzevpn_tray::Badge requested = fuzevpn_tray::Badge::none;
  if (value == nullptr ||
      !fuzevpn_tray::ParseBadge(value->c_str(), &requested)) {
    result->Error("invalid_argument", "Unknown tray badge.");
    return;
  }
  if (requested == badge && nid.hIcon != nullptr) {
    result->Success(flutter::EncodableValue(true));
    return;
  }
  if (base_icon == nullptr) {
    // Applied with the icon, once setIcon succeeds.
    badge = requested;
    result->Success(flutter::EncodableValue(true));
    return;
  }
  const HICON displayed = ComposeBadgedIcon(base_icon, requested);
  if (displayed == nullptr) {
    result->Error("tray_icon_load_failed", "The tray badge could not be drawn.");
    return;
  }
  badge = requested;
  if (nid.hIcon != nullptr) DestroyIcon(nid.hIcon);
  nid.hIcon = displayed;
  if (!_ApplyIcon()) {
    result->Error("tray_icon_unavailable", "Windows could not update the tray icon.");
    return;
  }
  result->Success(flutter::EncodableValue(true));
}

// True while Windows displays the icon, even if this update must be retried.
// Dart hears of a change of availability once, not of every failed attempt,
// so a transient refusal no longer freezes an icon that stays displayed.
bool TrayManagerPlugin::_ApplyIcon(bool announce_success) {
  const HWND window = GetMainWindow();
  // Before the icon exists, so that an elevated UI hears its clicks and
  // restores it after an Explorer restart. Only these two registered
  // messages are opened, on this window only; menu commands (WM_COMMAND) stay
  // filtered. Retried on the next update while Windows refuses.
  if (process_elevated && window != nullptr && window != message_filter_window) {
    const bool restore = fuzevpn_tray::AllowRegisteredMessage(
        window, windows_taskbar_created_message_id, process_elevated);
    const bool clicks = fuzevpn_tray::AllowRegisteredMessage(
        window, tray_callback_message_id, process_elevated);
    if (restore && clicks) message_filter_window = window;
  }
  const auto update = fuzevpn_tray::UpdateIcon(
      nid, niif, tray_icon_setted, window, tray_callback_message_id);
  if (update == fuzevpn_tray::IconUpdate::applied) {
    _StopRetry();
  } else {
    _ScheduleRetry();
  }
  if (update == fuzevpn_tray::IconUpdate::unavailable) {
    if (!reported_unavailable) {
      reported_unavailable = true;
      // Also works before Dart subscribes or when Explorer recovery fails.
      ShowWindow(GetMainWindow(), SW_SHOWNORMAL);
      channel->InvokeMethod("onTrayIconUnavailable",
                            std::make_unique<flutter::EncodableValue>());
    }
    return false;
  }
  if (reported_unavailable || announce_success) {
    reported_unavailable = false;
    channel->InvokeMethod("onTrayIconAvailable",
                          std::make_unique<flutter::EncodableValue>());
  }
  return true;
}

void TrayManagerPlugin::_ScheduleRetry() {
  if (retry_pending || nid.hIcon == nullptr) return;
  const HWND window = GetMainWindow();
  if (window == nullptr) return;
  if (SetTimer(window, kTrayRetryTimer,
               fuzevpn_tray::RetryDelayMs(retry_attempt), nullptr) != 0) {
    retry_pending = true;
    retry_window = window;
    if (retry_attempt < 16) ++retry_attempt;
  }
}

void TrayManagerPlugin::_StopRetry() {
  if (retry_pending && retry_window != nullptr) {
    KillTimer(retry_window, kTrayRetryTimer);
  }
  retry_pending = false;
  retry_window = nullptr;
  retry_attempt = 0;
}

void TrayManagerPlugin::SetToolTip(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableMap& args =
      std::get<flutter::EncodableMap>(*method_call.arguments());

  std::string toolTip =
      std::get<std::string>(args.at(flutter::EncodableValue("toolTip")));

  std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> converter;
  nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
  StringCchCopy(nid.szTip, _countof(nid.szTip),
                converter.from_bytes(toolTip).c_str());
  if (!_ApplyIcon()) {
    result->Error("tray_icon_unavailable", "Windows could not update the tray icon.");
    return;
  }

  result->Success(flutter::EncodableValue(true));
}

void TrayManagerPlugin::SetContextMenu(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableMap& args =
      std::get<flutter::EncodableMap>(*method_call.arguments());

  _CreateMenu(hMenu, std::get<flutter::EncodableMap>(
                         args.at(flutter::EncodableValue("menu"))));

  result->Success(flutter::EncodableValue(true));
}

void TrayManagerPlugin::PopUpContextMenu(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableMap& args =
      std::get<flutter::EncodableMap>(*method_call.arguments());

  bool bringAppToFront =
      std::get<bool>(args.at(flutter::EncodableValue("bringAppToFront")));

  HWND hWnd = GetMainWindow();

  double x, y;

  // RECT rect;
  // Shell_NotifyIconGetRect(&niif, &rect);

  // x = rect.left + ((rect.right - rect.left) / 2);
  // y = rect.top + ((rect.bottom - rect.top) / 2);

  POINT cursorPos;
  GetCursorPos(&cursorPos);
  x = cursorPos.x;
  y = cursorPos.y;

  if (bringAppToFront) {
    SetForegroundWindow(hWnd);
  }
  TrackPopupMenu(hMenu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, static_cast<int>(x),
                 static_cast<int>(y), 0, hWnd, NULL);
  result->Success(flutter::EncodableValue(true));
}

void TrayManagerPlugin::GetBounds(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const flutter::EncodableMap& args =
      std::get<flutter::EncodableMap>(*method_call.arguments());

  if (!tray_icon_setted) {
    result->Success();
    return;
  }

  double devicePixelRatio =
      std::get<double>(args.at(flutter::EncodableValue("devicePixelRatio")));

  RECT rect;
  Shell_NotifyIconGetRect(&niif, &rect);
  flutter::EncodableMap resultMap = flutter::EncodableMap();

  double x = rect.left / devicePixelRatio * 1.0f;
  double y = rect.top / devicePixelRatio * 1.0f;
  double width = (rect.right - rect.left) / devicePixelRatio * 1.0f;
  double height = (rect.bottom - rect.top) / devicePixelRatio * 1.0f;

  resultMap[flutter::EncodableValue("x")] = flutter::EncodableValue(x);
  resultMap[flutter::EncodableValue("y")] = flutter::EncodableValue(y);
  resultMap[flutter::EncodableValue("width")] = flutter::EncodableValue(width);
  resultMap[flutter::EncodableValue("height")] =
      flutter::EncodableValue(height);

  result->Success(flutter::EncodableValue(resultMap));
}

void TrayManagerPlugin::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (method_call.method_name().compare("destroy") == 0) {
    Destroy(method_call, std::move(result));
  } else if (method_call.method_name().compare("setIcon") == 0) {
    SetIcon(method_call, std::move(result));
  } else if (method_call.method_name().compare("setIconBadge") == 0) {
    SetIconBadge(method_call, std::move(result));
  } else if (method_call.method_name().compare("setToolTip") == 0) {
    SetToolTip(method_call, std::move(result));
  } else if (method_call.method_name().compare("setContextMenu") == 0) {
    SetContextMenu(method_call, std::move(result));
  } else if (method_call.method_name().compare("popUpContextMenu") == 0) {
    PopUpContextMenu(method_call, std::move(result));
  } else if (method_call.method_name().compare("getBounds") == 0) {
    GetBounds(method_call, std::move(result));
  } else {
    result->NotImplemented();
  }
}

}  // namespace

void TrayManagerPluginRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar) {
  TrayManagerPlugin::RegisterWithRegistrar(
      flutter::PluginRegistrarManager::GetInstance()
          ->GetRegistrar<flutter::PluginRegistrarWindows>(registrar));
}
