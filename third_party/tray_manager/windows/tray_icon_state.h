#pragma once

#include <windows.h>
#include <shellapi.h>

namespace fuzevpn_tray {

using NotifyIcon = decltype(&Shell_NotifyIconW);

// The caller supplies zero-initialized structures and retains icon ownership.
// A failed Shell call must never turn into an available notification icon.
inline bool ApplyIcon(NOTIFYICONDATAW& data,
                      NOTIFYICONIDENTIFIER& identity,
                      bool& available,
                      HWND window,
                      UINT callback,
                      NotifyIcon notify = &Shell_NotifyIconW) {
  if (data.hIcon == nullptr || window == nullptr) {
    available = false;
    return false;
  }
  data.cbSize = sizeof(data);
  data.hWnd = window;
  data.uID = 1;
  data.uCallbackMessage = callback;
  data.uFlags = NIF_MESSAGE | NIF_ICON;
  if (data.szTip[0] != L'\0') data.uFlags |= NIF_TIP;
  bool applied = notify(available ? NIM_MODIFY : NIM_ADD, &data) != FALSE;
  if (!applied && available) applied = notify(NIM_ADD, &data) != FALSE;
  available = applied;
  identity = {};
  if (applied) {
    identity.cbSize = sizeof(identity);
    identity.hWnd = data.hWnd;
    identity.uID = data.uID;
  }
  return applied;
}

// Showing or updating the icon while Explorer is slow, busy or restarting.
enum class IconUpdate {
  // Windows displays the icon with the requested state.
  applied,
  // The request failed, but Windows still displays the icon (an earlier
  // call that timed out after succeeding, a transient refusal): the icon is
  // available, its update is to be retried.
  still_displayed,
  // No icon is displayed: to be retried, and reported as unavailable.
  unavailable,
};

using ProbeIcon = decltype(&Shell_NotifyIconGetRect);

// Like ApplyIcon, but never declares an icon unavailable while Windows still
// displays it, and tries the other operation when the expected one fails
// (an ADD that timed out may have succeeded; a MODIFY fails once Explorer
// lost the icon).
inline IconUpdate UpdateIcon(NOTIFYICONDATAW& data,
                             NOTIFYICONIDENTIFIER& identity,
                             bool& available,
                             HWND window,
                             UINT callback,
                             NotifyIcon notify = &Shell_NotifyIconW,
                             ProbeIcon probe = &Shell_NotifyIconGetRect) {
  identity = {};
  if (data.hIcon == nullptr || window == nullptr) {
    available = false;
    return IconUpdate::unavailable;
  }
  data.cbSize = sizeof(data);
  data.hWnd = window;
  data.uID = 1;
  data.uCallbackMessage = callback;
  data.uFlags = NIF_MESSAGE | NIF_ICON;
  if (data.szTip[0] != L'\0') data.uFlags |= NIF_TIP;
  const DWORD first = available ? NIM_MODIFY : NIM_ADD;
  const DWORD second = available ? NIM_ADD : NIM_MODIFY;
  bool applied = notify(first, &data) != FALSE;
  if (!applied) applied = notify(second, &data) != FALSE;
  NOTIFYICONIDENTIFIER displayed{};
  displayed.cbSize = sizeof(displayed);
  displayed.hWnd = window;
  displayed.uID = data.uID;
  if (applied) {
    available = true;
    identity = displayed;
    return IconUpdate::applied;
  }
  RECT rect{};
  if (probe != nullptr && probe(&displayed, &rect) == S_OK) {
    available = true;
    identity = displayed;
    return IconUpdate::still_displayed;
  }
  available = false;
  return IconUpdate::unavailable;
}

using ChangeMessageFilter = decltype(&ChangeWindowMessageFilterEx);

// User Interface Privilege Isolation drops messages that a lower-integrity
// process (Explorer) sends to an elevated window: an elevated UI never hears
// TaskbarCreated, so it never restores its icon after Explorer restarts, and
// its icon ignores clicks. When [elevated], lets exactly [message] through to
// [window] only. [message] must come from RegisterWindowMessage (0xC000 to
// 0xFFFF): a system, WM_USER or WM_APP message, which other code of the same
// window may handle, is never opened. Nothing is changed for a process that
// is not elevated. True when the filter was set.
inline bool AllowRegisteredMessage(HWND window,
                                   UINT message,
                                   bool elevated,
                                   ChangeMessageFilter change =
                                       &ChangeWindowMessageFilterEx) {
  if (!elevated || window == nullptr || change == nullptr ||
      message < 0xC000u || message > 0xFFFFu) {
    return false;
  }
  CHANGEFILTERSTRUCT status{};
  status.cbSize = sizeof(status);
  return change(window, message, MSGFLT_ALLOW, &status) != FALSE;
}

// Delay before the next attempt: 1, 2, 4, 8, 16 then every 30 seconds.
inline UINT RetryDelayMs(unsigned attempt) {
  const unsigned shift = attempt < 5 ? attempt : 5;
  const UINT delay = 1000u << shift;
  return delay > 30000u ? 30000u : delay;
}

// The connection state drawn over the icon.
enum class Badge { none, protected_state, pending, blocked, alert };

inline bool ParseBadge(const char* value, Badge* badge) {
  if (value == nullptr || badge == nullptr) return false;
  struct Name {
    const char* text;
    Badge badge;
  };
  static constexpr Name kNames[] = {
      {"none", Badge::none},       {"protected", Badge::protected_state},
      {"pending", Badge::pending}, {"blocked", Badge::blocked},
      {"alert", Badge::alert},
  };
  for (const auto& name : kNames) {
    if (lstrcmpA(name.text, value) == 0) {
      *badge = name.badge;
      return true;
    }
  }
  return false;
}

// Opaque 0xAARRGGBB, or 0 for no badge.
inline UINT32 BadgeColor(Badge badge) {
  switch (badge) {
    case Badge::protected_state:
      return 0xFF2E7D32u;  // green
    case Badge::pending:
      return 0xFFF59E0Bu;  // amber
    case Badge::blocked:
      return 0xFFD32F2Fu;  // red
    case Badge::alert:
      return 0xFF8E24AAu;  // purple: needs attention, not a block
    case Badge::none:
      break;
  }
  return 0;
}

// Draws a filled disc with a white ring in the bottom-right corner of a
// top-down 32-bit image (one UINT32 0xAARRGGBB per pixel, straight alpha).
inline void PaintBadge(UINT32* pixels, int width, int height, UINT32 color) {
  if (pixels == nullptr || color == 0 || width < 8 || height < 8) return;
  const int size = width < height ? width : height;
  const double radius = size * 0.28;
  const double ring = size >= 32 ? 2.0 : 1.0;
  const double inner = radius - ring;
  const double center_x = width - radius;
  const double center_y = height - radius;
  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < width; ++x) {
      const double dx = x + 0.5 - center_x;
      const double dy = y + 0.5 - center_y;
      const double squared = dx * dx + dy * dy;
      if (squared > radius * radius) continue;
      pixels[static_cast<size_t>(y) * static_cast<size_t>(width) + x] =
          squared > inner * inner ? 0xFFFFFFFFu : color;
    }
  }
}

}  // namespace fuzevpn_tray
