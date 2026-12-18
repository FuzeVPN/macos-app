// SPDX-License-Identifier: MPL-2.0
//
// Main window frame, after the Windows `window_geometry.h`: a first frame of
// 1080 x 680 (content) centred in the visible area with an inset of
// min(16, side / 4), a minimum content size of 640 x 360 clamped to the
// visible area, and a frame that is moved and shrunk back into the visible
// area when the displays change (`FitToWorkArea`). The user's last frame is
// kept in the user defaults and restored, fitted to the display it is on.
// State restoration stays off, so a login launch never resurrects a window.

import AppKit
import Foundation

enum WindowGeometry {
    static let contentSize = NSSize(width: 1080, height: 680)
    static let minimumContentSize = NSSize(width: 640, height: 360)
    private static let frameKey = "FuzeVPNMainWindowFrame"

    /// `FitToWorkArea`: a fitting frame is returned unchanged.
    static func fit(_ frame: NSRect, into work: NSRect) -> NSRect {
        guard work.width > 0, work.height > 0 else { return frame }
        let width = min(max(1, frame.width), work.width)
        let height = min(max(1, frame.height), work.height)
        let x = min(max(frame.minX, work.minX), work.maxX - width)
        let y = min(max(frame.minY, work.minY), work.maxY - height)
        return NSRect(x: x, y: y, width: width, height: height)
    }

    /// `InitialBounds`.
    static func initialFrame(for window: NSWindow, work: NSRect) -> NSRect {
        let insetX = min(16, (work.width / 4).rounded(.down))
        let insetY = min(16, (work.height / 4).rounded(.down))
        let wanted = window.frameRect(forContentRect: NSRect(origin: .zero, size: contentSize)).size
        let width = min(max(1, wanted.width), max(1, work.width - 2 * insetX))
        let height = min(max(1, wanted.height), max(1, work.height - 2 * insetY))
        return NSRect(x: (work.minX + (work.width - width) / 2).rounded(),
                      y: (work.minY + (work.height - height) / 2).rounded(),
                      width: width, height: height)
    }

    private static func bestScreen(for frame: NSRect) -> NSScreen? {
        var best: (screen: NSScreen, area: CGFloat)?
        for screen in NSScreen.screens {
            let overlap = screen.visibleFrame.intersection(frame)
            let area = overlap.isNull ? 0 : overlap.width * overlap.height
            if area > (best?.area ?? 0) { best = (screen, area) }
        }
        return best?.screen
    }

    private static func applyMinimum(_ window: NSWindow, work: NSRect) {
        window.contentMinSize = NSSize(width: min(minimumContentSize.width, work.width),
                                       height: min(minimumContentSize.height, work.height))
    }

    /// Initial placement, before the window is first shown.
    static func configure(_ window: NSWindow) {
        window.isRestorable = false
        if let text = UserDefaults.standard.string(forKey: frameKey) {
            let saved = NSRectFromString(text)
            if saved.width >= 1, saved.height >= 1, let screen = bestScreen(for: saved) {
                applyMinimum(window, work: screen.visibleFrame)
                window.setFrame(fit(saved, into: screen.visibleFrame), display: false)
                return
            }
        }
        guard let screen = NSScreen.main ?? NSScreen.screens.first else { return }
        applyMinimum(window, work: screen.visibleFrame)
        window.setFrame(initialFrame(for: window, work: screen.visibleFrame), display: false)
    }

    /// Displays changed: keep the user's frame unless it no longer fits.
    static func refit(_ window: NSWindow) {
        if window.isMiniaturized || window.styleMask.contains(.fullScreen) { return }
        guard let screen = window.screen ?? bestScreen(for: window.frame) ?? NSScreen.main else { return }
        applyMinimum(window, work: screen.visibleFrame)
        let fitted = fit(window.frame, into: screen.visibleFrame)
        if fitted != window.frame { window.setFrame(fitted, display: true) }
    }

    static func save(_ window: NSWindow) {
        if window.isMiniaturized || window.styleMask.contains(.fullScreen) { return }
        let frame = window.frame
        guard frame.width >= 1, frame.height >= 1 else { return }
        UserDefaults.standard.set(NSStringFromRect(frame), forKey: frameKey)
    }
}
