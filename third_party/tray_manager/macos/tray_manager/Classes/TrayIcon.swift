//
//  TrayIcon.swift
//  tray_manager
//
//  Created by Lijy91 on 2022/5/15.
//
//  FuzeVPN: the status item itself, without the view laid over its button.
//  The menu is attached to the item (see TrayManagerPlugin), so AppKit opens
//  it on a click, from the keyboard and from VoiceOver. A state badge can be
//  drawn over the icon, as on Windows.
//

import AppKit

/// State badge of the icon, the values of `setIconBadge`.
enum TrayBadge: String {
    case clear = "none"
    case protected
    case pending
    case blocked
    case alert

    /// The Windows colours (`BadgeColor` in windows/tray_icon_state.h).
    var color: NSColor? {
        switch self {
        case .clear: return nil
        case .protected: return NSColor(srgbRed: 0x2E / 255.0, green: 0x7D / 255.0, blue: 0x32 / 255.0, alpha: 1)
        case .pending: return NSColor(srgbRed: 0xF5 / 255.0, green: 0x9E / 255.0, blue: 0x0B / 255.0, alpha: 1)
        case .blocked: return NSColor(srgbRed: 0xD3 / 255.0, green: 0x2F / 255.0, blue: 0x2F / 255.0, alpha: 1)
        case .alert: return NSColor(srgbRed: 0x8E / 255.0, green: 0x24 / 255.0, blue: 0xAA / 255.0, alpha: 1)
        }
    }
}

public class TrayIcon: NSObject {
    let statusItem: NSStatusItem
    /// Called on the main queue when the item is hidden or shown again by
    /// the system or the user.
    var onVisibilityChange: ((Bool) -> Void)?

    private var baseImage: NSImage?
    private var badge: TrayBadge = .clear
    private var visibilityObservation: NSKeyValueObservation?

    public override init() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        super.init()
        visibilityObservation = statusItem.observe(\.isVisible, options: [.new]) { [weak self] item, _ in
            let visible = item.isVisible
            DispatchQueue.main.async { self?.onVisibilityChange?(visible) }
        }
    }

    /// "left" or "right"; nil for any other value.
    static func imagePosition(_ value: Any?) -> NSControl.ImagePosition? {
        switch value as? String {
        case "left": return .imageLeft
        case "right": return .imageRight
        default: return nil
        }
    }

    func setImage(_ image: NSImage, position: NSControl.ImagePosition, badge: TrayBadge) {
        baseImage = image
        self.badge = badge
        statusItem.button?.imagePosition = position
        render()
    }

    func setImagePosition(_ position: NSControl.ImagePosition) {
        statusItem.button?.imagePosition = position
    }

    func setBadge(_ badge: TrayBadge) {
        guard badge != self.badge else { return }
        self.badge = badge
        render()
    }

    func setTitle(_ title: String) {
        statusItem.button?.title = title
    }

    func setToolTip(_ toolTip: String) {
        statusItem.button?.toolTip = toolTip
        // The button has no title: VoiceOver reads this label.
        statusItem.button?.setAccessibilityLabel(toolTip)
    }

    /// Removes the item from the menu bar; this object is unusable afterwards.
    func remove() {
        visibilityObservation?.invalidate()
        visibilityObservation = nil
        onVisibilityChange = nil
        statusItem.menu = nil
        NSStatusBar.system.removeStatusItem(statusItem)
    }

    private func render() {
        guard let button = statusItem.button, let base = baseImage else { return }
        guard let color = badge.color else {
            button.image = base
            return
        }
        let badged = NSImage(size: base.size, flipped: false) { rect in
            TrayIcon.draw(base, badge: color, in: rect)
        }
        // Drawn again for every display, so the glyph follows the menu bar's
        // light or dark appearance like the template image it replaces.
        badged.cacheMode = .never
        badged.isTemplate = false
        button.image = badged
    }

    /// The icon with a filled disc and a white ring in its bottom-right
    /// corner (radius 28% of the icon, as `PaintBadge` on Windows).
    private static func draw(_ base: NSImage, badge color: NSColor, in rect: NSRect) -> Bool {
        guard let context = NSGraphicsContext.current?.cgContext else { return false }
        context.beginTransparencyLayer(auxiliaryInfo: nil)
        base.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1)
        if base.isTemplate {
            // A coloured image is not tinted by the menu bar: the glyph takes
            // the menu bar's text colour itself.
            NSColor.labelColor.setFill()
            rect.fill(using: .sourceAtop)
        }
        context.endTransparencyLayer()

        let side = min(rect.width, rect.height)
        let radius = side * 0.28
        let ring: CGFloat = side >= 32 ? 2 : 1
        let disc = NSRect(x: rect.maxX - 2 * radius, y: rect.minY, width: 2 * radius, height: 2 * radius)
        NSColor.white.setFill()
        NSBezierPath(ovalIn: disc).fill()
        color.setFill()
        NSBezierPath(ovalIn: disc.insetBy(dx: ring, dy: ring)).fill()
        return true
    }
}
