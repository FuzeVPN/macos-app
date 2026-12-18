import Cocoa
import FlutterMacOS

// FuzeVPN: the menu is attached to the status item, so a click opens it
// directly and no mouse event is sent to Dart (onTrayIconMouseDown and the
// other mouse events are never emitted on macOS). Arguments are validated:
// a malformed call is answered with `invalid_argument` instead of a crash.
let kEventOnTrayMenuItemClick = "onTrayMenuItemClick"
let kEventOnTrayIconUnavailable = "onTrayIconUnavailable"
let kEventOnTrayIconAvailable = "onTrayIconAvailable"

public class TrayManagerPlugin: NSObject, FlutterPlugin {
    var channel: FlutterMethodChannel?

    var trayIcon: TrayIcon?
    var trayMenu: TrayMenu?
    /// Kept across `destroy` and applied by the next `setIcon`, as on Windows.
    var badge: TrayBadge = .clear
    var reportedUnavailable = false

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "tray_manager", binaryMessenger: registrar.messenger)
        let instance = TrayManagerPlugin()
        instance.channel = channel
        registrar.addMethodCallDelegate(instance, channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "destroy":
            destroy(call, result: result)
        case "getBounds":
            getBounds(call, result: result)
        case "setIcon":
            setIcon(call, result: result)
        case "setIconBadge":
            setIconBadge(call, result: result)
        case "setIconPosition":
            setIconPosition(call, result: result)
        case "setToolTip":
            setToolTip(call, result: result)
        case "setTitle":
            setTitle(call, result: result)
        case "setContextMenu":
            setContextMenu(call, result: result)
        case "popUpContextMenu":
            popUpContextMenu(call, result: result)
        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private static func invalidArgument(_ message: String) -> FlutterError {
        FlutterError(code: "invalid_argument", message: message, details: nil)
    }

    private func makeTrayIcon() -> TrayIcon {
        let icon = TrayIcon()
        icon.onVisibilityChange = { [weak self] visible in
            guard let self = self, self.trayIcon === icon else { return }
            // Once per change of availability, as on Windows.
            if visible == !self.reportedUnavailable { return }
            self.reportedUnavailable = !visible
            self.channel?.invokeMethod(
                visible ? kEventOnTrayIconAvailable : kEventOnTrayIconUnavailable, arguments: nil)
        }
        icon.statusItem.menu = trayMenu
        trayIcon = icon
        reportedUnavailable = false
        return icon
    }

    public func destroy(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        trayIcon?.remove()
        trayIcon = nil
        reportedUnavailable = false
        result(true)
    }

    public func getBounds(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        // Top-left origin on the primary display, as upstream.
        guard let frame = trayIcon?.statusItem.button?.window?.frame,
              let primary = NSScreen.screens.first else {
            result(nil)
            return
        }
        let bounds: [String: Any] = [
            "x": Double(frame.minX),
            "y": Double(primary.frame.maxY - frame.maxY),
            "width": Double(frame.width),
            "height": Double(frame.height),
        ]
        result(bounds)
    }

    public func setIcon(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let base64Icon = args["base64Icon"] as? String,
              let isTemplate = args["isTemplate"] as? Bool,
              let iconPosition = TrayIcon.imagePosition(args["iconPosition"]),
              let iconSize = args["iconSize"] as? Int, iconSize > 0, iconSize <= 1024 else {
            result(Self.invalidArgument("Invalid tray icon arguments."))
            return
        }
        guard let imageData = Data(base64Encoded: base64Icon, options: .ignoreUnknownCharacters),
              let image = NSImage(data: imageData), image.isValid else {
            result(FlutterError(code: "tray_icon_load_failed",
                                message: "The tray icon could not be loaded.", details: nil))
            return
        }
        image.size = NSSize(width: iconSize, height: iconSize)
        image.isTemplate = isTemplate

        let icon = trayIcon ?? makeTrayIcon()
        icon.setImage(image, position: iconPosition, badge: badge)
        result(true)
    }

    public func setIconBadge(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let value = args["badge"] as? String,
              let requested = TrayBadge(rawValue: value) else {
            result(Self.invalidArgument("Unknown tray badge."))
            return
        }
        // Without an icon the badge is only recorded until the next setIcon.
        badge = requested
        trayIcon?.setBadge(requested)
        result(true)
    }

    public func setIconPosition(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let iconPosition = TrayIcon.imagePosition(args["iconPosition"]) else {
            result(Self.invalidArgument("Invalid tray icon position."))
            return
        }
        trayIcon?.setImagePosition(iconPosition)
        result(true)
    }

    public func setToolTip(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let toolTip = args["toolTip"] as? String else {
            result(Self.invalidArgument("Invalid tray tooltip."))
            return
        }
        trayIcon?.setToolTip(toolTip)
        result(true)
    }

    public func setTitle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let title = args["title"] as? String else {
            result(Self.invalidArgument("Invalid tray title."))
            return
        }
        trayIcon?.setTitle(title)
        result(true)
    }

    public func setContextMenu(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        guard let args = call.arguments as? [String: Any],
              let items = TrayMenuItemSpec.parseMenu(args["menu"]) else {
            result(Self.invalidArgument("Invalid tray menu."))
            return
        }
        if let menu = trayMenu {
            menu.update(items)
        } else {
            let menu = TrayMenu(items)
            menu.onMenuItemClick = { [weak self] (menuItem: NSMenuItem) in
                let arguments: [String: Any] = ["id": menuItem.tag]
                self?.channel?.invokeMethod(kEventOnTrayMenuItemClick, arguments: arguments)
            }
            trayMenu = menu
        }
        if let icon = trayIcon, icon.statusItem.menu !== trayMenu {
            icon.statusItem.menu = trayMenu
        }
        result(true)
    }

    public func popUpContextMenu(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        // The menu runs its own tracking loop: answer first.
        result(true)
        guard trayMenu != nil, let button = trayIcon?.statusItem.button else { return }
        DispatchQueue.main.async {
            button.performClick(nil)
        }
    }
}
