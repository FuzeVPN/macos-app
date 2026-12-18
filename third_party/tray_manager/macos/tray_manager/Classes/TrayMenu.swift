//
//  TrayMenu.swift
//  tray_manager
//
//  Created by Lijy91 on 2022/5/8.
//
//  FuzeVPN: the menu sent by Dart is validated before anything is built,
//  and an existing menu is updated in place.
//

import AppKit

/// One item of the menu sent by Dart (`Menu.toJson()`).
struct TrayMenuItemSpec {
    let id: Int
    let type: String
    let label: String
    let toolTip: String
    let checked: Bool?
    let disabled: Bool
    let submenu: [TrayMenuItemSpec]?

    private static let maximumDepth = 8

    /// The items of `{"items": [...]}`, or nil when the value is not such a
    /// menu: every item needs an integer `id` and a string `type`, and a
    /// `submenu`, when present, must be a menu too.
    static func parseMenu(_ value: Any?) -> [TrayMenuItemSpec]? {
        parseMenu(value, depth: 0)
    }

    private static func parseMenu(_ value: Any?, depth: Int) -> [TrayMenuItemSpec]? {
        guard depth < maximumDepth, let menu = value as? [String: Any],
              let items = menu["items"] as? [Any] else { return nil }
        var specs: [TrayMenuItemSpec] = []
        specs.reserveCapacity(items.count)
        for item in items {
            guard let fields = item as? [String: Any],
                  let id = fields["id"] as? Int,
                  let type = fields["type"] as? String else { return nil }
            var submenu: [TrayMenuItemSpec]?
            if let value = fields["submenu"], !(value is NSNull) {
                guard let parsed = parseMenu(value, depth: depth + 1) else { return nil }
                submenu = parsed
            }
            specs.append(TrayMenuItemSpec(
                id: id,
                type: type,
                label: fields["label"] as? String ?? "",
                toolTip: fields["toolTip"] as? String ?? "",
                checked: fields["checked"] as? Bool,
                disabled: fields["disabled"] as? Bool ?? true,
                submenu: submenu))
        }
        return specs
    }
}

public class TrayMenu: NSMenu, NSMenuDelegate {
    public var onMenuItemClick: ((NSMenuItem) -> Void)?

    public override init(title: String) {
        super.init(title: title)
    }

    required init(coder: NSCoder) {
        super.init(coder: coder)
    }

    init(_ items: [TrayMenuItemSpec]) {
        super.init(title: "")
        autoenablesItems = false
        update(items)
        self.delegate = self
    }

    /// Replaces every item. Done in place, so a menu that is open shows the
    /// new items at once and a click always names an item of the menu Dart
    /// sent last (item ids change with every Dart menu).
    func update(_ items: [TrayMenuItemSpec]) {
        removeAllItems()
        for spec in items {
            addItem(makeItem(spec))
        }
    }

    private func makeItem(_ spec: TrayMenuItemSpec) -> NSMenuItem {
        if spec.type == "separator" {
            let separator = NSMenuItem.separator()
            separator.tag = spec.id
            return separator
        }
        let menuItem = NSMenuItem()
        menuItem.tag = spec.id
        menuItem.title = spec.label
        menuItem.toolTip = spec.toolTip.isEmpty ? nil : spec.toolTip
        menuItem.isEnabled = !spec.disabled
        menuItem.action = spec.disabled ? nil : #selector(statusItemMenuButtonClicked)
        menuItem.target = self
        switch spec.type {
        case "submenu":
            if let items = spec.submenu {
                // Items of submenus report to this menu too.
                let submenu = NSMenu(title: spec.label)
                submenu.autoenablesItems = false
                for item in items {
                    submenu.addItem(makeItem(item))
                }
                menuItem.submenu = submenu
            }
        case "checkbox":
            if let checked = spec.checked {
                menuItem.state = checked ? .on : .off
            } else {
                menuItem.state = .mixed
            }
        default:
            break
        }
        return menuItem
    }

    @objc func statusItemMenuButtonClicked(_ sender: Any?) {
        guard let menuItem = sender as? NSMenuItem else { return }
        onMenuItemClick?(menuItem)
    }

    // NSMenuDelegate

    public func menuDidClose(_ menu: NSMenu) {

    }
}
