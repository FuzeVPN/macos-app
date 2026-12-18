// SPDX-License-Identifier: MPL-2.0
//
// "Open FuzeVPN at login" through the main-application login item
// (ServiceManagement, macOS 13). The system state is the only source of
// truth, as the Windows Run value is: nothing is cached here.

import Foundation
import ServiceManagement

enum LaunchAtLogin {
    /// Only an enabled item counts; `.requiresApproval` (turned off in System
    /// Settings > General > Login Items), `.notRegistered` and `.notFound`
    /// mean the app will not open at login.
    static var isEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    /// true when the requested state is now in effect.
    static func set(_ enabled: Bool) -> Bool {
        let service = SMAppService.mainApp
        if enabled {
            if service.status == .enabled { return true }
            do {
                try service.register()
            } catch {
                if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
                return false
            }
            if service.status == .requiresApproval {
                // The user disabled FuzeVPN in Login Items: only they can
                // allow it again, in the pane opened here.
                SMAppService.openSystemSettingsLoginItems()
                return false
            }
            return service.status == .enabled
        }
        switch service.status {
        case .notRegistered, .notFound:
            return true
        default:
            do {
                try service.unregister()
            } catch {
                return false
            }
            return service.status != .enabled
        }
    }
}
