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

    enum Outcome {
        /// The requested state is in effect.
        case applied
        /// Registered, but the user turned FuzeVPN off in Login Items: only
        /// they can allow it again, in the pane opened by `set`.
        case approvalRequired
        case failed
    }

    static func set(_ enabled: Bool) -> Outcome {
        let service = SMAppService.mainApp
        if enabled {
            if service.status == .enabled { return .applied }
            // The status after the call decides: `register` throws as well
            // when only the approval is missing.
            try? service.register()
            switch service.status {
            case .enabled:
                return .applied
            case .requiresApproval:
                SMAppService.openSystemSettingsLoginItems()
                return .approvalRequired
            default:
                return .failed
            }
        }
        switch service.status {
        case .notRegistered, .notFound:
            return .applied
        default:
            do {
                try service.unregister()
            } catch {
                return .failed
            }
            return service.status == .enabled ? .failed : .applied
        }
    }
}
