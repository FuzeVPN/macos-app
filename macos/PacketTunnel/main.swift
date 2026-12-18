// SPDX-License-Identifier: MPL-2.0
//
// Entry point of the FuzeVPN packet tunnel system extension. The system
// instantiates `FuzeTunnel.PacketTunnelProvider` (Info.plist
// NEProviderClasses) once the extension runs in system extension mode.

import Foundation
import NetworkExtension

// The Go c-archive owns sockets on its own threads; a peer reset on a socket
// written from a non-Go thread must never terminate the whole extension.
signal(SIGPIPE, SIG_IGN)

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
