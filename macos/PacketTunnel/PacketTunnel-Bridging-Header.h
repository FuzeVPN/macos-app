// SPDX-License-Identifier: MPL-2.0
// Objective-C and C interfaces visible to the Swift sources of the packet
// tunnel system extension.

#ifndef FUZEVPN_PACKET_TUNNEL_BRIDGING_HEADER_H
#define FUZEVPN_PACKET_TUNNEL_BRIDGING_HEADER_H

// Go engine (macos/engine): WireGuard, AmneziaWG, Stealth relay, probes.
// The committed header matches the //export functions of the engine; the
// build copies it next to libfuzeengine.a.
#include "fuzeengine.h"

// utun descriptor discovery and socket helpers.
#include "Core/FZTunnelSupport.h"

#if FUZE_WITH_OPENVPN
// OpenVPN 3 Core bridge (Objective-C++ implementation).
#import "OpenVPN/FZOpenVPNClient.h"
#endif

#endif
