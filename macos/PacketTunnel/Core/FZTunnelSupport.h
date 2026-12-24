// SPDX-License-Identifier: MPL-2.0
// Small C helpers used by the Swift sources of the extension.

#ifndef FUZEVPN_FZ_TUNNEL_SUPPORT_H
#define FUZEVPN_FZ_TUNNEL_SUPPORT_H

#include <stdint.h>

/// Returns the descriptor of the utun control socket created for this
/// provider (scan of the process descriptors for com.apple.net.utun_control,
/// as WireGuardKit does), or -1.
int32_t fz_find_utun_fd(void);

/// Writes the interface name of a utun descriptor ("utunN") into `name`
/// (at least 16 bytes). Returns 0 on success, -1 otherwise.
int32_t fz_utun_name(int32_t fd, char *name, uint32_t capacity);

/// Returns the MTU of the network interface `index`, or -1.
int32_t fz_interface_mtu(uint32_t index);

#endif
