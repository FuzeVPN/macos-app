// SPDX-License-Identifier: MPL-2.0

#include "FZTunnelSupport.h"

#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>
#include <net/if.h>
#include <net/if_utun.h>

#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif

int32_t fz_find_utun_fd(void) {
    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    strlcpy(info.ctl_name, "com.apple.net.utun_control", sizeof(info.ctl_name));
    for (int32_t fd = 0; fd <= 1024; fd++) {
        struct sockaddr_ctl address;
        socklen_t length = sizeof(address);
        memset(&address, 0, sizeof(address));
        if (getpeername(fd, (struct sockaddr *)&address, &length) != 0 ||
            address.sc_family != AF_SYSTEM) {
            continue;
        }
        if (info.ctl_id == 0 && ioctl(fd, CTLIOCGINFO, &info) != 0) {
            continue;
        }
        if (address.sc_id == info.ctl_id) {
            return fd;
        }
    }
    return -1;
}

int32_t fz_utun_name(int32_t fd, char *name, uint32_t capacity) {
    if (fd < 0 || name == NULL || capacity < 16) {
        return -1;
    }
    socklen_t length = (socklen_t)capacity;
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) != 0) {
        return -1;
    }
    name[capacity - 1] = '\0';
    return 0;
}

int32_t fz_interface_mtu(uint32_t index) {
    struct ifreq request;
    memset(&request, 0, sizeof(request));
    if (index == 0 || if_indextoname(index, request.ifr_name) == NULL) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    int result = ioctl(fd, SIOCGIFMTU, &request);
    close(fd);
    return result == 0 && request.ifr_mtu > 0 ? request.ifr_mtu : -1;
}
