# SPDX-License-Identifier: MPL-2.0
#
# OpenVPN 3 Core dependencies of the packet tunnel system extension, Apple
# silicon slice: static release libraries for macOS 13, linked into the
# extension (tools/build-openvpn-deps.sh lipos them with the Intel slice).
# Symbols stay hidden: nothing of OpenSSL, LZ4 or fmt is exported by the
# extension binary.

set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_BUILD_TYPE release)

set(VCPKG_CMAKE_SYSTEM_NAME Darwin)
set(VCPKG_OSX_ARCHITECTURES arm64)
set(VCPKG_OSX_DEPLOYMENT_TARGET 13.0)

set(VCPKG_C_FLAGS "-fvisibility=hidden")
set(VCPKG_CXX_FLAGS "-fvisibility=hidden -fvisibility-inlines-hidden")
