# FuzeVPN macOS — third-party notices

Keep this file and the complete `Licenses` folder of the DMG with every macOS
distribution, together with Flutter's
`FuzeVPN.app/Contents/Frameworks/App.framework/Resources/flutter_assets/NOTICES.Z`.
Individual source files retain their own copyright and license notices.

The public source repository applies MPL-2.0 to FuzeVPN-authored material only.
Third-party material retains its original licence; see `LICENSING.md` for the
source-repository scope and trademark policy.

The network extension (`com.fuzevpn.app.tunnel.systemextension`) links every
engine statically: no third-party dynamic library, driver or kernel extension
is installed.

| Component | Version/source | License and notice shipped |
|---|---|---|
| amneziawg-go | `github.com/amnezia-vpn/amneziawg-go/v3` `v3.1.20261116`, built with Go 1.27.5 for arm64 and amd64 into `libfuzeengine.a`; carries WireGuard and AmneziaWG | MIT, with the Go and linked module notices in `Licenses/fuzeengine/` |
| Xray-core | v26.11.9 (`676eaf66f8f0`) with macOS client changes, linked into `libfuzeengine.a` for Stealth mode; forked from V2Ray (v2fly/v2ray-core) and carrying code copied from Hysteria and quic-go, and Hysteria's port of Google's QUICHE | MPL-2.0, with the notices of V2Ray, Hysteria and quic-go (MIT) and QUICHE (BSD-3-Clause), and the linked module notices, in `Licenses/fuzeengine/` |
| Go runtime and standard library | Go 1.27.5 | BSD-3-Clause, with the notices of code that it adapts (from Inferno (MIT), FreeBSD's msun and Sun's fdlibm (Sun Microsystems), the Cephes Math Library, fiat-crypto, curve25519-dalek, Thomas Pornin's ecGFp5, BoringSSL, Rust's pdqsort, cockroachdb/swiss and Abseil, and a Stack Overflow answer under CC BY-SA 3.0) and the Unicode License v3 of its Unicode tables, `Licenses/fuzeengine/` |
| Go modules | exact versions in `macos/engine/go.mod` and `go.sum` (golang.org/x/net, x/sys, x/crypto, utls, REALITY, quic-go, gRPC, protobuf and their dependencies) | Their respective licences, `Licenses/fuzeengine/`, including the licence files kept in subdirectories, the copyright notices of linked source files and the licences of code adapted from other projects (see "Notices in Go source files" below) |
| github.com/juju/ratelimit | v1.0.2, linked into `libfuzeengine.a` through REALITY (Stealth mode), unmodified | LGPL-3.0 with a static-linking exception; see "GNU LGPL library" below |
| Engine tunnel code adapted from amneziawg-windows | `macos/engine/tunnel.go` and `stats.go`, linked into `libfuzeengine.a` | MIT, Copyright (C) 2019-2021 WireGuard LLC; the MIT terms are those of amneziawg-go in `Licenses/fuzeengine/` |
| OpenVPN 3 Core | 566cd3a5e9edaa835911468dc1e6c4cae2af143e (master merge of the signed release/3.11.8), FuzeVPN changes and one security fix of release/3.11.9 in `fuzevpn-patches/`, local build source | MPL-2.0 option, `Licenses/OpenVPN3-LICENSE.md` and `Licenses/OpenVPN3-MPL-2.0.txt` |
| OpenSSL | 3.5.10, static, `no-autoload-config` | Apache-2.0, `Licenses/openssl-copyright.txt` |
| Asio | 1.36.0 | Boost-1.0, `Licenses/asio-copyright.txt` |
| fmt | 12.2.0#1 | MIT, `Licenses/fmt-copyright.txt` |
| LZ4 | 1.10.0 | BSD-2-Clause library, `Licenses/lz4-copyright.txt` |
| xxHash | 0.8.3 | BSD-2-Clause library, `Licenses/xxhash-copyright.txt` |
| tray_manager | 0.5.3 with FuzeVPN macOS and Windows fixes | MIT, `Licenses/tray_manager-LICENSE.txt` and `Licenses/tray_manager-FUZEVPN-PATCHES.md` |
| Flutter, Dart and Flutter packages | exact versions in the build lockfiles | `NOTICES.Z` inside the application |
| Flutter-derived macOS templates | pinned Flutter source | BSD-3-Clause, `Licenses/Flutter-BSD-3-Clause.txt` |
| Archivo font | bundled variable font | SIL OFL-1.1, `Licenses/Archivo-OFL.txt` |
| Country flag images | Flagpedia 160-pixel PNG set, https://flagcdn.com/w160.zip, downloaded 2026-11-12; 250 unmodified files | Public domain as stated by Flagpedia, attribution not required; see "Country flag images" below |

Apple system frameworks (NetworkExtension, SystemExtensions, Security,
CryptoKit and others) are part of macOS and are not redistributed.

## Xray-core source availability

The [upstream Xray-core source](https://github.com/XTLS/Xray-core/tree/676eaf66f8f0)
and the local changes are available under MPL-2.0. In the
[FuzeVPN macOS source repository](https://github.com/FuzeVPN/macos-app),
select the tag matching the application version (`v<version>`). The module
version and checksums are in `macos/engine/go.mod` and `go.sum`.
`tools/build-engine.sh` applies `macos/engine/xray-macos.patch` to the upstream
source in a staging copy and verifies the patched files. The patch increases
the UDP queue capacity, closes failed REALITY handshakes without sending
follow-up web requests, ignores environment overrides for `xray.*` settings
and scopes the SplitHTTP dialer cache to each outbound, so that the long-lived
network extension can release it when Stealth stops.

## Notices in Go source files

Some linked Go files carry copyright notices that neither the Go licence nor
the licence files of their module name, and Go and some modules adapt code
from other projects. `Licenses/fuzeengine/fuzeengine-NOTICES.txt` reproduces
these notices under "Notices in source files", and the licences of the
adapted code under "Code adapted from other projects":

- The Go standard library: `runtime/memmove_amd64.s`, derived from Inferno,
  Copyright 1994-1999 Lucent Technologies Inc. and 2000-2007 Vita Nuova
  Holdings Limited, MIT; `math`, from FreeBSD's msun and Sun's fdlibm
  (Copyright 1993 and 2004 Sun Microsystems, Inc.) and from the Cephes Math
  Library (Copyright Stephen L. Moshier); `crypto/internal/fips140`, generated
  by fiat-crypto (Copyright 2015-2020 the fiat-crypto Authors, BSD-1-Clause).
  Each comment carries its licence. `crypto/internal/fips140/edwards25519`
  adapts code from curve25519-dalek (Copyright (c) 2016-2018 Isis Agora
  Lovecruft, Henry de Valence, BSD-3-Clause), and
  `crypto/internal/fips140/nistec/p224_sqrt.go` from ecGFp5 (Copyright (c)
  2022 Thomas Pornin, MIT). `crypto/internal/fips140/bigmod` ports a BoringSSL
  function (Copyright (c) 2018 Google Inc., ISC) with comments from a
  fiat-crypto pull request (MIT); `internal/runtime/maps` is adapted from
  cockroachdb/swiss (The Cockroach Authors), with comments from Abseil (The
  Abseil Authors), both Apache-2.0; the pdqsort of `sort` and `slices`
  translates Stjepan Glavina's Rust pdqsort (The Rust Project Developers,
  MIT); and `compress/flate/token.go` follows a Stack Overflow answer by Louis
  Geoffroy (CC BY-SA 3.0). The vendored `golang.org/x/text` ports the Unicode
  Bidi reference implementation; its tables, those of the vendored
  `golang.org/x/net/idna` and those of `unicode` are generated from Unicode
  data (Unicode License v3).
- `github.com/apernet/quic-go`: `internal/utils/tree/tree.go`, adapted from
  go-tree, Copyright (c) 2017 Ross Oreto, MIT (the comment carries the
  licence); `internal/congestion`, based on Chromium's QUIC congestion
  control (The Chromium Authors, BSD-3-Clause); and
  `internal/protocol/packet_number.go`, taken from the pseudocode of RFC 9000,
  Appendix A, which the RFC licenses as Code Components (IETF Trust,
  BSD-3-Clause).
- `github.com/klauspost/compress` `fse/`, `huff0/` and `zstd/`: based on
  Finite State Entropy, Copyright (c) 2013 Yann Collet, BSD-2-Clause, and on
  Zstandard, whose BSD-3-Clause licence is printed too.
- `github.com/molecule-man/go-brrr`: a port of the Brotli reference
  implementation, Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors,
  MIT; `internal/encoder/log2.go` is ported from Arm Optimized Routines,
  Copyright (c) 2018-2025 Arm Limited, used under the MIT option of MIT OR
  Apache-2.0 WITH LLVM-exception.
- `github.com/pires/go-proxyproto`: `protocol.go` keeps code from
  armon/go-proxyproto, Copyright (c) 2014 Armon Dadgar, MIT.
- `github.com/refraction-networking/utls`: files by Google Inc., Psiphon Inc.
  and the uTLS Authors, under the uTLS BSD-3-Clause licence, and
  `internal/quicvarint` from quic-go, MIT.
- `github.com/xtls/xray-core`: a fork of V2Ray (v2fly/v2ray-core 9a03cc5,
  Copyright (c) 2015-2020 V2Fly Community, MIT); its Hysteria transport and
  protocol, copied from Hysteria (Copyright 2023 Toby, MIT), whose BBR
  congestion control is a port of Google's QUICHE (Copyright 2015 The
  Chromium Authors, BSD-3-Clause) and reuses code from quic-go (MIT); and the
  notice of Xray-core in its embedded browser dialer page, MPL-2.0.
- `golang.org/x/crypto/x509roots/fallback`: its embedded root certificates
  come from Mozilla's NSS trust store (`certdata.txt`, MPL-2.0); the notices
  say where the data and its source are.
- `golang.org/x/text`: the Unicode Bidi port and the tables generated from
  Unicode data; `golang.org/x/net`: the `idna` tables generated from Unicode
  data; both under the Unicode License v3.

`tools/build-engine.sh` stops when a linked file names a copyright holder
that neither the Go licence nor a licence file of its module names and that
`tools/engine-notices/review.json` does not list for that module and file. It
also stops when a linked comment, raw string or embedded file has a line that
says it adapts code and, within three lines of that line in the same comment
or text, a link to another project, or when a linked module embeds a file
that is not text, until that file is reviewed and recorded there. Adaptations
stated further from their link, in another comment, or without a link, are
found by reading the comments of Go and of each module when they are updated.

## GNU LGPL library

The network extension's Go engine (`libfuzeengine.a`) uses the library
`github.com/juju/ratelimit` v1.0.2, Copyright (C) 2015 Canonical Ltd. The
library and its use are covered by the GNU Lesser General Public License
version 3, with the static-linking exception stated in the library's licence
file, which waives sections 4d and 4e of that licence. A copy of the GNU LGPL
with the exception is in `Licenses/fuzeengine/fuzeengine-NOTICES.txt`, and a
copy of the GNU General Public License version 3 is in
`Licenses/fuzeengine/GPL-3.0.txt`. FuzeVPN does not modify the library; its
source is published at https://github.com/juju/ratelimit/tree/v1.0.2.

## OpenVPN 3 source availability

This distribution uses the Mozilla Public License 2.0 option for OpenVPN 3.
The **actual local Core source used to compile this release**, including its
license notices, modifications and build recipes, is supplied at no additional
charge in `Licenses/OpenVPN3-corresponding-source.zip` in the DMG, beside this
notice. MPL-covered source remains available under MPL-2.0; the executable
distribution does not limit the rights granted by that license.

The upstream reference is [OpenVPN/openvpn3 at the pinned revision](https://github.com/OpenVPN/openvpn3/tree/566cd3a5e9edaa835911468dc1e6c4cae2af143e).
The FuzeVPN changes to that revision, and the upstream security fix added to it,
are the patch series in `fuzevpn-patches/`, listed in
`fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md`.
`Licenses/OpenVPN3-version.txt` records the pinned revision and how the
macOS build produced the native dependencies: the vcpkg revision and its
vcpkg tool (built from source for every signed build), the
`arm64-osx-fuzevpn` and `x64-osx-fuzevpn` triplets, the Xcode 16.4 compiler of
releases and the five ports built. The archive
contains source rather than the compiled dependencies. Their individual
license texts are included separately above. Components used only by the build
may be listed conservatively even if their code is not linked into the
executable.

The Core source archive also includes `FUZEVPN-LICENSING-CLARIFICATION.md`, which
records the upstream maintainers' clarification of four inherited GPLv3 header
notices missed during relicensing. Upstream fixed those four headers in commit
e54eb6688d68cd32d0d9f644434db82c789f9fb1 (shipped in 3.11.8), and they are
vendored unchanged. The earlier downstream correction, the original notices and
its patch provenance remain as historical evidence in
`fuzevpn-license-provenance/`. See
[OpenVPN/openvpn3 issue 445](https://github.com/OpenVPN/openvpn3/issues/445).

## Country flag images

The 250 country flags in `flutter_assets/assets/flags` are the unmodified
160-pixel-wide PNG files published by Flagpedia in
https://flagcdn.com/w160.zip, downloaded on 2026-11-12 (archive SHA-256
`37b432035a82b551f83ca8b614d3bc19b68917213d552aa95728a2da39f0f850`). Flagpedia
states that its flag images are in the public domain, free for commercial use,
and that attribution is not required; they are based on Wikimedia Commons
vector files. The source repository records the archive and per-file digests
in `third_party/flags/`.
