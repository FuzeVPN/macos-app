# Licensing

## FuzeVPN source

The [Mozilla Public License 2.0](LICENSE) applies to the source code,
documentation, tests and build definitions authored for FuzeVPN, except for
the material listed below. FuzeVPN-authored source files may carry
`SPDX-License-Identifier: MPL-2.0`. Generated translation catalogs, the
generated Xcode project and the generated native catalogs are covered by the
same licence even when their generator does not emit a per-file header.

MPL-covered files and changes to them must remain available under MPL-2.0 when
distributed. Files containing third-party code keep their original notices and
licence requirements. This repository's root licence does not replace them.
Read the [full licence](LICENSE) and the
[Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) for details.

## Third-party exceptions

| Material | Licence / location |
| --- | --- |
| OpenVPN 3 Core | The MPL-2.0 option is selected for FuzeVPN. Keep `third_party/openvpn3-core/LICENSE.md`, `LICENSES/` and source notices. The upstream alternative AGPL option is not the option selected by this distribution. |
| amneziawg-go and the Go modules linked into the network extension engine | MIT for amneziawg-go; each module keeps its own licence (BSD, MIT, Apache-2.0, MPL-2.0, and LGPL-3.0 with a static-linking exception for `github.com/juju/ratelimit`, linked through REALITY). `macos/engine/go.mod` and `go.sum` identify the modules; the binary distribution supplies their notices in `Licenses/fuzeengine/`, with the licences of code and data that they adapt (such as the Unicode License v3 of the `golang.org/x/text` and `golang.org/x/net` tables and the MPL-2.0 of Mozilla's NSS root certificates), together with the GNU GPL version 3 text (`licenses/GPL-3.0.txt`) that the LGPL supplements. |
| Code adapted from amneziawg-windows in `macos/engine/tunnel.go` and `macos/engine/stats.go` | MIT, Copyright (C) 2019-2021 WireGuard LLC, for the adapted parts; these files are `MPL-2.0 AND MIT` and carry the MIT notice in their headers |
| Go runtime and standard library | BSD-3-Clause, linked into `libfuzeengine.a`, with the notices of code that it adapts (Inferno, FreeBSD's msun and Sun's fdlibm, the Cephes Math Library, fiat-crypto, curve25519-dalek, ecGFp5, BoringSSL, Rust's pdqsort, cockroachdb/swiss and Abseil, and a Stack Overflow answer under CC BY-SA 3.0) and the Unicode License v3 of its Unicode data; notices supplied in `Licenses/fuzeengine/` |
| Xray-core and the macOS Stealth transport changes | MPL-2.0. The [module pin](macos/engine/go.mod) and [local patch](macos/engine/xray-macos.patch) identify the source linked into the network extension. Xray-core is a fork of V2Ray and carries code copied from Hysteria and quic-go, all MIT, and Hysteria's port of Google's QUICHE, BSD-3-Clause; their notices are supplied in `Licenses/fuzeengine/`. |
| OpenSSL | Apache-2.0, statically linked into the network extension; `Licenses/openssl-copyright.txt` in the binary distribution |
| Asio, fmt, LZ4 and xxHash | Boost Software License 1.0, MIT, BSD-2-Clause and BSD-2-Clause; copied into `Licenses/` in the binary distribution |
| tray_manager, including its vendored macOS and Windows fixes | MIT; `third_party/tray_manager/LICENSE` and `FUZEVPN-PATCHES.md` |
| Archivo font | SIL Open Font License 1.1; `assets/fonts/Archivo-OFL.txt` |
| Country flag images | Public domain as stated by Flagpedia, attribution not required; `assets/flags/`, provenance in `third_party/flags/NOTICE.md` |
| Flutter-derived macOS templates | BSD-3-Clause; `licenses/Flutter-BSD-3-Clause.txt` |
| Flutter, Dart and packages resolved by `pubspec.lock` | Their respective licences; Flutter generates the runtime `NOTICES.Z` |

Four inherited OpenVPN-owned headers had old GPLv3 notices that the upstream
maintainers confirmed were missed during relicensing. Their clarification and
the exact affected files are recorded in
`third_party/openvpn3-core/FUZEVPN-LICENSING-CLARIFICATION.md`, included with the
corresponding Core source. Upstream fixed those four headers to the canonical
dual-license expression in commit e54eb6688d68cd32d0d9f644434db82c789f9fb1
(shipped in 3.11.8); the vendored Core (base
566cd3a5e9edaa835911468dc1e6c4cae2af143e) carries them unchanged. FuzeVPN's
earlier downstream correction, the original notices and its patch provenance
remain archived as historical evidence in
`third_party/openvpn3-core/fuzevpn-license-provenance/`. FuzeVPN's own changes
to the Core are listed in
`third_party/openvpn3-core/fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md`.

The Flutter-derived template exception includes the template-derived parts
of the macOS runner (`macos/Flutter/Flutter-*.xcconfig`,
`macos/Runner/Configs/{Debug,Release,Warnings}.xcconfig`,
`macos/Runner/Base.lproj/MainMenu.xib`, `macos/Runner.xcworkspace`, the
shared `Runner` scheme and the object identifiers of the template targets
kept by `tools/xcode/generate_project.py`) and the Flutter-generated plugin
registration file `macos/Flutter/GeneratedPluginRegistrant.swift`. Preserve
the BSD attribution when redistributing those files. FuzeVPN's root licence
does not remove the upstream BSD grant.

## Binary releases and corresponding source

Each DMG carries a `Licenses` folder next to the application with
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), this file, the MPL-2.0
text, the third-party licences and notices listed above, and
`OpenVPN3-corresponding-source.zip`, the actual local OpenVPN 3 Core source
used to build the release. Flutter's `NOTICES.Z` stays inside the
application. Keep the `Licenses` folder with any redistribution of the
application. `tools/build-macos.sh` refuses to package a Developer ID build
when a third-party notice is missing.

The Go module sources are identified exactly by `macos/engine/go.mod` and
`go.sum` in the tagged source of each release, and the Xray-core changes by
`macos/engine/xray-macos.patch`.

## Source tags of published releases

The macOS client starts with version 1.4.7. Every published macOS version,
whether distributed through GitHub releases or any other channel, receives an
annotated tag `v<version>` on the exact commit it was built from. The tag is
pushed before the release assets are published, and published tags are never
moved or deleted. [Building signed releases](docs/releasing.md) includes this
step. If you need the FuzeVPN-authored source of a release and cannot find
its tag, ask through the contact listed in [SECURITY.md](SECURITY.md).

## Names and artwork

The FuzeVPN name, logos and branding assets are reserved to FuzeVPN. They are
not granted under the source-code licence, and MPL-2.0 grants no trademark
rights. Modified builds must not imply that they are official FuzeVPN releases.
Use your own branding and your own bundle identifiers, Team ID and signing
identity when distributing a fork under a different identity.
