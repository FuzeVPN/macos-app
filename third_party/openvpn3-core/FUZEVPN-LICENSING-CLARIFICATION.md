# Upstream OpenVPN 3 licensing clarification

FuzeVPN selects the MPL-2.0 option in the upstream repository's LICENSE.md
(`MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception`).

## Current state (base `566cd3a5e9edaa835911468dc1e6c4cae2af143e`)

The vendored source is now rebased on OpenVPN 3 master commit
`566cd3a5e9edaa835911468dc1e6c4cae2af143e`, which merges the signed release
tag `release/3.11.8`. That base contains the upstream commit
`e54eb6688d68cd32d0d9f644434db82c789f9fb1` ("Fix licensing headers in various
files", Github: OpenVPN/openvpn3#445), published by maintainer Frank
Lichtenheld and shipped in 3.11.8. It replaces the stale GPLv3 notices of the
four headers listed below with the canonical SPDX expression.

FuzeVPN therefore no longer modifies these headers: they are vendored exactly
as published upstream (the copyright lines are upstream's own, for example
`Copyright (C) 2017- OpenVPN Technologies, Inc.`). `fuzevpn-patches/verify.ps1`
checks that the tree equals the upstream base plus the FuzeVPN patch series,
which contains no licensing change to OpenVPN-owned files, and that no source
keeps the GPLv3 notice. `fuzevpn-license-provenance/provenance.json` records
the upstream commit and the current file hashes.

FuzeVPN-authored files added to this tree (the 13 headers under `openvpn/win/`
created by `fuzevpn-patches/0001-*.patch`) carry the same SPDX expression and a
line identifying them as FuzeVPN additions; see
`fuzevpn-patches/FUZEVPN-LOCAL-CHANGES.md`. This note does not relicense
third-party code or change FuzeVPN's root license.

## History (base `28469efe3ae770268b2b5c6aa607ed1489e101f0`, until 1.3.1)

Four OpenVPN-owned headers kept old GPLv3 notices that were missed during the
repository's relicensing:

- `openvpn/crypto/tls_crypt_v2.hpp`
- `openvpn/mbedtls/util/pem.hpp`
- `openvpn/openssl/util/pem.hpp`
- `openvpn/asio/asioresolverres.hpp`

On 8 October 2026, OpenVPN maintainer Frank Lichtenheld identified the missed
license-header update; Arne Schwabe confirmed that analysis. On 16 October the
maintainer confirmed that the pending correction covered all four headers:

- https://github.com/OpenVPN/openvpn3/issues/445#issuecomment-6059978285
- https://github.com/OpenVPN/openvpn3/issues/445#issuecomment-6062270333
- https://github.com/OpenVPN/openvpn3/issues/445#issuecomment-6211547173

As no public upstream commit was available when checked on 19 October 2026,
FuzeVPN corrected only these four downstream license metadata headers to the
canonical expression, preserving the author and copyright lines and all
software behavior. The upstream commit above has since superseded that
correction. `fuzevpn-license-provenance/` keeps the downstream patch
(`downstream-header-metadata.patch`), the original notices
(`original-header-notices-2026-10-19.zip`) and their hashes as historical
evidence for releases built from the previous base.

This clarification accompanies the actual local Core source in
`licenses/OpenVPN3-corresponding-source.zip` in newly built distributions.
