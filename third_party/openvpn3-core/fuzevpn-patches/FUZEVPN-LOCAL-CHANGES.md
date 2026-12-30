# FuzeVPN changes to the vendored OpenVPN 3 Core

This directory is the complete list of differences between
`third_party/openvpn3-core` and upstream OpenVPN 3. `verify.ps1` checks the
whole tree against that list. Anything not covered here is a defect.
Paths under `windows/` are in the FuzeVPN for Windows repository.

## Upstream base

| Item | Value |
| --- | --- |
| Repository | https://github.com/OpenVPN/openvpn3.git |
| Base commit | `566cd3a5e9edaa835911468dc1e6c4cae2af143e`, master, "Merge release/3.11.8 into master" (2026-11-25, Frank Lichtenheld) |
| Security release in the base | tag `release/3.11.8`, tag object `d49512b558c8c2624232ee798056db2852f3210b`, commit `4f3bdef73245d4ee9e8216c5d65baccc9568f6ef` |
| Tag signature | Good signature from subkey `9F29547C78504DBD031DD3788876DD803369EF14`, primary key `690DB606E838182FA8F9018C755A3AB945307622` (David Sommerseth, OpenVPN maintainer). Checked on 2026-12-05 with the key fetched from keys.openpgp.org. |
| Previous base | `28469efe3ae770268b2b5c6aa607ed1489e101f0`, master, "Support OpenSSL 4.0" (2026-08-05), up to FuzeVPN 1.3.1 |
| Machine-readable record | `upstream.json` |

### Why this base

The previous base is affected by CVE-2026-106017 / GHSA-rr4q-p38q-3hw2.
`SSLConfigAPI::load()` parsed `remote-cert-tls` and then cleared the result,
so the FuzeVPN profile's `remote-cert-tls server` checked nothing. Any
certificate issued by the trusted CA, including a client certificate without
an EKU, was accepted as the server's. The fix (upstream `32f53472`,
`96feb82c`, `83ad3b95`) shipped in 3.11.8.

The previous base was a master snapshot. It already had about 220 commits
that are not in the 3.11.x branch, including the Asio 1.36+/1.38 API updates,
OpenSSL 4.0 support and hardening of the tls-crypt(-v2) code. Moving back to
the `release/3.11.8` tree would have changed 333 Core files and dropped those
commits. The FuzeVPN integration (Asio 1.36 without the OpenVPN Asio patch
set) was never built against that older tree. The base is therefore the first
master commit that merges `release/3.11.8`. It is a descendant of the signed
tag, so it contains every 3.11.8 fix. `verify.ps1` checks that the base
contains the tag commit.

The move is not limited to the 3.11.8 fixes. Between the two bases there are
133 upstream commits (123 of them not in `release/3.11.8`), and 74 files under
`openvpn/` change. Most of the volume is server-only (`openvpn/server*`,
`oob_probe.hpp`, `serverprober.hpp`, the removed Apple backend), but 28 of the
changed files are compiled into the FuzeVPN client. The list below comes from
`cl /showIncludes` on `windows/runner/openvpn_core_module.cpp`:

| Client file | Change (lines +/-) | Upstream topic |
| --- | --- | --- |
| `openvpn/ssl/proto.hpp` | +781 / -345 | tls-crypt-v2 WKc pre-filter and unwrap hardening (size check of the initial reset, key dropped for foreign packets, client key derived in the session, WKc metadata judged only after authentication), standalone control-channel wrapping helpers, out-of-band control-message framing (`CONTROL_V2` / `CONTROL_WKC_V2`), app-control reset on a bad custom-control |
| `openvpn/crypto/tls_crypt_v2.hpp` | +197 / -17 | tls-crypt-v2 key generation, WKc metadata used as an SNI hint |
| `openvpn/openssl/ssl/sslctx.hpp` | +210 / -59 | specific reason for a cert verify failure, including a weak CA digest or key (83ad3b95, 3.11.8), SNI context selection refactoring |
| `openvpn/ssl/kuparse.hpp` | +96 / -28 | the CVE-2026-106017 fix: `remote-cert-tls` kept by `load()`, OpenVPN 2.x key usage rules |
| `openvpn/tun/tunio.hpp` | +62 / -13 | TunIO extended for server use |
| `openvpn/error/error.hpp`, `openvpn/error/excode.hpp`, `openvpn/client/clievent.hpp` | +81 / -5 | new error codes and the fatal events `SSL_CA_MD_TOO_WEAK`, `SSL_CA_KEY_TOO_SMALL` |
| `openvpn/tun/win/client/tunsetup.hpp` | +21 / -10 | IPv6 server bypass route (4ce6a6de, see the rebase notes) |
| `openvpn/addr/addrpair.hpp` | +26 / -1 | reject a prefix length that overflows |
| `openvpn/ssl/protostack.hpp`, `sslapi.hpp`, `sni_handler.hpp` | +35 / -1 | SNI hint plumbing (server side of the API) |
| `openvpn/openssl/util/error.hpp`, `openvpn/openssl/util/pem.hpp` | +15 / -14 | error helpers, licensing header (e54eb668) |
| `openvpn/buffer/buffer.hpp` | +8 / -4 | copy nothing into a buffer that allocated nothing |
| `openvpn/crypto/selftest.hpp`, `cryptochoose.hpp`, `ssl/sslchoose.hpp` | +1 / -51 | Apple backend removal |
| `openvpn/client/cliconnect.hpp`, `cliopt.hpp`, `cliopthelper.hpp`, `dco/dcocli.hpp`, `crypto/data_epoch.hpp`, `crypto/packet_id_data.hpp`, `common/format.hpp`, `common/jsonlib.hpp`, `common/number.hpp` | small | route emulation option fix, 4 future epoch keys instead of 16, include and compiler fixes |

The FuzeVPN profile uses tls-crypt-v2 over UDP, so `proto.hpp` and
`tls_crypt_v2.hpp` are on the connection path. These changes compile with the
FuzeVPN glue and the CVE regression test exercises the OpenSSL handshake, but
none of them has been exercised against a real server yet. Before release, run
an end-to-end connection (UDP, tls-crypt-v2, with DCO and with TAP) against a
staging server whose certificate carries key usage and the `serverAuth` EKU.

The alternative considered was to keep base `28469efe` and cherry-pick
`32f53472`, `96feb82c` and `83ad3b95`. It was rejected because the resulting
tree would match no upstream commit, and the tls-crypt-v2 hardening above
would be left out.

## Patch series

Apply the patches in order with `git am` or `git apply` on the base commit.
`FUZEVPN_ENABLE_OPENVPN3_CORE` is defined only by the FuzeVPN build
(`windows/runner/CMakeLists.txt`). Code under that guard does not affect
other builds of these headers.

| Patch | Files | Purpose |
| --- | --- | --- |
| 0001 | `openvpn/win/` (13 new headers): `activation_network_contract.hpp`, `adapter_dns_commands.hpp`, `bounded_process.hpp`, `command_context.hpp`, `dco_adapter_reuse.hpp`, `fuze_network_journal.hpp`, `network_command_cleanup.hpp`, `network_postcondition.hpp`, `nrpt_session.hpp`, `owned_route.hpp`, `owned_route_row.hpp`, `owned_route_state.hpp`, `unicast_address_configuration.hpp` | FuzeVPN-authored support code: a bounded and cancellable process runner, the per-session command context and diagnostics, the authenticated activation network contract and post-setup verification, routes owned by exact tuple, NRPT rules bound to the process creation time, refusal to reuse a DCO adapter that has foreign state, and a journal for reclaiming state after a crash. Each file carries the tree's SPDX expression and a FuzeVPN provenance line. |
| 0002 | `openvpn/common/action.hpp` | `ActionList::execute_failures()` returns the actions that threw or were skipped by a halt. `execute()` still works and returns the failed marks. `destruction_enabled()` was added. Explicit `size_t` sentinels. |
| 0003 | `openvpn/win/call.hpp` | `Win::call()` runs system32 tools through `RunBoundedProcess` (10 s deadline, cancellation, bounded output). It rejects NUL bytes, records classified diagnostics and throws `win_call_exit` on a non-zero exit code. Before this, it waited forever and ignored the exit code. |
| 0004 | `openvpn/tun/win/client/tunsetup.hpp`, `openvpn/tun/win/tunutil.hpp`, `openvpn/tun/win/dns.hpp`, `openvpn/tun/win/nrpt.hpp` | Windows setup and teardown fail closed. Failed add actions roll back before CONNECTED. On DCO, the activation contract is checked before applying PUSH_REPLY, and addresses, routes, adapter state and NRPT DNS are verified after it. Failed removals are queued for retry. Routes use owned route pairs. IPv6 exclude routes use the IPv6 default gateway. A reused DCO adapter is never wiped. DNS/NRPT failures raise errors. NRPT rules are per session and cannot hit another process. |
| 0005 | `openvpn/dco/ovpndcowincli.hpp` | `FUZEVPN_OPENVPN_DCO_DIAGNOSTIC(event)` hooks. They are a no-op unless the FuzeVPN runtime defines them. |
| 0006 | `vcpkg.json`, `vcpkg-configuration.json` (new) | Pins the vcpkg baseline `7e43e0768a5af180a9cf75d87d692dce1b9da34f` and every direct dependency through `overrides` (OpenSSL 3.5.10 LTS, Asio 1.36.0, fmt 12.2.0#1, gtest 1.18.0, jsoncpp 1.9.6, lz4 1.10.0, tap-windows6 9.21.2-0e30f5c#2, xxhash 0.8.3), and registers the overlay ports. The upstream dependency list is unchanged. |
| 0007 | `openvpn/tun/win/wfp.hpp`, `openvpn/win/command_context.hpp` | When the FuzeVPN worker requests split DNS, OpenVPN's IPv4 loopback DNS block excludes its dedicated resolver address. Other loopback DNS, non-loopback DNS and IPv6 filters keep their existing conditions. |
| 0008 | `openvpn/crypto/crypto_aead_epoch.hpp`, `openvpn/ssl/proto.hpp` | Upstream `1a3a49cfb81d40c6dc98c747d64722cb7324b5a9`, unchanged (see below): a data channel packet that fails the epoch decrypt is dropped. |

The three FuzeVPN-only hooks used by these headers are defined in
`windows/runner/openvpn_core_module.cpp`: `FUZEVPN_OPENVPN_DCO_DIAGNOSTIC`,
`FUZEVPN_OPENVPN_CONFIGURATION_DIAGNOSTIC` and
`FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE`. The last one (patch 0001,
`fuze_network_journal.hpp`) decides whether the owner of a journal entry is
gone with the NRPT owner probe (`windows/runner/openvpn_nrpt_owner.h`): a PID
reused by a process the runtime cannot open is identified from the creation
time in the kernel's process list, so `ReclaimOrphanedDcoAdapter` still
reclaims that owner's DCO adapter. The header refuses to compile (`#error`)
without the hook, so a build can never silently fall back to the handle-only
probe, which never treats such an owner as gone.

### Security fixes of release/3.11.9

The base predates `release/3.11.9` (tag object
`beb0667e286ca76fbe35afd9e6e80b455a56a6f8`, commit
`268396ca6762d0fbc29f3a5fa619765c3a664fa1`, 2026-12-22), and on 2026-12-29
upstream master did not contain it. The table lists its four security fixes. The
reasons for leaving two of them out hold for the macOS client; they were not
checked for the Windows application.

| CVE | Upstream commit | Here |
| --- | --- | --- |
| CVE-2026-126707, CVE-2026-126709 | `1a3a49cf` | Patch 0008. The client announces the epoch format, so a server of OpenVPN 2.7 or later can turn it on (`protocol-flags aead-epoch`). Anyone who can send UDP packets to the client's port with the server's address could then put a packet of their choice in the tunnel interface, or stop the extension with a DATA_V1 packet. |
| CVE-2026-127037 | `6d7a24f0` | Not taken. It concerns the 64-bit block ciphers only. The profile rejects any pushed cipher other than the AEAD ciphers of the activation (`DataCipherFilters`). Without a pushed cipher, Core falls back to BF-CBC, which OpenSSL refuses because the legacy provider is not loaded. The table set by `connect_pre_run` does not help here: Core does not consult it for a CBC cipher. Take this commit before removing these filters or setting `enableLegacyAlgorithms`. |
| CVE-2026-136633 | `271c6d6e` | Not taken. The LZO decompressor runs only if the server pushes LZO or a V1 stub (`compress stub`, `comp-lzo no`), which decompresses LZO packets too. With `compressionMode` set to `no`, Core ends the connection on any of these pushes (`check_proto_warnings`), before it reads a data packet. Take this commit before changing that mode. |

Drop patch 0008 when the base contains `release/3.11.9`.

### Rebase notes (28469efe -> 566cd3a5)

- 0001, 0002, 0003, 0005: applied unchanged. Upstream did not touch these
  files between the two bases. 0001 also gained the license headers that were
  missing from 8 of the 13 files.
- 0004: one conflict, in `Setup::add_bypass_route()`. Upstream 4ce6a6de
  ("tun/win: add IPv6 server bypass route", 3.11.8) skips the route when no
  gateway exists and adds a `/128` route for IPv6 servers. The resolution keeps
  upstream's logic and FuzeVPN's owned route pair: netsh creates the route,
  and cleanup removes only the exact tuple this session created. The FuzeVPN
  caller still checks `gw.defined()` before calling and throws otherwise. The
  FuzeVPN profile forces `proto udp4`, so the IPv6 branch is not reached
  today.
- 0006: upstream now carries its own `builtin-baseline` and version 3.12. The
  patch replaces only the baseline and adds `overrides`.
- Dropped: the downstream correction of four licensing headers
  (`tls_crypt_v2.hpp`, `mbedtls/util/pem.hpp`, `openssl/util/pem.hpp`,
  `asio/asioresolverres.hpp`). Upstream e54eb668, part of 3.11.8 and of this
  base, publishes the same correction. See `../FUZEVPN-LICENSING-CLARIFICATION.md`.

### Inventory of the previous tree (base 28469efe)

Compared file by file with upstream `28469efe`, the vendored tree of FuzeVPN
1.3.1 had:

- 13 added headers (patch 0001, without license headers in 8 of them);
- 11 modified upstream sources: `action.hpp`, `call.hpp`, `tunsetup.hpp`,
  `tunutil.hpp`, `dns.hpp`, `nrpt.hpp`, `ovpndcowincli.hpp` (patches
  0002-0005) and the four licensing headers (now upstream);
- `vcpkg.json` changed and `vcpkg-configuration.json` added (patch 0006);
- the FuzeVPN-owned paths listed below;
- 96 upstream files stored with CRLF in the FuzeVPN index while upstream
  stores LF. The content was identical. The rebase stores them exactly as
  upstream does.

Nothing else differed.

## FuzeVPN-owned paths (not patches)

| Path | Content |
| --- | --- |
| `FUZEVPN-PINNED-VERSION.txt` | Base commit and native dependency provenance |
| `FUZEVPN-LICENSING-CLARIFICATION.md`, `fuzevpn-license-provenance/` | Licensing note and the historical evidence of the superseded header correction |
| `fuzevpn-vcpkg-overlays/asio/` | Asio 1.36.0 from the official tag, **without** OpenVPN's Asio patch set. `windows/runner/CMakeLists.txt` requires `ASIO_VERSION 103600`. |
| `fuzevpn-vcpkg-overlays/openssl/` | OpenSSL 3.5.10 LTS from the official release archive, built with `no-autoload-config` (see its `README.fuzevpn.md`) |
| `fuzevpn-patches/` | This inventory, the patch series, `upstream.json`, `verify.ps1` and `tests/` |
| `vcpkg_installed/` | Generated by the native build (`tools/build-openvpn-deps.sh` on a Mac); ignored by git |

Upstream files that the repository's `.gitignore` excludes are not vendored:
the test private keys `test/ssl/*.key` and
`test/unittests/input/psid_cookie_tls.key`, and
`openvpn/ovpnagent/mac/local.conf`. None of them is compiled by FuzeVPN.
`verify.ps1` applies the same rule.

## Upstream changes that matter to FuzeVPN

- `remote-cert-tls server` is enforced again, as in OpenVPN 2.x. The VPN
  server certificate must have a key usage extension and the `serverAuth`
  extended key usage, otherwise the handshake fails with `CERT_VERIFY_FAIL`.
  Server certificates without these extensions stop working: check them
  before release.
- New fatal Core events `SSL_CA_MD_TOO_WEAK` and `SSL_CA_KEY_TOO_SMALL` (weak
  CA signature digest or key in a chain).
- Bypass route also for IPv6 servers (see the rebase notes).
- tls-crypt-v2 and control-channel changes in `proto.hpp` and
  `tls_crypt_v2.hpp`, which are on the FuzeVPN connection path (see the table
  in "Why this base"). They need an end-to-end connection test before release.
- Server-only additions (`openvpn/server*`, `oob_probe`, `serverprober`) that
  the client does not compile.

## Verification

- `verify.ps1`: fetches the base commit and the release tag (or uses
  `-UpstreamGitDir`). It checks the pinned signed tag object and its ancestry,
  rebuilds base + patches minus the ignored files, and compares the whole tree
  ignoring only CRLF/LF differences. It also checks the patch list, the pinned
  commit in `FUZEVPN-PINNED-VERSION.txt`, the absence of GPLv3 notices and the
  SPDX headers of added files. It runs with Windows PowerShell 5.1 and
  PowerShell 7 and needs only `git`. The base is checked out through a
  private index, so the index of a clone passed with `-UpstreamGitDir` is not
  modified, and no external `tar` is used. In the FuzeVPN for macOS
  repository, Source checks run it on every change.
- `tests/remote_cert_tls_test.cpp`: a native regression test for
  CVE-2026-106017 and for `verify-x509-name`. It generates a CA, server and client certificates at run
  time, loads the FuzeVPN profile directives through `SSLConfigAPI::load()`,
  and checks a real OpenSSL handshake. A server certificate with `serverAuth`
  is accepted. One without EKU, with only `clientAuth`, or without key usage
  is refused. As a control, the no-EKU certificate is accepted when
  `remote-cert-tls` is absent. A certificate of the same CA for another server
  is refused by `verify-x509-name`, and accepted without it. The test fails on
  the previous base and passes on this one. On a Mac, `tools/test-openvpn-core.sh`
  builds and runs it after the native build, and so does the application job of
  the CI.
- `tests/epoch_decrypt_test.cpp`: a native regression test for patch 0008, run
  by the same script. On an epoch data channel, a packet of an unknown epoch or
  of epoch 0, a packet too short for its packet ID or its tag and a DATA_V1
  packet must each be a decrypt error that leaves nothing in the buffer, and
  the packets of the server must be accepted before and after them. Encrypting
  without a 32 bit op must throw. Without the patch it fails, then stops on the
  DATA_V1 packet. It does not cover the second guard of the patch, in
  `KeyContext::decrypt()` (`proto.hpp`).

## Updating the base

1. Clone upstream, check out the new base and run `git am fuzevpn-patches/*.patch`.
   Resolve any conflicts and keep the FuzeVPN guard macros.
2. Run `git format-patch --zero-commit --no-signature --no-stat -o <dir> <base>..`
   and replace the `*.patch` files.
3. Replace the vendored files with `git archive` of the patched branch, then
   delete the files ignored by `.gitignore`. Keep the FuzeVPN-owned paths.
4. Update `upstream.json`, `FUZEVPN-PINNED-VERSION.txt` and this file.
5. Run `verify.ps1`, the native build and tests, and the tests of `tests/`
   (`tools/test-openvpn-core.sh` on a Mac).
