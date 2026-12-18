# FuzeVPN OpenSSL port

This overlay builds OpenSSL 3.5.10 (long-term support branch) from its official release archive. The port
and patches originate from Microsoft vcpkg revision
`7e43e0768a5af180a9cf75d87d692dce1b9da34f`; `LICENSE.vcpkg.txt` preserves the
recipe's MIT license. The changes are the release version, the archive
download with its pinned SHA-512, and an unconditional `no-autoload-config`
(the library runs in the SYSTEM service and must never load a system-wide
`openssl.cnf`). For macOS, the Unix recipe also sets the execute bit of its
`configure` wrapper when copying it (a Windows checkout does not keep it) and
builds the `build_sw` target: `build_inst_sw`, which the recipe uses since
vcpkg's update to OpenSSL 3.6.0, does not exist in the 3.5 branch. OpenSSL
retains its Apache-2.0 license.

Release: <https://github.com/openssl/openssl/releases/tag/openssl-3.5.10>

Official archive SHA-256:
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`

Archive SHA-512, enforced by the port:
`49493c3a39e46275140dba404d6f0130a5c9a55523284ac2982954fb4797eeb04ae5bccd01efc86f97444cff2416b3a1f684a664be8d7ca098455d9a741987dd`

`vcpkg-configuration.json` selects this overlay for manifest builds. When
rebuilding only this dependency in classic mode, pass `--overlay-ports` with
the parent overlay directory, and install `openssl:x64-windows`. The optional
`tools` feature installs `openssl.exe` for build-time verification; it is not
part of the application distribution. Use the pinned vcpkg revision above and
the x64 MSVC toolchain. Reinstall an older classic-mode OpenSSL package first:
classic mode otherwise keeps its previously installed version.
