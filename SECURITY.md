# Security policy

## Reporting a vulnerability

Private vulnerability reporting is enabled for this repository. Report
vulnerabilities through
[GitHub's private vulnerability report](https://github.com/FuzeVPN/macos-app/security/advisories/new)
(the **Security** tab, then **Report a vulnerability**). The report is visible
only to the maintainers and to you. Do not disclose credentials, a working
exploit or vulnerability details in a public issue, discussion or pull request.

If you cannot use GitHub, use the
[official FuzeVPN website](https://fuzevpn.com) to find the current support
contact and ask for a secure reporting channel before sending sensitive
material.

Include the app version, the macOS version and Mac architecture (Apple silicon
or Intel), whether the kill switch and split tunnelling were enabled, a
concise description, reproducible steps using a test account, and the
expected security impact. Redact tokens, keys, account identifiers, IP
addresses and any personal data. Maintainers may ask for a minimal synthetic
reproduction.

## Supported versions

No macOS version has been released yet. Until then, report problems found in
the current `main` branch and give the commit SHA instead of the app version.
Once the first version is published:

| Version | Supported |
| --- | --- |
| 1.4.x (latest 1.4 release) | Yes |

Security fixes are released only as a new 1.4.x release; earlier 1.4.x
releases are not patched separately. Install the latest signed and notarized
release from the
[GitHub releases](https://github.com/FuzeVPN/macos-app/releases) before
checking whether a problem still occurs; the macOS client has no in-app
updater yet. Development builds, unsigned builds and forks are not official
releases and are not supported.

## Scope

This repository contains the macOS client: the Flutter interface shared with
the Windows client, the native application, the packet tunnel network
extension and its engines, and the build and release tooling. The hosted
FuzeVPN backend, the VPN servers and third-party VPN implementations
(amneziawg-go, Xray-core, OpenVPN 3 Core, OpenSSL) are maintained separately.
If a finding concerns an upstream component, identify that component and its
version so that it can be routed to the appropriate maintainers. Findings in
the shared Flutter interface may also affect the
[Windows client](https://github.com/FuzeVPN/windows-app); one report is
enough.

Documented platform limitations, such as the ones listed in
[network protection](docs/network-protection.md#known-limitations), are known
issues; a way to go beyond them, for example traffic escaping the kill switch
in a case not listed there, is in scope.

Fixed vulnerabilities are described in the release notes. This policy does
not promise a fixed response time.
