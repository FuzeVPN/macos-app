# FuzeVPN for macOS

[Français](README.fr.md) · [Releases](https://github.com/FuzeVPN/macos-app/releases) · [Website](https://fuzevpn.com)

> **Not released yet.** No macOS version has been published. The port builds
> and passes its checks on CI, but it has not yet been tried on a Mac: the
> interface, the network extension and the tunnels are untested
> ([porting status](docs/porting-status.md)). The installation steps below
> apply from the first release.

FuzeVPN is a VPN client for macOS 13 Ventura and later, built as one universal
application for Apple silicon and Intel Macs. It supports WireGuard,
AmneziaWG, OpenVPN and Stealth mode, with an interface in 70 languages.
Connecting to the FuzeVPN service requires a FuzeVPN account and an eligible
subscription. Publishing this client does not include the service backend.

The application shares its Flutter interface with
[FuzeVPN for Windows](https://github.com/FuzeVPN/windows-app). The interface
runs as a regular, sandboxed application; every tunnel runs in a packet tunnel
**network extension** (a macOS system extension) embedded in the application.
Features include network protection (kill switch), split tunnelling,
automatic reconnection, server selection, device management and local
diagnostics.

## Choosing a protocol

**Settings → Connection → VPN protocol** lists **Automatic** (the default),
**WireGuard**, **OpenVPN**, **AmneziaWG** where a server offers it, and
**Stealth**. Automatic tries direct WireGuard, then AmneziaWG, then Stealth,
stops at the first working connection and keeps your selected server. On the
same network and server it tries the last working protocol first for up to
24 hours. OpenVPN requires manual selection. The behaviour is the same as on
Windows; [architecture](docs/architecture.md) lists the few macOS differences.

## Installing

Download the DMG from the
[GitHub Releases page](https://github.com/FuzeVPN/macos-app/releases) and check
it against the `SHA256SUMS` file of the release:

```sh
shasum -a 256 -c SHA256SUMS
```

Open the DMG and drag **FuzeVPN** into **Applications**. The network extension
can only be activated from the Applications folder. The first time FuzeVPN
opens, macOS asks you to allow the extension: open **System Settings → General
→ Login Items & Extensions → Network Extensions** (on macOS 13 and 14: **System
Settings → Privacy & Security**) and allow FuzeVPN. On the first connection,
accept the VPN configuration prompt. Release DMGs are signed with a Developer
ID, notarized by Apple and stapled.

To remove FuzeVPN, disconnect, choose **Uninstall network extension** in the
**macOS** section of the settings, quit and then delete the application; see
[removing FuzeVPN](docs/network-protection.md#removing-fuzevpn).

## The 1.4.7 source

This is the first macOS release line. It carries the features of the Windows
1.4.7 source with these differences:

- no in-app updater yet: new versions are published on the releases page;
- diagnostic reports are collected and exported locally, not sent from the
  application;
- domain-based split tunnelling follows the DNS answers as on Windows, but
  reaches the included domains through substitute addresses, over IPv4 only;
- no separate DNS and WebRTC protection switches: both follow the VPN routes;
- the kill switch relies on the macOS VPN framework; see
  [network protection](docs/network-protection.md) for what it covers.

See [supported releases](SECURITY.md#supported-versions).

## Development

Flutter 3.47.9, Dart 3.13.7, Go 1.27.5 and Xcode 16.4 (16.0 or later locally)
are the pinned toolchains. Xcode 16.0 needs macOS 14.5 or later, Xcode 16.4
macOS 15.3 or later. The bootstrap downloads the pinned public dependencies
into `.toolchain/` and verifies them:

```sh
tools/bootstrap-macos.sh
source .toolchain/env.sh
tools/build-macos.sh --unsigned
```

An unsigned (ad hoc) build compiles and starts, but it carries none of the
restricted entitlements: macOS refuses to activate its network extension, so no
tunnel can start, and gives it no Keychain access, so it can keep neither the
session of an account, nor the settings, nor the VPN keys. Signing in and
tunnels need a build signed with a development certificate
(`FUZE_SIGNING = development`) or a Developer ID, whose provisioning profiles
hold the Network Extension and System Extension entitlements. See
[development](docs/development.md) and [signed releases](docs/releasing.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Flutter interface, network extension, engines, storage and channels |
| [Network protection](docs/network-protection.md) | Kill switch, split tunnelling, limitations and recovery |
| [Development](docs/development.md) | Prerequisites, bootstrap, builds, tests and CI |
| [CI costs](docs/ci-costs.md) | Which CI jobs run when, the limits that apply and the cost of a private repository |
| [Distribution](docs/distribution.md) | DMG contents, Gatekeeper, extension approval, updates and removal |
| [Signed releases](docs/releasing.md) | Developer ID signing, notarization, stapling and publication |
| [Diagnostics](docs/diagnostics.md) | Local traces, exported reports and system logs |
| [Localization](docs/localization.md) | Catalogs, generation and macOS wording |
| [Port status](docs/porting-status.md) | What is verified, what to validate on a Mac, open API decisions |
| [Licensing](LICENSING.md) | MPL-2.0 scope, third-party licences, source tags and trademarks |

Contributions are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

FuzeVPN-authored source code is available under the
[Mozilla Public License 2.0](LICENSE). Third-party source, Flutter-derived
templates, fonts and libraries linked into the network extension retain their
respective licences; see [LICENSING.md](LICENSING.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The FuzeVPN name and logos are trademarks. The source licence does not grant
trademark rights or imply endorsement of modified builds.
