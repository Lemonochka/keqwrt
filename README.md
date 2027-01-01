# keqwrt

Proxy and VPN client for OpenWrt routers. Built on a trimmed Xray-core and managed in LuCI under Services → keqwrt.

[![Release](https://img.shields.io/github/v/release/Lemonochka/keqwrt?label=release)](https://github.com/Lemonochka/keqwrt/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/Lemonochka/keqwrt/ci.yml?branch=master&label=build)](https://github.com/Lemonochka/keqwrt/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-chat-26A5E4?logo=telegram&logoColor=white)](https://t.me/keqdroid)

English | [Русский](README.ru.md)

keqwrt does not provide servers. It requires a subscription or a server configuration from a provider of your choice. You are responsible for complying with the laws of your country.

## Download

Builds are published on the [Releases](https://github.com/Lemonochka/keqwrt/releases) page for `arm64`, `armv7`, `mipsle`, `mips` and `amd64`.

| OpenWrt | Package |
|---------|---------|
| 25.12 and later (`apk`) | `keqwrt-<version>-<arch>.apk` |
| 22.03 - 24.10 (`opkg`) | `luci-app-keqwrt_<version>_all.ipk` and `keqwrt-core_<version>_<arch>.ipk` |
| Universal archive | `keqwrt-<version>-<arch>.tar.gz` and `install.sh` |

Each release includes `SHA256SUMS` with the hash of every file. Releases are built by [GitHub Actions](.github/workflows/release.yml); `gh attestation verify <file> --repo Lemonochka/keqwrt` confirms that a file came from that build.

## Features

- Subscriptions by URL with scheduled auto-refresh and custom titles, servers from links and `.conf` files, search and sorting, latency checks, automatic server selection within a subscription and exit IP check on demand
- Routes through the tunnel, a secondary server, direct or blocked, matched by domain, IP address, subnet or built-in list, with optional conditions by LAN device, protocol and port
- Separate mode for selected LAN devices (follow rules, always use the tunnel or bypass it) and manual entries for static-IP devices
- To transfer subscriptions, servers and routes, choose **For router** in keqdroid, set a password, then import the `.keqwrt` file in LuCI over HTTPS. Restore older `.keqdroid` files in the app first. Router JSON backups are unencrypted.
- Active connections list with the device and the rule applied to each one
- Local DNS interception, traffic blocking on tunnel failure and a router-wide IPv6 switch under Settings → Tunnel with restoration of the previous IPv6 settings
- Updates from GitHub Releases under Settings → keqwrt update with SHA-256 verification

## Supported formats

| Protocol or format | Import |
|--------------------|--------|
| VLESS (raw, Vision, XHTTP, gRPC, WS, HTTPUpgrade, mKCP; Reality and TLS) | `vless://` |
| Hysteria 2 (`salamander`, port hopping) | `hysteria2://`, `hy2://` |
| WireGuard, AmneziaWG | `.conf` file or base64 |
| Subscriptions | `https://`, `http://` |

## Installation

Copy `install.sh` and the archive for your router's architecture to `/tmp` and run the script:

```sh
scp -O install.sh keqwrt-<version>-arm64.tar.gz root@192.168.1.1:/tmp/
ssh root@192.168.1.1 "sh /tmp/install.sh /tmp"
```

Use OpenWrt 22.03+ and a router with at least 128 MB of RAM. Devices with 64 MB are unsupported. The installer and in-panel updater require Linux to report at least 98,304 KiB (96 MiB) in `MemTotal`; this allows for reserved RAM and is not a measurement of installed hardware. Direct apk/opkg installs bypass this check. The installer uses `flock`, adds Services → keqwrt to LuCI and attempts to install `ca-bundle`, `kmod-loop`, `kmod-nft-tproxy` and `kmod-nft-socket`.

Reserve space for the actual SquashFS image (about 13.9–15.3 MiB in 0.2.6) plus at least 1 MiB for the UI and files. Dependencies and staging need extra space. The script does not count the old image as free. A board with only 8 MB total flash cannot store this core persistently. Only for a temporary installation with no persistent core, `KEQWRT_VOLATILE=1` allows fallback to `/tmp` if flash is short and there is sufficient RAM. This uses RAM until reboot; reinstall after restarting.

Back up `/etc/keqwrt` before upgrading. In-panel rollback restores saved files, not package-manager transactions. If recovery or a package update fails and `/var/run/keqwrt-update/rb` remains, save it off the router **before reboot**, repair the installation (including apk/opkg if used) and verify operation before clearing the rescue directory. Manual `install.sh` does not perform transactional rollback.

To include keqwrt in a custom image with OpenWrt ImageBuilder, extract `keqwrt-<version>-<arch>.tar.gz` into `files/` and pass `PACKAGES="luci ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" FILES="files/"`.

## Privacy

keqwrt has no servers of its own and collects no usage statistics. The router connects to:

- the subscriptions and servers you add;
- `api.github.com` and `github.com` when checking or installing updates in Settings;
- `raw.githubusercontent.com` when downloading enabled rule lists;
- `connectivitycheck.gstatic.com` when testing servers, and `www.cloudflare.com` or `1.1.1.1` when checking exit IP on click;
- the DNS servers set in Settings (`1.1.1.1` and the ISP DNS by default);
- `time.cloudflare.com` and `pool.ntp.org` (or `1.1.1.1` and `ya.ru` over HTTP when NTP is blocked) if the router starts with an unset clock.

Errors are written only to the router's system log.

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Building from source

On Linux or WSL with Go 1.27+, `git` and `squashfs-tools`:

```bash
bash openwrt/build-packages.sh
```

Packages are written to `dist/`. Controller tests:

```bash
bash tool/prepare-core.sh
cd xray-src && go test -tags "lite,nolua,noquic,notun,noech,nobrowserdialer,noroots" ./lite/keqwrt
```

## Community

Questions and discussion: [Telegram chat](https://t.me/keqdroid).

## License

keqwrt is licensed under [AGPL-3.0](LICENSE). Xray-core is licensed under MPL-2.0 and amneziawg-go under MIT.
