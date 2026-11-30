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

- Subscriptions by URL, servers from links and `.conf` files, latency checks and automatic server selection within a subscription
- Routes through the tunnel, direct or blocked, matched by domain, IP address, subnet or built-in list
- Separate mode for selected LAN devices: follow rules, always use the tunnel or bypass it
- Active connections list with the device and the rule applied to each one
- Local DNS interception and traffic blocking on tunnel failure
- Router-wide IPv6 switch under Settings → Tunnel, with restoration of the previous IPv6 settings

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

The script installs the required packages (`ca-bundle`, `kmod-loop`, `kmod-nft-tproxy`, `kmod-nft-socket`) and adds Services → keqwrt to LuCI. When free flash space is below 6 MB, the core is placed in `/tmp` and `install.sh` has to be run again after a reboot. Settings in `/etc/keqwrt` are kept across firmware upgrades.

To include keqwrt in a custom image with OpenWrt ImageBuilder, extract `keqwrt-<version>-<arch>.tar.gz` into `files/` and pass `PACKAGES="luci ca-bundle kmod-loop kmod-nft-tproxy kmod-nft-socket" FILES="files/"`.

## Privacy

keqwrt has no servers of its own and collects no usage statistics. The router connects to:

- the subscriptions and servers you add;
- `raw.githubusercontent.com` when downloading enabled rule lists;
- `connectivitycheck.gstatic.com` when testing servers;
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
