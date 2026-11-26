# xray-lite

Minimal xray build for routers.

**Protocols:** VLESS (raw + Vision, XHTTP; Reality or TLS), Hysteria2,
AmneziaWG (1.x and 2.0 params via amneziawg-go). In: dokodemo-door
(tproxy/redirect). Out also: freedom, dns. Apps: router, dns, log, policy, stats.
Everything else is cut.

## How it is trimmed

1. **`lite/distro/core`** — own feature list instead of `main/distro/all`.
2. **No JSON at runtime.** `infra/conf` (the JSON parser) imports every
   protocol, so the lite binary reads only protobuf (`config.pb`); the panel
   generates it. Build tag `withjson` puts JSON back (debug only).
3. **Build tags** that cut code wired into shared xray packages
   (without the tags upstream behaviour is unchanged):

   | tag | removes | note |
   |---|---|---|
   | `nolua` | Lua scripting (gopher-lua) in dns/router/geodata/log/noise | `script` in config → error |
   | `noquic` | DNS-over-QUIC nameserver | `quic+local://` DNS → error |
   | `notun` | kernel TUN on Linux (netlink) | WG uses the built-in userspace stack; no `tun` inbound |
   | `noech` | ECH (miekg/dns) | ECH is blocked in RU anyway |
   | `nobrowserdialer` | browser dialer (+ embedded HTML page) | |
   | `noroots` | embedded Mozilla root CAs | **needs system CAs** (`ca-bundle` on OpenWrt) |
   | `nohysteria` | hysteria inbound hook | unused now (Hysteria is in the build) |

4. **Compiler:** `-trimpath -ldflags "-s -w"`. `lite-small` adds
   `-gcflags=all=-l` (no inlining): −1.4…−1.8 MB raw, but ~1.75× CPU on MIPS.

## AmneziaWG

`proxy/wireguard` uses `github.com/amnezia-vpn/amneziawg-go/v3` instead of
wireguard-go. `DeviceConfig.amnezia` (proto field 11) carries AWG params as
UAPI lines placed after `private_key`; WG core keys are refused there.
Empty = plain WireGuard. JSON (full build only):

```json
"amnezia": { "jc": 4, "jmin": 40, "jmax": 70, "s1": 52, "s2": 33,
             "h1": "1206432101-1206432200", "i1": "<b 0xc70000000108><r 24>" }
```

## Build / test

```
../build.sh arm64 mipsle      # → ../bin/{full,lite,lite-small}-<arch>
../pack.sh                    # (WSL) UPX → ../bin-upx
../test/run.sh ../bin/lite-mipsle   # (WSL) 4-protocol bench, see script header
```

## Storing it on flash

Ship the binary inside a **squashfs image (xz, 1M blocks)** and loop-mount it
(`../pack.sh` → `../bin-sqfs/*.sqfs`, service: `openwrt/xray-lite.init`).
Flash size is within ~0.3 MB of UPX, but memory behaves like a plain file:
the kernel reads/unpacks only touched blocks and drops them under pressure.

| lite-mipsle | flash | unreclaimable RAM after traffic |
|---|---|---|
| plain file | 18.2 MB | ~9 MB (Go heap) |
| squashfs xz 1M | 4.3 MB | ~9 MB (Go heap) |
| UPX | 4.0 MB | ~26 MB (heap + whole unpacked binary) |

(RAM measured on amd64 in a swapless cgroup with `memory.reclaim`.)
Do not use xz BCJ filters: the router kernel may lack `XZ_DEC_ARM` and the
image becomes unreadable. jffs2/ubifs compress per 4 KB (8–9.5 MB) and erofs
lzma is ~0.7 MB bigger than squashfs. `-mem 8` cuts the Go heap ~9 → ~7 MB.
Needs `kmod-loop` on OpenWrt.

## Upstream files touched

- build tags only: `app/dns/{lua,script,nameserver_quic}.go`, `app/router/{lua,script}.go`,
  `common/geodata/lua.go`, `common/log/lua.go`, `transport/internet/finalmask/noise/{lua,script}.go`,
  `transport/internet/tls/ech.go`, `transport/internet/browser_dialer/dialer.go`,
  `transport/internet/splithttp/browser_client.go`, `proxy/tun/{tun_linux,tun_default,tun_system_dns}.go`,
  `proxy/wireguard/{tun_linux,tun_default}.go` (+ matching tests)
- logic: `app/proxyman/inbound/worker.go` (hysteria hook → helper),
  `transport/internet/tls/config.go` (root bundle → `roots_*.go`),
  `proxy/wireguard/{client,server}.go` (AWG lines), `config.proto/.pb.go` (field 11),
  `infra/conf/wireguard.go` (`amnezia` JSON), imports in `proxy/wireguard`, `proxy/masque`
- new stubs: `*_nolua.go`, `*_disabled.go`, `roots_{bundle,system}.go`, `proxy/wireguard/amnezia.go`
- `go.mod`: + `github.com/amnezia-vpn/amneziawg-go/v3`
