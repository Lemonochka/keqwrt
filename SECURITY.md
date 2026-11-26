# Security policy

keqwrt runs as a router service and manages firewall rules for the local network: a flaw in it can expose LAN traffic, DNS queries or the router itself. Vulnerability reports take priority over all other work.

## Supported versions

Only the latest release gets security fixes. Older versions get no backports.

## Reporting a vulnerability

Don't report a vulnerability in a public issue, pull request or the Telegram chat.

Report it privately: **Security** tab → **[Report a vulnerability](https://github.com/Lemonochka/keqwrt/security/advisories/new)**. If GitHub doesn't work for you, write to lenorakirechaeva@gmail.com. Russian or English, whichever is easier.

A useful report includes:

- the keqwrt version, OpenWrt version and router architecture;
- what an attacker can do and under which conditions;
- steps to reproduce or a proof of concept;
- logs, `nft list table inet keqwrt` output or configurations, with subscription links, UUIDs, passwords and keys removed.

## What happens next

- You get a reply within 7 days.
- A confirmed vulnerability is fixed in a new release. Details stay private until that release is out.
- After the release, a security advisory is published under [Security → Advisories](https://github.com/Lemonochka/keqwrt/security/advisories), with a CVE where it applies.
- You are credited in the advisory unless you prefer to stay anonymous.

Research done in good faith is welcome: test on your own devices, accounts and servers, don't access other people's data and don't disrupt services.

## Scope

In scope:

- LAN traffic, DNS queries or IPv6 packets leaving past the tunnel or Kill switch while the service shows it is connected;
- privilege escalation, command injection or unauthorized access through the `rpcd` plugin, `procd` init script, `firewall.sh` or the Unix control socket;
- subscriptions, server links or WireGuard/AmneziaWG configurations that make the controller or core write arbitrary files, execute commands or expose local listeners to WAN;
- installer and package scripts (`install.sh`, `.ipk`, `.apk`): file permissions, mount handling and install paths;
- the patches keqwrt applies to Xray-core (`tool/patches/`).

Out of scope:

- bugs in upstream Xray-core, amneziawg-go or OpenWrt that don't depend on how keqwrt configures or patches them. Report those to the respective upstream project;
- servers and subscription panels of VPN providers;
- attacks that already have root or authenticated LuCI admin access on the router;
- unofficial builds and forks;
- scanner output without a demonstrated impact.

## Verifying releases

Download keqwrt only from the [Releases](https://github.com/Lemonochka/keqwrt/releases) page. Every release includes `SHA256SUMS` with the hash of every file. Releases are built by GitHub Actions, and `gh attestation verify <file> --repo Lemonochka/keqwrt` confirms that a file came from that build.
