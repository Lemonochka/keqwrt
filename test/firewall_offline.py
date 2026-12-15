"""Offline regression tests: python3 test/firewall_offline.py -v (Linux)."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

FILES = Path(__file__).resolve().parents[1] / "openwrt/files"
HELPERS = "usr/libexec/keqwrt"
LAN4 = "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
MAC = "ether saddr { 02:00:00:00:00:01 }"
DIRECT = "ether saddr { 02:00:00:00:00:02 } return"
VARS = """VPN_ON=1
HIJACK_DNS=1
KILLSWITCH=1
IPV6=1
IPV6_DISABLED=0
TPROXY_PORT=12345
DEV_PROXY_PORT=12346
DNS_PORT=1053
FWMARK=0xff
PROXY_IPS=""
DIRECT_IPS=""
PROXY_MACS="02:00:00:00:00:01"
DIRECT_MACS="02:00:00:00:00:02"
"""


class Firewall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.log = root / "commands"
        self.rules = root / "rules"
        self.run_dir = root / "var/run/keqwrt"
        self.mode = self.run_dir / "mode"
        self.firewall = root / HELPERS / "firewall.sh"
        self.ipv6 = root / HELPERS / "ipv6.sh"
        self.init = root / "etc/init.d/keqwrt"
        # No host ip, nft, uci, logger, etc. in PATH. Rewrite absolute paths in copies only.
        tools = root / "bin"
        tools.mkdir()
        for name in "cat awk sed mkdir mktemp mv rm flock".split():
            (tools / name).symlink_to(shutil.which(name))
        self.env = dict(PATH=str(tools), ROOT=str(root), VARS=VARS)
        for file in (self.firewall, self.ipv6, self.init):
            src = (FILES / file.relative_to(root)).read_text()
            for prefix in ("/var/run/", "/var/lock/", "/etc/", "/proc/", "/usr/libexec/"):
                src = src.replace(prefix, str(root) + prefix)
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(src)
            file.chmod(0o700)
        xray = self.run_dir / "core/xray"
        xray.parent.mkdir(parents=True)
        for path in (xray, *(tools / name for name in ("nft", "ip", "logger", "conntrack", "uci", "fw4"))):
            path.write_text('''#!/bin/sh
echo "${0##*/} $*" >> "$ROOT/commands"
case "${0##*/} $*" in
  "xray ctl firewall-vars "*) echo "$VARS"; exit "${CTL_STATUS:-0}" ;;
  "uci -q get firewall."*) echo "${HW_OFFLOAD:-0}" ;;
  "uci -q commit firewall") exit "${UCI_STATUS:-0}" ;;
  "fw4 reload") exit "${FW4_STATUS:-0}" ;;
  "nft -f -") cat > "$ROOT/rules"; exit "${NFT_STATUS:-0}" ;;
  "ip -4 route show default") echo 'default via 192.0.2.1 dev wan0' ;;
  "ip -6 -o addr show scope global") echo '2: lan0 inet6 fd00::1/64 scope global' ;;
  "ip "*) [ -z "$FAIL_IP" ] || case "$*" in *"$FAIL_IP"*) exit 7 ;; esac ;;
esac
exit 0
''')
            path.chmod(0o700)
        self.mode.write_text("tproxy\n")

    def shell(self, *args, ok=True, **env):
        self.log.write_text("")
        self.rules.write_text("")
        run = subprocess.run(["/bin/sh", *args], env={**self.env, **env},
                             cwd=self.root, capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode == 0, ok, (run, self.log.read_text()))
        return self.rules.read_text()

    def test_bad_state_preserves_rules(self):
        for env in [dict(CTL_STATUS="1", VARS=""), dict(CTL_STATUS="1", VARS="VPN_ON=0"),
                    dict(VARS=""), dict(VARS="VPN_ON=bad"), dict(VARS="VPN_ON=1")]:
            with self.subTest(env=env):
                self.shell(self.firewall, "apply", ok=False, **env)
                self.assertNotRegex(self.log.read_text(), r"(?m)^(nft|ip) ")

    def test_invalid_mode_does_not_switch_to_redirect(self):
        self.mode.write_text("")
        self.shell(self.firewall, "apply", ok=False)
        self.assertNotRegex(self.log.read_text(), r"(?m)^(nft|ip) ")

    def test_init_does_not_stop_on_state_error(self):
        for action in ("start_service", "reload_service"):
            with self.subTest(action=action):
                self.shell("-c", '. "$1"; mount_core() { :; }; "$2"', "sh", self.init, action,
                           CTL_STATUS="1", VARS="VPN_ON=0", ok=False)
                self.assertNotRegex(self.log.read_text(), r"(?m)^(nft|ip) ")

    def test_nft_failure_does_not_delete_live_table_or_flush_connections(self):
        for mode in ("tproxy", "redirect"):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                rules = self.shell(self.firewall, "apply", ok=False, NFT_STATUS="1", KEQWRT_FLUSH_CONNTRACK="1")
                self.assertNotIn("nft delete", self.log.read_text())
                self.assertNotRegex(self.log.read_text(), r"(?m)^ip .* (add|del|flush) ")
                self.assertNotIn("conntrack ", self.log.read_text())
                self.assertIn("add table inet keqwrt\ndelete table inet keqwrt\ntable inet keqwrt {", rules)

    def test_late_start_must_not_reapply_after_stop(self):
        # Stand in for the Unix socket's readiness with a regular file.
        self.init.write_text(self.init.read_text().replace('-S "$SOCK_PATH"', '-f "$SOCK_PATH"'))
        self.shell("-c", '''
            . "$1"
            mount_core() { :; }
            sync_clock_once() { [ ! -f "$SOCK_PATH" ] || echo stopped > "$RUN_DIR/start.seq"; }
            probe_tproxy() { :; }
            calc_mem_mb() { echo 16; }
            procd_open_instance() { :; }
            procd_set_param() { :; }
            procd_close_instance() { : > "$SOCK_PATH"; }
            start_service || exit 1
            wait
        ''', "sh", self.init)
        self.assertEqual((self.run_dir / "start.seq").read_text().strip(), "stopped")
        self.assertNotIn("nft -f", self.log.read_text())

    def test_pause_must_save_state_before_changing_offload(self):
        marker = self.root / "etc/keqwrt/hw_offload_paused"
        marker.mkdir(parents=True)  # Cannot be written as a regular file.
        self.shell(self.firewall, "apply", HW_OFFLOAD="1", ok=False)
        self.assertNotIn("uci -q set", self.log.read_text())
        self.assertNotIn("nft -f", self.log.read_text())

    def test_restore_marker_survives_uci_or_reload_failure(self):
        marker = self.root / "etc/keqwrt/hw_offload_paused"
        marker.parent.mkdir()
        for failure in ("UCI_STATUS", "FW4_STATUS"):
            with self.subTest(failure=failure):
                marker.write_text("1")
                self.shell(self.firewall, "stop", ok=False, **{failure: "1"})
                self.assertTrue(marker.exists())
                self.shell(self.firewall, "stop")
                self.assertIn("uci -q commit firewall", self.log.read_text())
                self.assertFalse(marker.exists())

    def test_ip_failure_is_not_success(self):
        for failure in ("rule add", "route add", "-6 rule add", "-6 route add"):
            with self.subTest(failure=failure):
                self.shell(self.firewall, "apply", ok=False, FAIL_IP=failure)
                self.assertIn(failure, self.log.read_text())

    def test_explicit_stop_cleans_only_owned_routes(self):
        for action in ("apply", "stop"):
            with self.subTest(action=action):
                self.shell(self.firewall, action, VARS="VPN_ON=0")
                log = self.log.read_text()
                self.assertIn("nft delete table inet keqwrt", log)
                self.assertNotIn("route flush", log)
                self.assertIn("rule del fwmark 0x1 lookup 100 priority 100", log)
                for prefix in ("0.0.0.0/0", "::/0"):
                    self.assertIn("route del local " + prefix + " dev lo table 100", log)

    def test_sleeping_mac_keeps_ipv4_proxy_selection(self):
        for mode, chain, action in (("tproxy", "prerouting", "tproxy ip to 127.0.0.1:"),
                                    ("redirect", "redirect_tcp", "redirect to :")):
            with self.subTest(mode=mode):
                self.mode.write_text(mode)
                rules = self.shell(self.firewall, "apply")
                self.assertIn("ip daddr != @bypass_v4 reject", rules)
                lines = rules.split("chain " + chain + " {")[1].split("chain forward_guard")[0]
                target = next((s for s in lines.splitlines() if MAC in s and action + "12346" in s), "")
                self.assertIn(LAN4, target)
                for guard in ('iifname "wan0" return', "ip daddr @bypass_v4 return", DIRECT):
                    self.assertLess(lines.index(guard), lines.index(target))
                self.assertLess(lines.index(target), lines.index(action + "12345"))
                if mode == "redirect":
                    self.assertIn("meta l4proto tcp", target)
                    self.assertNotIn("tproxy ", rules)

    def test_dns_policy_and_ipv6(self):
        for dns, routed, disabled in ((1, 1, 0), (1, 0, 0), (1, 0, 1), (0, 1, 0)):
            with self.subTest(dns=dns, routed=routed, disabled=disabled):
                settings = VARS.replace("HIJACK_DNS=1", f"HIJACK_DNS={dns}")
                settings = settings.replace("IPV6=1", f"IPV6={routed}").replace(
                    "IPV6_DISABLED=0", f"IPV6_DISABLED={disabled}")
                rules = self.shell(self.firewall, "apply", VARS=settings)
                self.assertEqual("chain dns_hijack" in rules, bool(dns))
                self.assertEqual("tproxy ip6 to" in rules, bool(routed))
                main = rules.split("chain prerouting {")[1]
                for family, on in ((LAN4, dns), ("meta nfproto ipv6", dns and not disabled)):
                    for protocol in ("udp", "tcp"):
                        match = f"{family} {protocol} dport 53 "
                        self.assertEqual(match + "redirect to :1053" in rules, bool(on))
                        self.assertEqual(match + "return" in main.split("tproxy ip")[0], bool(on))

    def test_ipv6_hotplug_round_trip(self):
        conf = self.root / "proc/sys/net/ipv6/conf"
        def knob(device):
            return conf / device / "disable_ipv6"
        for dev, value in (("default", "0"), ("lan", "1"), ("wan", "0"), ("all", "0")):
            knob(dev).parent.mkdir(parents=True)
            knob(dev).write_text(value)
        self.shell(self.ipv6, "disable")
        knob("guest").parent.mkdir()
        knob("guest").write_text("0")
        self.shell(self.ipv6, "reapply")
        for dev in ("default", "lan", "wan", "guest"):
            self.assertEqual(knob(dev).read_text().strip(), "1")
        self.shell(self.ipv6, "restore")
        for dev in ("default", "wan", "guest", "all"):
            self.assertEqual(knob(dev).read_text().strip(), "0")
        self.assertEqual(knob("lan").read_text().strip(), "1")
        self.assertFalse((self.root / "etc/keqwrt/ipv6_disabled").exists())


if __name__ == "__main__":
    unittest.main()
