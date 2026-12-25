package keqwrt

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/proto"
)

func TestStreamedListsMatchCanonicalEncoding(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		scan        func(*bufio.Scanner, func(proto.Message) error) error
		write       func(string, map[string][]string) error
		want        []string
	}{
		{
			name:  "domains",
			input: "Example.com\ndomain:example.com\nfull:Ads.example # trailing comment\n",
			scan: func(sc *bufio.Scanner, add func(proto.Message) error) error {
				return scanPlainDomains(sc, false, add)
			},
			write: writeGeoSiteMap,
			want:  []string{"domain:example.com", "full:ads.example"},
		},
		{
			name:  "IPs",
			input: "192.0.2.20/24\n2001:db8::1\ninvalid\n",
			scan:  scanPlainCIDRs,
			write: writeGeoIPMap,
			want:  []string{"192.0.2.0/24", "2001:db8::1/128"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.input))
			}))
			defer server.Close()
			dir := t.TempDir()
			gotPath, wantPath := filepath.Join(dir, "got.dat"), filepath.Join(dir, "want.dat")
			if err := refreshPlainList(server.URL, gotPath, "TEST", 0, tc.scan); err != nil {
				t.Fatal(err)
			}
			if err := tc.write(wantPath, map[string][]string{"TEST": tc.want}); err != nil {
				t.Fatal(err)
			}
			got, gotErr := os.ReadFile(gotPath)
			want, wantErr := os.ReadFile(wantPath)
			if gotErr != nil || wantErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("encoded list differs: got %x (%v), want %x (%v)", got, gotErr, want, wantErr)
			}
		})
	}
}

func TestDeleteLastServerStopsVPN(t *testing.T) {
	for _, method := range []string{"del_server", "del_sub"} {
		t.Run(method, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			st := DefaultState()
			st.VpnOn = true
			st.Subs[0].Servers = []ServerNode{{
				ID:      "only",
				Name:    "Only",
				Proto:   "VLESS",
				Address: "127.0.0.1",
				Port:    443,
				UUID:    "5c7bd1be-afa2-47a6-ace3-e2ba79625a39",
			}}
			st.ServerID = "only"
			if err := SaveState(statePath, st); err != nil {
				t.Fatal(err)
			}

			payload := []byte(`{"id":"only"}`)
			if method == "del_sub" {
				payload = []byte(`{"id":"manual"}`)
			}
			res, err := HandleRPC(method, payload, statePath, filepath.Join(dir, "lists"), filepath.Join(dir, "ctl.sock"))
			if err != nil {
				t.Fatalf("HandleRPC(%s): %v", method, err)
			}
			if res.(FullViewResponse).State.VpnOn {
				t.Fatalf("%s left VPN enabled without servers", method)
			}
			saved, err := LoadState(statePath)
			if err != nil {
				t.Fatal(err)
			}
			if saved.VpnOn || len(saved.AllServers()) != 0 {
				t.Fatalf("unexpected saved state: vpnOn=%v servers=%d", saved.VpnOn, len(saved.AllServers()))
			}
		})
	}
}

func TestMergeGeoSiteCodePreservesCategories(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := writeGeoSiteMap(path, map[string][]string{
		"YOUTUBE": {"domain:youtube.com", "full:youtu.be"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mergeGeoSiteCode(path, "OPENAI", []string{"domain:openai.com"}); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var list geodata.GeoSiteList
	if err := proto.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	categories := map[string]int{}
	for _, entry := range list.Entry {
		categories[entry.Code] = len(entry.Domain)
	}
	if categories["YOUTUBE"] != 2 || categories["OPENAI"] != 1 {
		t.Fatalf("categories were lost: %+v", categories)
	}
}

func TestRuntimeCompileOptionsPreserveRedirect(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "ctl.sock")
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte("redirect\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if opt := runtimeCompileOptions(sockPath, "lists"); !opt.UseRedirect || opt.ListsDir != "lists" {
		t.Fatalf("redirect mode was not preserved: %+v", opt)
	}
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte("tproxy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if opt := runtimeCompileOptions(sockPath, "lists"); opt.UseRedirect {
		t.Fatal("tproxy mode unexpectedly became redirect")
	}
}

func TestDNSHasIPv4AndIPv6Inbounds(t *testing.T) {
	st := DefaultState()
	st.Routes = nil
	st.Subs[0].Servers = []ServerNode{{
		ID: "only", Proto: "VLESS", Address: "192.0.2.10", Port: 443,
		UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none",
	}}
	st.ServerID = "only"
	for _, tc := range []struct {
		name             string
		routed, disabled bool
	}{
		{"IPv6 DNS remains available with IPv4-only routing", false, false},
		{"router-wide switch overrides IPv6 routing", true, true},
		{"restoring IPv6 reuses the routing preference", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st.IPv6, st.routerIPv6Off = tc.routed, tc.disabled
			lists := t.TempDir()
			cfg, err := BuildCoreConfig(st, CompileOptions{ListsDir: lists, UseRedirect: true})
			if err != nil {
				t.Fatal(err)
			}
			found := make(map[string]bool)
			for _, inbound := range cfg.Inbound {
				found[inbound.Tag] = true
			}
			if !found["in-dns"] || found["in-dns6"] == tc.disabled {
				t.Fatalf("unexpected DNS inbounds: %v", found)
			}
			dns, _ := buildDNSAndRoutingInputs(st, st.ActiveServer(), lists)
			want := appdns.QueryStrategy_USE_IP4
			if tc.routed && !tc.disabled {
				want = appdns.QueryStrategy_USE_IP
			}
			if dns.QueryStrategy != want || st.IPv6 != tc.routed {
				t.Fatalf("unexpected DNS strategy or altered routing preference: %v, %v", dns.QueryStrategy, st.IPv6)
			}
		})
	}
}

func TestRouterRuleTagsUniqueForMixedSubscription(t *testing.T) {
	st := DefaultState()
	st.Routes = nil
	st.Subs[0].Servers = []ServerNode{
		{ID: "domain", Address: "proxy.example.com"},
		{ID: "ip", Address: "192.0.2.10"},
	}
	cfg := buildRouterConfig(st, &st.Subs[0].Servers[0], t.TempDir())
	seen := make(map[string]bool)
	serverRules := 0
	for _, rule := range cfg.Rule {
		if rule.RuleTag == "" {
			continue
		}
		if seen[rule.RuleTag] {
			t.Fatalf("duplicate rule tag %q", rule.RuleTag)
		}
		seen[rule.RuleTag] = true
		if rule.RuleTag == "Сервер прокси" || rule.RuleTag == "Сервер прокси #2" {
			serverRules++
		}
	}
	if serverRules != 2 {
		t.Fatalf("expected separate IP and domain bypass rules, got %d", serverRules)
	}
}

func TestRedirectFirewallKeepsKillSwitch(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "openwrt", "files", "usr", "libexec", "keqwrt", "firewall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(b, []byte("\telse\n\t\tPROXY_DEV_RED"))
	if start < 0 {
		t.Fatal("redirect firewall branch not found")
	}
	branch := b[start:]
	end := bytes.Index(branch, []byte("\n\tfi\n"))
	if end < 0 {
		t.Fatal("end of redirect firewall branch not found")
	}
	branch = branch[:end]
	if !bytes.Contains(branch, []byte("chain forward_guard")) || !bytes.Contains(branch, []byte("$KS_RULE")) {
		t.Fatal("redirect firewall branch has no kill switch")
	}
	if !bytes.Contains(b, []byte("meta nfproto ipv6 udp dport 53 redirect")) || !bytes.Contains(b, []byte("meta nfproto ipv6 tcp dport 53 redirect")) {
		t.Fatal("IPv6 DNS bypasses the hijack chain")
	}
	if !bytes.Contains(b, []byte("HW_SAVE=/etc/keqwrt/hw_offload_paused")) || !bytes.Contains(b, []byte("KEQWRT_FROM_RELOAD")) {
		t.Fatal("hardware offload state persistence or reload loop guard missing")
	}
	if !bytes.Contains(b, []byte("KS_V6")) || !bytes.Contains(b, []byte("DIRECT_MAC_RULE")) {
		t.Fatal("IPv6 kill switch or MAC device bypass missing")
	}
}

func TestHotReloadAndRAMSnapshotsWithoutStateChurn(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "kw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)

	statePath := filepath.Join(shortDir, "state.json")
	listsDir := filepath.Join(shortDir, "lists")
	sockPath := filepath.Join(shortDir, "ctl.sock")

	st := DefaultState()
	st.VpnOn = true
	st.Subs[0].Servers = []ServerNode{{
		ID: "s1", Name: "Node1", Proto: "VLESS", Address: "127.0.0.1", Port: 443,
		UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none",
	}}
	st.ServerID = "s1"
	if err := SaveState(statePath, st); err != nil {
		t.Fatal(err)
	}

	cfg, err := BuildCoreConfig(st, CompileOptions{ListsDir: listsDir, UseRedirect: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Inbound = nil
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	rt, err := StartDaemonRuntime(inst, sockPath, statePath, listsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// 1. Live poll.json and overview.json snapshots are written immediately in RAM dir
	if _, err := os.Stat(filepath.Join(shortDir, "poll.json")); err != nil {
		t.Fatalf("expected poll.json snapshot in run dir: %v", err)
	}
	overviewPath := filepath.Join(shortDir, "overview.json")
	overviewBefore, err := os.Stat(overviewPath)
	if err != nil {
		t.Fatalf("expected overview.json snapshot in run dir: %v", err)
	}
	rt.writeOverviewSnapshot()
	if info, err := os.Stat(overviewPath); err != nil || !os.SameFile(overviewBefore, info) {
		t.Fatalf("unchanged overview was rewritten: %v", err)
	}

	// 2. Adding a rule hot-reloads the running daemon and answers check_domain over socket
	if _, err := HandleRPC("add_rule", []byte(`{"target":"instant-hot.example","out":"proxy"}`), statePath, listsDir, sockPath); err != nil {
		t.Fatalf("HandleRPC add_rule: %v", err)
	}
	rule, verdict, ok := QueryDaemonCheckDomain(sockPath, "sub.instant-hot.example")
	if !ok || rule != "instant-hot.example" || verdict != "proxy" {
		t.Fatalf("daemon socket check-domain failed after hot-reload: ok=%v rule=%q verdict=%q", ok, rule, verdict)
	}

	// 3. Updating ping cache in RAM does not rewrite state.json on flash
	infoBefore, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	UpdatePingsCache(sockPath, nil, map[string]PingOutcome{"s1": {Ms: 42, OK: true}})
	infoAfter, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatalf("ping cache update unexpectedly rewrote state.json on flash")
	}
	fullAny, err := HandleRPC("get_overview", nil, statePath, listsDir, sockPath)
	if err != nil {
		t.Fatal(err)
	}
	full := fullAny.(FullViewResponse)
	if full.State.Subs[0].Servers[0].Ping == nil || *full.State.Subs[0].Servers[0].Ping != 42 {
		t.Fatalf("expected RAM ping 42ms merged into overview, got %+v", full.State.Subs[0].Servers[0].Ping)
	}
	rt.writeOverviewSnapshot()
	rawOverview, err := os.ReadFile(overviewPath)
	if err != nil {
		t.Fatal(err)
	}
	var overview overviewData
	if err := json.Unmarshal(rawOverview, &overview); err != nil {
		t.Fatal(err)
	}
	if ping := overview.State.Subs[0].Servers[0].Ping; ping == nil || *ping != 42 {
		t.Fatalf("overview did not refresh after ping update: %v", ping)
	}

	// 4. Concurrent ModifyState calls serialize cleanly without losing updates
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = HandleRPC("set_device", []byte(`{"id":"aa:bb:cc:dd:ee:01","mode":"direct"}`), statePath, listsDir, sockPath)
	}()
	go func() {
		defer wg.Done()
		_, _ = HandleRPC("set_settings", []byte(`{"dnsProxy":"https://9.9.9.9/dns-query"}`), statePath, listsDir, sockPath)
	}()
	wg.Wait()

	finalSt, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if finalSt.DevModes["aa:bb:cc:dd:ee:01"] != "direct" || finalSt.DnsProxy != "https://9.9.9.9/dns-query" {
		t.Fatalf("concurrent RPC lost state changes: devModes=%v dnsProxy=%s", finalSt.DevModes, finalSt.DnsProxy)
	}
}

func TestServiceMemoryLimitsAndOverviewFastPath(t *testing.T) {
	initBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "openwrt", "files", "etc", "init.d", "keqwrt"))
	if err != nil {
		t.Fatal(err)
	}
	calcIdx := bytes.Index(initBytes, []byte("calc_mem_mb()"))
	if calcIdx < 0 {
		t.Fatal("calc_mem_mb function not found in init.d/keqwrt")
	}
	calcBody := initBytes[calcIdx:]
	if endIdx := bytes.Index(calcBody, []byte("\n}\n")); endIdx > 0 {
		calcBody = calcBody[:endIdx]
	}
	if bytes.Contains(calcBody, []byte("echo 0")) {
		t.Fatal("calc_mem_mb still leaves GOMEMLIMIT unbounded (echo 0) on >=512 MB routers")
	}
	if !bytes.Contains(initBytes, []byte(`limits nofile="32768 32768"`)) || !bytes.Contains(initBytes, []byte("respawn 3600 5 0")) {
		t.Fatal("init.d/keqwrt missing raised nofile limit or unlimited respawn recovery")
	}
	if !bytes.Contains(initBytes, []byte("sync_clock_once")) || !bytes.Contains(initBytes, []byte("clock_synced")) {
		t.Fatal("init.d/keqwrt missing once-per-boot clock sync guard")
	}

	rpcdBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "openwrt", "files", "usr", "libexec", "rpcd", "luci.keqwrt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rpcdBytes, []byte(`"$2" = "get_overview"`)) || !bytes.Contains(rpcdBytes, []byte("$RUN_DIR/overview.json")) {
		t.Fatal("luci.keqwrt missing RAM overview.json fast path")
	}
}

func TestBadProxyDNSIsRejectedBeforeSaving(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	if err := SaveState(statePath, DefaultState()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"localhost", "https+local://1.1.1.1/dns-query"} {
		payload := []byte(`{"dnsProxy":"` + bad + `"}`)
		if _, err := HandleRPC("set_settings", payload, statePath, dir, filepath.Join(dir, "ctl.sock")); err == nil {
			t.Errorf("%s accepted", bad)
		}
		st, err := LoadState(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if st.DnsProxy != DefaultState().DnsProxy {
			t.Errorf("%s saved", st.DnsProxy)
		}
	}
}
