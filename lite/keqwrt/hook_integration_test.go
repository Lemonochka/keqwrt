package keqwrt

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	approuter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/serial/ext"
)

type testHookProvider struct {
	open       bool
	cfgCalls   int
	lastConfig string
}

func (p *testHookProvider) Reset(raw []byte) {
	p.cfgCalls++
	p.lastConfig = string(raw)
	p.open = len(raw) > 0
}

func (p *testHookProvider) Ready() bool { return p.open }

func (p *testHookProvider) Has(isIP bool, _, code string) bool {
	if !p.open {
		return false
	}
	if isIP {
		switch strings.ToUpper(code) {
		case "RU", "REFILTER", "IR", "TELEGRAM", "ARVANCLOUD", "DERAKCLOUD", "IRANSERVER", "PARSPACK",
			"AWS", "CLOUDFLARE", "DISCORD", "WHATSAPP",
			"STEAM", "EPIC", "RIOT", "ROBLOX", "BLIZZARD", "EA", "UBISOFT", "PLAYSTATION", "XBOX":
			return true
		}
		return false
	}
	switch strings.ToUpper(code) {
	case "ADS", "RU-DIRECT", "REFILTER", "IR", "RU-WHITELIST", "RU-GEOBLOCK", "AI", "STREAMING",
		"MESSAGING", "SOCIAL", "GAMING", "BANKS", "GOSUSLUGI", "DEV", "TORRENT",
		"YOUTUBE", "DISCORD", "TELEGRAM", "META", "GOOGLE":
		return true
	}
	return false
}

func (p *testHookProvider) MatchKey(_, code, _ string) (func(string) bool, bool) {
	if !p.open {
		return nil, false
	}
	switch strings.ToUpper(code) {
	case "AI":
		return func(s string) bool { return strings.HasSuffix(s, "chatgpt.com") }, true
	case "MESSAGING":
		return func(s string) bool { return strings.HasSuffix(s, "telegram.org") }, true
	case "BANKS":
		return func(s string) bool { return strings.HasSuffix(s, "sberbank.ru") }, true
	case "GOSUSLUGI":
		return func(s string) bool { return strings.HasSuffix(s, "gosuslugi.ru") }, true
	case "ADS":
		return func(s string) bool { return strings.HasSuffix(s, "doubleclick.net") }, true
	case "REFILTER":
		return func(s string) bool { return strings.HasSuffix(s, "youtube.com") }, true
	case "RU-DIRECT", "RU-WHITELIST":
		return func(s string) bool { return strings.HasSuffix(s, ".ru") }, true
	case "RU-GEOBLOCK":
		return func(s string) bool { return strings.HasSuffix(s, "amd.com") }, true
	case "TORRENT":
		return func(s string) bool { return strings.HasSuffix(s, "rutracker.org") }, true
	default:
		if p.Has(false, "", code) {
			return func(string) bool { return false }, true
		}
		return nil, false
	}
}

func (p *testHookProvider) MatchAddr(_, code string) (func(netip.Addr) bool, bool) {
	if !p.open {
		return nil, false
	}
	switch strings.ToUpper(code) {
	case "RU":
		pfx := netip.MustParsePrefix("77.88.0.0/16")
		return pfx.Contains, true
	case "TELEGRAM":
		pfx := netip.MustParsePrefix("149.154.160.0/20")
		return pfx.Contains, true
	case "DISCORD":
		pfx := netip.MustParsePrefix("66.22.196.0/22")
		return pfx.Contains, true
	case "STEAM":
		pfx := netip.MustParsePrefix("155.133.248.0/24")
		return pfx.Contains, true
	case "EPIC":
		pfx := netip.MustParsePrefix("5.42.160.0/19")
		return pfx.Contains, true
	case "AWS":
		pfx := netip.MustParsePrefix("52.94.76.0/24")
		return pfx.Contains, true
	default:
		if p.Has(true, "", code) {
			return func(netip.Addr) bool { return false }, true
		}
		return nil, false
	}
}

func (p *testHookProvider) Put(string, []string, []netip.Addr, uint32) {}
func (p *testHookProvider) Eval(ext.Frame) (uint8, string, ext.Cursor) {
	return ext.Mode0, "", nil
}
func (p *testHookProvider) Wrap(c net.Conn, _ string, _ netip.Addr, _ func()) net.Conn {
	return c
}
func (p *testHookProvider) Note(string, netip.Addr, error) {}
func (p *testHookProvider) Exec([]string) (bool, int)      { return false, 0 }

func TestFilelessHookProviderZeroDatFilesAndFlagCaching(t *testing.T) {
	prov := &testHookProvider{}
	ext.Bind(prov)
	BuildRuntimeHookConfig = func(flags uint16, serverHost string) []byte {
		return []byte(fmt.Sprintf("flags=%04x;host=%s", flags, serverHost))
	}
	ResetRoutingEngineCacheForTest()
	t.Cleanup(func() {
		ext.Bind(nil)
		BuildRuntimeHookConfig = nil
		ResetRoutingEngineCacheForTest()
	})

	emptyDir := t.TempDir()
	t.Setenv("xray.location.asset", emptyDir)
	t.Setenv("XRAY_LOCATION_ASSET", emptyDir)

	if err := EnsureListsDir(emptyDir); err != nil {
		t.Fatalf("EnsureListsDir: %v", err)
	}
	if err := UpdateMicroLists(emptyDir, DefaultState()); err != nil {
		t.Fatalf("UpdateMicroLists: %v", err)
	}
	entries, err := os.ReadDir(emptyDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 .dat files created on disk when provider is active, got %d", len(entries))
	}

	st := DefaultState()
	st.VpnOn = true
	st.Subs[0].Servers = []ServerNode{{
		ID:       "srv_main",
		Name:     "Main",
		Proto:    "VLESS",
		Address:  "198.51.100.5",
		Port:     443,
		UUID:     "5c7bd1be-afa2-47a6-ace3-e2ba79625a39",
		Security: "tls",
		SNI:      "example.com",
	}}
	st.ServerID = "srv_main"

	ConfigureRoutingEngine(st)
	callsAfterFirst := prov.cfgCalls
	if !strings.Contains(prov.lastConfig, "flags=0021;host=198.51.100.5") {
		t.Fatalf("unexpected hook config: %s", prov.lastConfig)
	}

	// Second call with identical flags must hit cache and avoid redundant unpacks.
	ConfigureRoutingEngine(st)
	if prov.cfgCalls != callsAfterFirst {
		t.Fatalf("expected cached ConfigureRoutingEngine call, got %d -> %d", callsAfterFirst, prov.cfgCalls)
	}

	// Enabling ads preset + torrent block must update flags (0x0001 | 0x0002 | 0x0010 | 0x0020 = 0x0033).
	for i := range st.Routes {
		if st.Routes[i].PresetID == "ads" {
			st.Routes[i].On = true
		}
	}
	st.Routes = append(st.Routes,
		RouteEntry{
			ID:     "r_tor",
			Kind:   "rule",
			Target: "cat:torrent",
			Out:    "block",
			On:     true,
		},
		RouteEntry{
			ID:     "r_msg",
			Name:   "Мессенджеры",
			Kind:   "rule",
			Target: "cat:messengers",
			Out:    "proxy",
			On:     true,
		},
		RouteEntry{
			ID:     "r_games",
			Name:   "Игры",
			Kind:   "rule",
			Target: "cat:gaming",
			Out:    "proxy",
			On:     true,
		},
	)
	ConfigureRoutingEngine(st)
	if !strings.Contains(prov.lastConfig, "flags=0033;host=198.51.100.5") {
		t.Fatalf("expected updated flags=0033, got %s", prov.lastConfig)
	}

	if rule, verdict := CheckDomainMatch(st, emptyDir, "66.22.196.10"); rule != "Мессенджеры" || verdict != "proxy" {
		t.Fatalf("CheckDomainMatch(66.22.196.10 Discord voice IP) = %q / %q", rule, verdict)
	}
	if rule, verdict := CheckDomainMatch(st, emptyDir, "155.133.248.34"); rule != "Игры" || verdict != "proxy" {
		t.Fatalf("CheckDomainMatch(155.133.248.34 Steam UDP IP) = %q / %q", rule, verdict)
	}
	if rule, verdict := CheckDomainMatch(st, emptyDir, "5.42.160.10"); rule != "Игры" || verdict != "proxy" {
		t.Fatalf("CheckDomainMatch(5.42.160.10 Epic/Fortnite UDP IP) = %q / %q", rule, verdict)
	}
	if lists := InspectMatchingLists(emptyDir, "", "52.94.76.5"); !strings.Contains(lists, "geoip:aws") {
		t.Fatalf("InspectMatchingLists(52.94.76.5) = %q, want geoip:aws", lists)
	}

	if rule, verdict := CheckDomainMatch(st, emptyDir, "youtube.com"); rule != "Заблокировано в РФ (Re-filter)" || verdict != "proxy" {
		t.Fatalf("CheckDomainMatch(youtube.com) = %q / %q", rule, verdict)
	}
	if rule, verdict := CheckDomainMatch(st, emptyDir, "doubleclick.net"); rule != "Реклама и трекеры" || verdict != "block" {
		t.Fatalf("CheckDomainMatch(doubleclick.net) = %q / %q", rule, verdict)
	}

	cfg, err := BuildCoreConfig(st, CompileOptions{ListsDir: emptyDir})
	if err != nil {
		t.Fatalf("BuildCoreConfig without .dat files failed: %v", err)
	}
	var routerCfg *approuter.Config
	for _, app := range cfg.App {
		if inst, err := app.GetInstance(); err == nil {
			if rc, ok := inst.(*approuter.Config); ok {
				routerCfg = rc
			}
		}
	}
	if routerCfg == nil || len(routerCfg.Rule) == 0 {
		t.Fatalf("expected compiled router rules")
	}
	lastTag := routerCfg.Rule[len(routerCfg.Rule)-1].RuleTag
	if lastTag != "final" {
		t.Fatalf("expected catch-all RuleTag 'final', got %q", lastTag)
	}
	if clean := cleanRuleTag(lastTag); clean != "Всё остальное" {
		t.Fatalf("cleanRuleTag('final') = %q, want 'Всё остальное'", clean)
	}
}
