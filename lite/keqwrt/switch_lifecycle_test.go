package keqwrt

import (
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	approuter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial/ext"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

type simGeoLease struct{ marker byte }

type simActiveState struct {
	lease  *simGeoLease
	active bool
	flags  uint16
	host   string
}

type statefulCapsuleSimProvider struct {
	state atomic.Pointer[simActiveState]
	mu    sync.Mutex
	calls []string
}

func (p *statefulCapsuleSimProvider) activateDirect(flags uint16, srvHost string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	clean := strings.ToLower(strings.Trim(strings.TrimSpace(srvHost), "[] ."))
	p.calls = append(p.calls, fmt.Sprintf("%04x:%s", flags, clean))
	var lease *simGeoLease
	if (flags & 0x0001) != 0 {
		prev := p.state.Load()
		if prev != nil && prev.active && (prev.flags&0x0001) != 0 && prev.lease != nil {
			lease = prev.lease
		} else {
			lease = &simGeoLease{}
		}
	}
	p.state.Store(&simActiveState{
		lease:  lease,
		active: true,
		flags:  flags,
		host:   clean,
	})
	return true
}

func (p *statefulCapsuleSimProvider) deactivate() {
	p.mu.Lock()
	p.state.Store(nil)
	p.mu.Unlock()
}

func (p *statefulCapsuleSimProvider) currentHost() string {
	st := p.state.Load()
	if st == nil {
		return ""
	}
	return st.host
}

func (p *statefulCapsuleSimProvider) Reset(raw []byte) {
	if len(raw) == 0 {
		p.deactivate()
		return
	}
	p.activateDirect(0x0021, string(raw))
}

func (p *statefulCapsuleSimProvider) Ready() bool {
	st := p.state.Load()
	return st != nil && st.active && (st.flags&0x0001) != 0
}

func (p *statefulCapsuleSimProvider) Has(isIP bool, _, code string) bool {
	if !p.Ready() {
		return false
	}
	if isIP {
		switch strings.ToUpper(code) {
		case "PRIVATE", "RU", "REFILTER", "TELEGRAM", "DISCORD", "WHATSAPP", "AWS", "CLOUDFLARE", "STEAM":
			return true
		}
		return false
	}
	switch strings.ToUpper(code) {
	case "RU-DIRECT", "REFILTER", "ADS", "AI", "YOUTUBE", "GOOGLE", "TELEGRAM", "DISCORD", "META":
		return true
	}
	return false
}

func (p *statefulCapsuleSimProvider) MatchKey(_, code, _ string) (func(string) bool, bool) {
	st := p.state.Load()
	if st == nil || !st.active || (st.flags&0x0001) == 0 || st.lease == nil {
		return nil, false
	}
	lease := st.lease
	upper := strings.ToUpper(code)
	if !p.Has(false, "", upper) {
		return nil, false
	}
	return func(domain string) bool {
		cur := p.state.Load()
		if cur == nil || !cur.active || (cur.flags&0x0001) == 0 || cur.lease != lease {
			return false
		}
		d := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
		switch upper {
		case "RU-DIRECT":
			return d == "ya.ru" || strings.HasSuffix(d, ".ya.ru") ||
				strings.HasSuffix(d, ".yandex.net") || strings.HasSuffix(d, ".ru")
		case "REFILTER":
			return d == "chatgpt.com" || strings.HasSuffix(d, ".chatgpt.com") ||
				d == "youtube.com" || strings.HasSuffix(d, ".youtube.com")
		case "ADS":
			return d == "doubleclick.net" || strings.HasSuffix(d, ".doubleclick.net") ||
				d == "an.yandex.ru"
		default:
			return false
		}
	}, true
}

func (p *statefulCapsuleSimProvider) MatchAddr(_, code string) (func(netip.Addr) bool, bool) {
	st := p.state.Load()
	if st == nil || !st.active || (st.flags&0x0001) == 0 || st.lease == nil {
		return nil, false
	}
	lease := st.lease
	upper := strings.ToUpper(code)
	var pfx netip.Prefix
	switch upper {
	case "PRIVATE":
		pfx = netip.MustParsePrefix("192.168.0.0/16")
	case "RU":
		pfx = netip.MustParsePrefix("93.158.134.0/24")
	case "REFILTER":
		pfx = netip.MustParsePrefix("104.18.0.0/16")
	default:
		if p.Has(true, "", upper) {
			return func(netip.Addr) bool { return false }, true
		}
		return nil, false
	}
	return func(ip netip.Addr) bool {
		cur := p.state.Load()
		if cur == nil || !cur.active || (cur.flags&0x0001) == 0 || cur.lease != lease {
			return false
		}
		return pfx.Contains(ip.Unmap())
	}, true
}

func (p *statefulCapsuleSimProvider) Put(string, []string, []netip.Addr, uint32) {}
func (p *statefulCapsuleSimProvider) Eval(ext.Frame) (uint8, string, ext.Cursor) {
	return ext.Mode0, "", nil
}
func (p *statefulCapsuleSimProvider) Wrap(c net.Conn, _ string, _ netip.Addr, _ func()) net.Conn {
	return c
}
func (p *statefulCapsuleSimProvider) Note(string, netip.Addr, error) {}
func (p *statefulCapsuleSimProvider) Exec([]string) (bool, int)      { return false, 0 }

type testRouteCtx struct {
	inTag  string
	domain string
	ips    []xnet.IP
	port   xnet.Port
	netw   xnet.Network
}

func (c testRouteCtx) GetInboundTag() string            { return c.inTag }
func (c testRouteCtx) GetSourceIPs() []xnet.IP          { return []xnet.IP{xnet.ParseIP("192.168.1.50")} }
func (c testRouteCtx) GetSourcePort() xnet.Port         { return 52000 }
func (c testRouteCtx) GetTargetDomain() string          { return c.domain }
func (c testRouteCtx) GetTargetIPs() []xnet.IP          { return c.ips }
func (c testRouteCtx) GetTargetPort() xnet.Port         { return c.port }
func (c testRouteCtx) GetLocalIPs() []xnet.IP           { return nil }
func (c testRouteCtx) GetLocalPort() xnet.Port          { return 0 }
func (c testRouteCtx) GetNetwork() xnet.Network         { return c.netw }
func (c testRouteCtx) GetProtocol() string              { return "tls" }
func (c testRouteCtx) GetUser() string                  { return "" }
func (c testRouteCtx) GetVlessRoute() xnet.Port         { return 0 }
func (c testRouteCtx) GetAttributes() map[string]string { return nil }
func (c testRouteCtx) GetSkipDNSResolve() bool          { return true }

func TestLiveServerSwitchPreservesGeoMatchersAndGuardsNegatedGeoIP(t *testing.T) {
	sim := &statefulCapsuleSimProvider{}
	prevProv, prevAct, prevBuild := ext.Default, ActivateRuntimeHook, BuildRuntimeHookConfig
	ext.Bind(sim)
	ActivateRuntimeHook = sim.activateDirect
	BuildRuntimeHookConfig = nil
	ResetRoutingEngineCacheForTest()
	t.Cleanup(func() {
		ext.Bind(prevProv)
		ActivateRuntimeHook = prevAct
		BuildRuntimeHookConfig = prevBuild
		ResetRoutingEngineCacheForTest()
	})

	shortDir, err := os.MkdirTemp("", "kwsw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)

	listsDir := filepath.Join(shortDir, "lists")
	statePath := filepath.Join(shortDir, "state.json")
	sockPath := filepath.Join(shortDir, "ctl.sock")
	cfgPath := filepath.Join(shortDir, "config.pb")
	t.Setenv("xray.location.asset", listsDir)
	t.Setenv("XRAY_LOCATION_ASSET", listsDir)

	st := DefaultState()
	st.VpnOn = true
	st.FinalOut = "proxy"
	st.DnsDirect = "127.0.0.1"
	st.DnsProxy = "127.0.0.1"
	for i := range st.Routes {
		if st.Routes[i].PresetID == "ads" {
			st.Routes[i].On = true
		}
	}
	st.Subs[0].Servers = []ServerNode{
		{
			ID:         "de_1",
			Name:       "Germany | DE | Vless",
			Proto:      "VLESS",
			Address:    "de.example.org",
			Port:       443,
			UUID:       "5c7bd1be-afa2-47a6-ace3-e2ba79625a39",
			Encryption: "none",
			Security:   "tls",
			SNI:        "de.example.org",
		},
		{
			ID:         "fi_1",
			Name:       "Finland | FI | Vless",
			Proto:      "VLESS",
			Address:    "fi.example.org.",
			Port:       443,
			UUID:       "5c7bd1be-afa2-47a6-ace3-e2ba79625a39",
			Encryption: "none",
			Security:   "tls",
			SNI:        "fi.example.org",
		},
	}
	st.ServerID = "de_1"
	if err := SaveState(statePath, st); err != nil {
		t.Fatal(err)
	}
	if err := CompileConfigFile(st, cfgPath, CompileOptions{ListsDir: listsDir, SockPath: sockPath, UseRedirect: true}); err != nil {
		t.Fatalf("CompileConfigFile: %v", err)
	}
	cfg, err := BuildCoreConfig(st, CompileOptions{ListsDir: listsDir, SockPath: sockPath, UseRedirect: true})
	if err != nil {
		t.Fatalf("BuildCoreConfig: %v", err)
	}
	// Strip dokodemo inbounds so test doesn't bind privileged/fixed router ports.
	cfg.Inbound = nil
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start: %v", err)
	}
	defer inst.Close()

	rt, err := StartDaemonRuntime(inst, sockPath, statePath, listsDir)
	if err != nil {
		t.Fatalf("StartDaemonRuntime: %v", err)
	}
	defer rt.Close()

	routerFeat, ok := inst.GetFeature(routing.RouterType()).(*approuter.Router)
	if !ok || routerFeat == nil {
		t.Fatal("approuter.Router unavailable")
	}

	assertRouting := func(phase string) {
		t.Helper()
		// 1. an.yandex.ru MUST hit Ads -> block (higher priority than Russian websites -> direct)
		rAd, err := routerFeat.PickRoute(testRouteCtx{
			inTag: "in-tproxy", domain: "an.yandex.ru", port: 443, netw: xnet.Network_TCP,
		})
		if err != nil || rAd.GetOutboundTag() != "block" {
			t.Fatalf("[%s] an.yandex.ru outbound=%v err=%v, want block", phase, rAd, err)
		}
		// 2. favicon.yandex.net (93.158.134.36) MUST hit Russian websites -> direct (exact user screenshot scenario!)
		rYandex, err := routerFeat.PickRoute(testRouteCtx{
			inTag:  "in-tproxy",
			domain: "favicon.yandex.net",
			ips:    []xnet.IP{xnet.ParseIP("93.158.134.36")},
			port:   443,
			netw:   xnet.Network_TCP,
		})
		if err != nil || rYandex.GetOutboundTag() != "direct" || !strings.Contains(rYandex.GetRuleTag(), "Российские сайты") {
			t.Fatalf("[%s] favicon.yandex.net got tag=%q rule=%q err=%v, want direct / Российские сайты",
				phase, rYandex.GetOutboundTag(), rYandex.GetRuleTag(), err)
		}
		// 3. Pure IP 93.158.134.36 without domain MUST also hit geoip:ru -> direct
		rRuIP, err := routerFeat.PickRoute(testRouteCtx{
			inTag: "in-tproxy",
			ips:   []xnet.IP{xnet.ParseIP("93.158.134.36")},
			port:  443,
			netw:  xnet.Network_UDP,
		})
		if err != nil || rRuIP.GetOutboundTag() != "direct" {
			t.Fatalf("[%s] 93.158.134.36 IP-only got tag=%q rule=%q err=%v, want direct",
				phase, rRuIP.GetOutboundTag(), rRuIP.GetRuleTag(), err)
		}
		// 4. chatgpt.com MUST hit Blocked in RU -> proxy (not fall through to final)
		rAI, err := routerFeat.PickRoute(testRouteCtx{
			inTag: "in-tproxy", domain: "chatgpt.com", port: 443, netw: xnet.Network_TCP,
		})
		if err != nil || rAI.GetOutboundTag() != "proxy" || rAI.GetRuleTag() == "final" {
			t.Fatalf("[%s] chatgpt.com got tag=%q rule=%q err=%v, want proxy via Refilter rule",
				phase, rAI.GetOutboundTag(), rAI.GetRuleTag(), err)
		}
	}

	assertRouting("initial-DE")

	// Mark Finland temporarily Dead in pings.json AND remove config.pb once to test both P0 switch invariants:
	UpdatePingsCache(sockPath, nil, map[string]PingOutcome{
		"de_1": {OK: true, Ms: 35},
		"fi_1": {OK: false},
	})

	// Manual switch to Finland while fi_1 is marked Dead in pings.json:
	// MUST keep fi_1 in state, outbound, hook, and config.pb (never silently fail back to de_1),
	// AND all live geosite/geoip matchers MUST keep matching!
	if _, err := ModifyState(statePath, func(s *State) error {
		s.ServerID = "fi_1"
		s.AutoSubID = ""
		s.Auto = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !RequestDaemonSwitch(sockPath) {
		t.Fatal("RequestDaemonSwitch to fi_1 failed")
	}
	if gotHost := sim.currentHost(); gotHost != "fi.example.org" {
		t.Fatalf("capsule hook host after switch to Finland = %q, want fi.example.org", gotHost)
	}
	pbBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Both server names can be present in bootstrap rules regardless of selection.
	var persisted core.Config
	if err := proto.Unmarshal(pbBytes, &persisted); err != nil {
		t.Fatalf("config.pb decode: %v", err)
	}
	nProxy := 0
	for _, ob := range persisted.GetOutbound() {
		if ob.GetTag() != "proxy" {
			continue
		}
		nProxy++
		if ob.GetProxySettings() == nil {
			t.Fatal("proxy settings missing")
		}
		raw, err := ob.GetProxySettings().GetInstance()
		if err != nil {
			t.Fatalf("proxy settings: %v", err)
		}
		v, ok := raw.(*vlessout.Config)
		if !ok {
			t.Fatalf("unexpected proxy type %T", raw)
		}
		target := v.GetVnext()
		if strings.TrimSuffix(target.GetAddress().GetDomain(), ".") != "fi.example.org" || target.GetPort() != 443 {
			t.Fatal("config.pb proxy must select fi.example.org:443")
		}
	}
	if nProxy != 1 {
		t.Fatalf("config.pb proxy count = %d, want 1", nProxy)
	}
	manual, err := LoadState(statePath)
	if err != nil || manual == nil || manual.ServerID != "fi_1" {
		t.Fatalf("manual Finland selection not persisted: %v", err)
	}
	assertRouting("after-switch-Finland")

	// Also verify absent config.pb still updates capsule hook when switching back to de_1:
	if err := os.Remove(cfgPath); err != nil {
		t.Fatalf("remove config.pb: %v", err)
	}
	if _, err := ModifyState(statePath, func(s *State) error {
		s.ServerID = "de_1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !RequestDaemonSwitch(sockPath) {
		t.Fatal("RequestDaemonSwitch back to de_1 without config.pb failed")
	}
	if gotHost := sim.currentHost(); gotHost != "de.example.org" {
		t.Fatalf("capsule hook host without config.pb = %q, want de.example.org", gotHost)
	}
	assertRouting("after-return-DE-without-pb")

	// Diagnostic read-only check (/check-domain and InspectMatchingLists) MUST NOT mutate hook host:
	if rule, verd, ok := QueryDaemonCheckDomain(sockPath, "favicon.yandex.net"); !ok || verd != "direct" || !strings.Contains(rule, "Российские") {
		t.Fatalf("QueryDaemonCheckDomain(favicon.yandex.net) = %q / %q / %v", rule, verd, ok)
	}
	if lists := InspectMatchingLists(listsDir, "favicon.yandex.net", "93.158.134.36"); !strings.Contains(lists, "ru") || !strings.Contains(lists, "geoip:ru") {
		t.Fatalf("InspectMatchingLists = %q, want ru, geoip:ru", lists)
	}
	if gotHost := sim.currentHost(); gotHost != "de.example.org" {
		t.Fatalf("diagnostic calls mutated hook host to %q", gotHost)
	}

	// Stale watchdog completion after manual switch (AutoSubID == "") MUST NOT overwrite manual ServerID:
	wd := newAutoWatchdog(rt)
	wd.persistOutcomes(map[string]PingOutcome{"fi_1": {OK: true, Ms: 20}}, "manual", "fi_1", "", rt.appliedEpoch.Load(), "fi_1", "", true)
	afterSt, err := LoadState(statePath)
	if err != nil || afterSt.ServerID != "de_1" {
		t.Fatalf("stale watchdog outcome overwrote manual ServerID to %q", afterSt.ServerID)
	}

	// Negated !geoip:ru matcher MUST NOT evaluate true when provider is deactivated!
	negRules, err := geodata.ParseIPRules([]string{"!geoip:ru"})
	if err != nil {
		t.Fatalf("ParseIPRules(!geoip:ru): %v", err)
	}
	negMatcher, err := geodata.IPReg.BuildIPMatcher(negRules)
	if err != nil {
		t.Fatalf("BuildIPMatcher(!geoip:ru): %v", err)
	}
	if negMatcher.Match(xnet.ParseIP("93.158.134.36")) {
		t.Fatal("93.158.134.36 is RU, must not match !geoip:ru while active")
	}
	if !negMatcher.Match(xnet.ParseIP("8.8.8.8")) {
		t.Fatal("8.8.8.8 is non-RU, must match !geoip:ru while active")
	}
	sim.deactivate()
	if negMatcher.Match(xnet.ParseIP("93.158.134.36")) || negMatcher.Match(xnet.ParseIP("8.8.8.8")) {
		t.Fatal("deactivated !geoip:ru matcher must fail closed (false), never match-all (true)!")
	}
}

func TestStandaloneImplicitReactivationAndAllTrafficPrecedence(t *testing.T) {
	sim := &statefulCapsuleSimProvider{}
	prevProv, prevAct, prevBuild := ext.Default, ActivateRuntimeHook, BuildRuntimeHookConfig
	ext.Bind(sim)
	ActivateRuntimeHook = sim.activateDirect
	BuildRuntimeHookConfig = nil
	ResetRoutingEngineCacheForTest()
	t.Cleanup(func() {
		ext.Bind(prevProv)
		ActivateRuntimeHook = prevAct
		BuildRuntimeHookConfig = prevBuild
		ResetRoutingEngineCacheForTest()
	})

	st := DefaultState()
	st.Subs[0].Servers = []ServerNode{{ID: "a", Address: "a.example"}}
	st.ServerID = "a"

	ConfigureRoutingEngine(st)
	if sim.currentHost() != "a.example" {
		t.Fatalf("initial host = %q, want a.example", sim.currentHost())
	}

	// Simulate provider losing readiness in standalone CLI, followed by nil fallback then real server configure:
	sim.deactivate()
	if !ensureRoutingEngineOpen() || sim.currentHost() != "127.0.0.1" {
		t.Fatalf("expected standalone fallback activation on 127.0.0.1, got %q", sim.currentHost())
	}
	ConfigureRoutingEngine(st)
	if sim.currentHost() != "a.example" {
		t.Fatalf("ConfigureRoutingEngine(a) was skipped after 127.0.0.1 fallback! host=%q", sim.currentHost())
	}

	// Unconditional AllTraffic rule above domain rules must win in CheckDomainMatch:
	st.Routes = []RouteEntry{
		{ID: "r_all", Kind: "rule", Name: "Весь трафик тест", AllTraffic: true, Out: "block", On: true},
		{ID: "r_yt", Kind: "rule", Name: "YouTube", Target: "youtube.com", Out: "proxy", On: true},
	}
	rule, verd := CheckDomainMatch(st, t.TempDir(), "youtube.com")
	if rule != "Весь трафик тест" || verd != "block" {
		t.Fatalf("CheckDomainMatch skipped unconditional AllTraffic: got %q / %q", rule, verd)
	}

	// Concurrent /switch, /reload, /check-domain: handler and state stress only
	// (no live core.Instance; the integration test above exercises the router).
	d := t.TempDir()
	stPath := filepath.Join(d, "state.json")
	skPath := filepath.Join(d, "ctl.sock")
	st.Subs[0].Servers = []ServerNode{
		{ID: "a", Address: "a.example", Port: 443, Proto: "VLESS", UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none"},
		{ID: "b", Address: "b.example", Port: 443, Proto: "VLESS", UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none"},
	}
	st.VpnOn = true
	if err := SaveState(stPath, st); err != nil {
		t.Fatal(err)
	}
	rt := &DaemonRuntime{
		statePath: stPath,
		sockPath:  skPath,
		listsDir:  d,
		stopCh:    make(chan struct{}),
	}
	rt.appliedEpoch.Store(1)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := ModifyState(stPath, func(s *State) error {
					if (id+i)%2 == 0 {
						s.ServerID = "a"
					} else {
						s.ServerID = "b"
					}
					return nil
				}); err != nil {
					t.Errorf("ModifyState: %v", err)
					return
				}
				w := httptest.NewRecorder()
				rt.handleSwitch(w, nil)
				if w.Code != 200 {
					t.Errorf("/switch returned %d", w.Code)
					return
				}
				reload := httptest.NewRecorder()
				rt.handleReload(reload, httptest.NewRequest("POST", "http://unix/reload", nil))
				if reload.Code != 200 {
					t.Errorf("/reload returned %d", reload.Code)
					return
				}
				rReq := httptest.NewRequest("GET", "http://unix/check-domain?q=ya.ru", nil)
				w2 := httptest.NewRecorder()
				rt.handleCheckDomain(w2, rReq)
				if w2.Code != 200 || !strings.Contains(w2.Body.String(), `"verdict":"block"`) {
					t.Errorf("/check-domain expected 200 and block, got %d: %s", w2.Code, w2.Body.String())
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
