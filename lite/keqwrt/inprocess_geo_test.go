package keqwrt

import (
	"encoding/json"

	"net/http/httptest"

	"os"
	"path/filepath"
	"strings"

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

func TestInProcessSwitchPreservesGeoMatchersAndGuardsNegatedGeoIP(t *testing.T) {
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

	rt := &DaemonRuntime{instance: inst, sockPath: sockPath, statePath: statePath, listsDir: listsDir, active: make(map[uint64]*trackedItem), namesWakeCh: make(chan struct{}, 1), stopCh: make(chan struct{})}
	rt.exitProbing.Store(true)
	rt.appliedEpoch.Store(1)
	hookOwnedByDaemon.Store(true)
	if _, err := ConfigureRoutingEngineChecked(st); err != nil {
		t.Fatal(err)
	}
	rt.appliedPlanSig = computeRoutingPlanSignature(st, st.ActiveServer())
	RequestDaemonSwitch := func(string) bool {
		w := httptest.NewRecorder()
		rt.handleSwitch(w, nil)
		if w.Code != 200 {
			t.Log(w.Body.String())
		}
		return w.Code == 200
	}
	QueryDaemonCheckDomain := func(_ string, q string) (string, string, bool) {
		w := httptest.NewRecorder()
		rt.handleCheckDomain(w, httptest.NewRequest("GET", "http://unix/check-domain?q="+q, nil))
		var r map[string]string
		err := json.Unmarshal(w.Body.Bytes(), &r)
		return r["rule"], r["verdict"], w.Code == 200 && err == nil
	}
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

	// Transactional rollback on rejected activation or invalid secondary outbound:
	rt.appliedState = cloneStateDeep(afterSt)
	ActivateRuntimeHook = func(flags uint16, host string) bool {
		if host == "bad.example.org" {
			sim.deactivate()
			return false
		}
		return sim.activateDirect(flags, host)
	}
	badSt := cloneStateDeep(afterSt)
	badSt.Subs[0].Servers = append(badSt.Subs[0].Servers, ServerNode{
		ID: "bad_1", Name: "Bad", Proto: "VLESS", Address: "bad.example.org", Port: 443,
		UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none", Security: "tls", SNI: "bad.example.org",
	})
	badSt.ServerID = "bad_1"
	if err := rt.applyServerSwitchLocked(badSt); err == nil {
		t.Fatal("expected applyServerSwitchLocked to fail when ActivateRuntimeHook rejects bad.example.org")
	}
	if gotHost := sim.currentHost(); gotHost != "de.example.org" {
		t.Fatalf("failed switch did not roll back capsule hook host: got %q, want de.example.org", gotHost)
	}
	assertRouting("after-failed-switch-rollback")

	badExtraSt := cloneStateDeep(afterSt)
	badExtraSt.Subs[0].Servers = append(badExtraSt.Subs[0].Servers, ServerNode{
		ID: "broken_extra", Name: "Broken", Proto: "BROKEN_PROTO", Address: "ex.example.org", Port: 443,
	})
	badExtraSt.Routes = append(badExtraSt.Routes, RouteEntry{
		ID: "r_broken", Kind: "rule", Target: "example.com", Out: "server", ServerID: "broken_extra", On: true,
	})
	if err := rt.applyFullReloadLocked(badExtraSt, false); err == nil {
		t.Fatal("expected applyFullReloadLocked to fail on invalid extra server outbound")
	}
	assertRouting("after-failed-extra-reload-rollback")
	ActivateRuntimeHook = sim.activateDirect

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
