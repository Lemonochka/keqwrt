package keqwrt

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/core"
	proxydns "github.com/xtls/xray-core/proxy/dns"
)

func TestRound9DNSPolicy(t *testing.T) {
	for _, tc := range []struct{ out, final, want string }{
		{"proxy", "direct", "dns-proxy"}, {"server", "direct", "dns-proxy"}, {"direct", "proxy", "dns-direct"}, {"block", "direct", "dns-proxy"},
	} {
		st := &State{DnsProxy: "https://dns.provider.test/dns-query", DnsDirect: "192.0.2.1", FinalOut: tc.final, Routes: []RouteEntry{
			{On: true, Out: "direct", Ports: "443", AllTraffic: true},
			{On: true, Out: "proxy", Network: "udp", AllTraffic: true},
			{On: true, Out: "direct", Target: "before.test"},
			{On: true, Out: tc.out, AllTraffic: true},
			{On: true, Out: tc.final, Target: "after.test"},
		}}
		cfg, _ := buildDNSAndRoutingInputs(st, nil, "")
		if len(cfg.NameServer) != 3 || cfg.NameServer[2].Tag != tc.want || cfg.NameServer[2].SkipFallback {
			t.Errorf("%s: incorrect default or unreachable rule: %v", tc.out, cfg.NameServer)
		}
		for _, ns := range cfg.NameServer {
			if len(ns.Domain) > 0 && (!ns.FinalQuery || !ns.SkipFallback) {
				t.Errorf("policy %s not isolated", ns.Id)
			}
		}
	}
}

func TestRound9DNSOutbound(t *testing.T) {
	st := DefaultState()
	st.DnsDirect = "192.0.2.1"
	st.FinalOut = "proxy"
	st.Routes = []RouteEntry{
		{On: true, Target: "ads.test", Out: "block"},
		{On: true, Target: "private.example.test", Out: "proxy"},
		{On: true, Target: "example.test", Out: "direct"},
		{On: true, Target: "scope.test", Out: "direct", Network: "tcp"},
	}
	srv, err := ParseServerURI("vless://11111111-2222-4333-8444-555555555555@edge.test:443?encryption=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	st.Subs[0].Servers = []ServerNode{srv}
	st.ServerID = srv.ID
	cfg, err := BuildCoreConfig(st, CompileOptions{ListsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var out *proxydns.Config
	for _, ob := range cfg.Outbound {
		if ob.Tag == "dns-out" {
			v, err := ob.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			out = v.(*proxydns.Config)
		}
	}
	if out == nil {
		t.Fatal("missing dns-out")
	}
	// Evaluate the serialized first-match rule list, including duplicate selectors.
	check := func(name string, typ int32, action proxydns.RuleAction, code uint32) {
		t.Helper()
		for _, rule := range out.Rule {
			if len(rule.Domain) != 0 {
				m, err := geodata.DomainReg.BuildDomainMatcher(rule.Domain)
				if err != nil {
					t.Fatal(err)
				}
				if !m.MatchAny(name) {
					continue
				}
			}
			ok := len(rule.QType) == 0
			for _, q := range rule.QType {
				ok = ok || typ == q
			}
			if !ok {
				continue
			}
			if rule.Action != action || rule.RCode != code {
				t.Errorf("%s type %d: got %s/%d want %s/%d", name, typ, rule.Action, rule.RCode, action, code)
			}
			return
		}
		t.Errorf("no rule for %s type %d", name, typ)
	}
	check("ads.test", 1, proxydns.RuleAction_Return, 3)
	check("example.test", 1, proxydns.RuleAction_Hijack, 0)
	check("private.example.test", 28, proxydns.RuleAction_Hijack, 0)
	check("private.example.test", 64, proxydns.RuleAction_Return, 0)
	check("example.test", 65, proxydns.RuleAction_Return, 0)
	check("private.example.test", 16, proxydns.RuleAction_Return, 5)
	check("example.test", 15, proxydns.RuleAction_Direct, 0)
	check("scope.test", 16, proxydns.RuleAction_Return, 5)
	check("unmatched.test", 33, proxydns.RuleAction_Return, 5)
	// No silent replacement of a secure DNS service with public UDP.
	st.DnsDirect = "https://dns.provider.test/dns-query"
	updated, err := BuildCoreConfig(st, CompileOptions{ListsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, ob := range updated.Outbound {
		if ob.Tag == "dns-out" {
			v, err := ob.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			out = v.(*proxydns.Config)
			check("example.test", 15, proxydns.RuleAction_Return, 5)
			return
		}
	}
	t.Fatal("missing updated dns-out")
}

func TestRound9ProxyDNSValidation(t *testing.T) {
	for _, v := range []string{"1.1.1.1", "2001:db8::1", "https://dns.provider.test/dns-query", "udp://1.1.1.1", "tcp://[2001:db8::1]:53"} {
		st := DefaultState()
		st.DnsProxy = v
		if _, err := BuildCoreConfig(st, CompileOptions{ListsDir: t.TempDir()}); err != nil && strings.Contains(err.Error(), "dnsProxy") {
			t.Errorf("valid endpoint rejected: %s", v)
		}
	}
	for _, v := range []string{"localhost", "LOCALHOST", "udp+local://1.1.1.1", "tcp+local://1.1.1.1", "Https+Local://example.test/dns-query", "h2c+local://example.test", "quic+local://example.test"} {
		st := DefaultState()
		st.DnsProxy = v
		if _, err := BuildCoreConfig(st, CompileOptions{ListsDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "dnsProxy") {
			t.Errorf("local-only setting %q must be rejected before selecting a server: %v", v, err)
		}
		if err := HotReloadRoutingAndDNS(&core.Instance{}, st, t.TempDir()); err == nil || !strings.Contains(err.Error(), "dnsProxy") {
			t.Errorf("hot reload accepted %q: %v", v, err)
		}
	}
}
