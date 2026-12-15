// Keep asynchronous DNS callbacks in a process with a stable Xray provider.
// The parent package's mock-provider tests intentionally rebind global hooks.
// Xray DNS.Close does not wait for UDP cache callbacks to finish.
package dnssplit_test

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	fdns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/lite/keqwrt"
	"github.com/xtls/xray-core/proxy/freedom"
)

func compileDNS(t *testing.T, st *keqwrt.State) *appdns.Config {
	t.Helper()
	srv, err := keqwrt.ParseServerURI("vless://11111111-2222-4333-8444-555555555555@edge.private.example.test:443?encryption=none&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	st.Subs = []keqwrt.Subscription{{ID: "manual", Servers: []keqwrt.ServerNode{srv}}}
	st.ServerID = srv.ID
	cfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{ListsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range cfg.App {
		v, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if dc, ok := v.(*appdns.Config); ok {
			for _, ns := range dc.NameServer {
				ns.TimeoutMs = 300
			}
			return dc
		}
	}
	t.Fatal("missing DNS config")
	return nil
}

// Use real Xray DNS clients on loopback; the dead peer deliberately drops
// every request. Assert packets, not stopwatch thresholds or log strings.
func round9DNSPeer(t *testing.T, dead bool) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	var failed atomic.Bool
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		count.Add(1)
		if dead {
			return
		}
		r := new(dns.Msg).SetReply(m)
		if m.Question[0].Name == "return.example.test." && !failed.Swap(true) {
			r.Rcode = dns.RcodeServerFailure
		} else if q := m.Question[0]; q.Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 9)}}
		}
		_ = w.WriteMsg(r)
	})}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = srv.Shutdown()
		_ = pc.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return "udp://" + pc.LocalAddr().String(), &count
}

func TestRound9DNSLookup(t *testing.T) {
	direct, d := round9DNSPeer(t, false)
	proxy, p := round9DNSPeer(t, true)
	st := &keqwrt.State{IPv6: true, DnsDirect: direct, DnsProxy: proxy, FinalOut: "proxy", Routes: []keqwrt.RouteEntry{
		{On: true, Target: "domain:private.example.test", Out: "proxy"},
		{On: true, Target: "domain:example.test", Out: "direct"},
		{On: true, Target: "domain:narrow.example.test", Out: "proxy"},
		{On: true, Target: "domain:scoped.test", Out: "direct", Devices: []string{"192.0.2.3"}},
	}}
	cfg := compileDNS(t, st)
	// The fixture substitutes only the transport: each configured DNS client
	// dials its own loopback endpoint instead of an external proxy or ISP.
	inst, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&policy.Config{}),
			serial.ToTypedMessage(cfg),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	client := inst.GetFeature(fdns.ClientType()).(*appdns.DNS)
	query := func(name string, v6, viaProxy bool) {
		t.Helper()
		d0, p0 := d.Load(), p.Load()
		ips, _, err := client.LookupIP(name, fdns.IPOption{IPv4Enable: !v6, IPv6Enable: v6})
		if viaProxy {
			if p.Load()-p0 != 1 || d.Load() != d0 || len(ips) != 0 || err == nil {
				t.Errorf("%s: expected one proxy query, no direct query and no answer; got direct=%d proxy=%d ips=%v err=%v", name, d.Load()-d0, p.Load()-p0, ips, err)
			}
		} else {
			if d.Load()-d0 != 1 || p.Load() != p0 {
				t.Errorf("%s: expected one direct query and no proxy query; got direct=%d proxy=%d", name, d.Load()-d0, p.Load()-p0)
			}
			if v6 && (!errors.Is(err, fdns.ErrEmptyResponse) || len(ips) != 0) {
				t.Errorf("%s: expected NODATA, got %v %v", name, ips, err)
			}
			if !v6 && (err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(192, 0, 2, 9))) {
				t.Errorf("%s: expected direct A, got %v %v", name, ips, err)
			}
		}
	}
	// A browser may issue both family-specific queries concurrently.
	type result struct {
		n   int
		err error
	}
	pair := func(v6 bool) <-chan result {
		ch := make(chan result, 1)
		go func() {
			ips, _, err := client.LookupIP("dual.example.test", fdns.IPOption{IPv4Enable: !v6, IPv6Enable: v6})
			ch <- result{len(ips), err}
		}()
		return ch
	}
	a, aaaa := pair(false), pair(true)
	v4, v6 := <-a, <-aaaa
	if v4.n != 1 || v4.err != nil || v6.n != 0 || !errors.Is(v6.err, fdns.ErrEmptyResponse) || d.Load() != 2 || p.Load() != 0 {
		t.Errorf("parallel families: A=%+v AAAA=%+v direct=%d proxy=%d", v4, v6, d.Load(), p.Load())
	}
	// One transient failure must be rate-limited, not served stale after recovery.
	d1, p1 := d.Load(), p.Load()
	for range 2 {
		if _, _, err := client.LookupIP("return.example.test", fdns.IPOption{IPv4Enable: true}); fdns.RCodeFromError(err) != dns.RcodeServerFailure {
			t.Fatalf("expected SERVFAIL, got %v", err)
		}
	}
	if d.Load()-d1 != 1 || p.Load() != p1 {
		t.Errorf("SERVFAIL storm or fallback: direct=%d proxy=%d", d.Load()-d1, p.Load()-p1)
	}
	time.Sleep(1100 * time.Millisecond)
	query("return.example.test", false, false)
	query("host.example.test", false, false)
	query("host.example.test", true, false)
	query("edge.private.example.test", true, false)
	query("nested.private.example.test", false, true)
	query("foo.narrow.example.test", true, false)
	query("scoped.test", false, true)
	query("unmatched.test", false, true)
	st.IPv6 = false
	st.FinalOut = "direct"
	next := compileDNS(t, st)
	if err := client.Reload(next); err != nil {
		t.Fatal(err)
	}
	d0, p0 := d.Load(), p.Load()
	if _, _, err := client.LookupIP("other.test", fdns.IPOption{IPv6Enable: true}); !errors.Is(err, fdns.ErrEmptyResponse) || d.Load() != d0 || p.Load() != p0 {
		t.Errorf("UseIPv4 should answer AAAA locally: %v", err)
	}
	query("unmatched.test", false, false)
	query("x.private.example.test", false, true)
}
