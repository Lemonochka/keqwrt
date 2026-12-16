package keqwrt

import (
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial/ext"
	"testing"
)

func (p *statefulCapsuleSimProvider) GeoLease() *byte {
	s := p.state.Load()
	if s == nil || !s.active || s.flags&1 == 0 || s.lease == nil {
		return nil
	}
	return &s.lease.marker
}

func TestHeldNegatedGeoIPCannotRevive(t *testing.T) {
	sim := new(statefulCapsuleSimProvider)
	old, oldAct, oldBuild := ext.Default, ActivateRuntimeHook, BuildRuntimeHookConfig
	ext.Bind(sim)
	ActivateRuntimeHook = sim.activateDirect
	BuildRuntimeHookConfig = nil
	ResetRoutingEngineCacheForTest()
	t.Cleanup(func() {
		ext.Bind(old)
		ActivateRuntimeHook = oldAct
		BuildRuntimeHookConfig = oldBuild
		ResetRoutingEngineCacheForTest()
	})
	if _, err := ConfigureRoutingEngineChecked(nil); err != nil {
		t.Fatal(err)
	}
	rules, err := geodata.ParseIPRules([]string{"!geoip:ru"})
	if err != nil {
		t.Fatal(err)
	}
	compile := func() geodata.IPMatcher {
		m, e := geodata.IPReg.BuildIPMatcher(rules)
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	ru, other := xnet.ParseIP("93.158.134.36"), xnet.ParseIP("192.0.2.1")
	for _, phase := range []string{"off", "deactivate"} {
		held := compile()
		for _, host := range []string{"a.example", "b.example", "a.example"} {
			sim.activateDirect(1, host)
			if held.Match(ru) || !held.Match(other) {
				t.Fatal("compatible activation")
			}
		}
		if phase == "off" {
			sim.activateDirect(2, "a.example")
		} else {
			sim.deactivate()
		}
		if held.Match(ru) || held.Match(other) {
			t.Error("revoked", phase)
		}
		sim.activateDirect(1, "a.example")
		if held.Match(ru) || held.Match(other) {
			t.Error("stale negated matcher revived", phase)
		}
		if reopened, e := ConfigureRoutingEngineChecked(nil); e != nil || !reopened {
			t.Error("rebuild not requested", phase, e)
		}
		fresh := compile()
		if fresh.Match(ru) || !fresh.Match(other) {
			t.Error("fresh matcher", phase)
		}
	}
}
