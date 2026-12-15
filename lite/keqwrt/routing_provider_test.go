package keqwrt

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/common/serial/ext"
)

type recordingHookProvider struct {
	testHookProvider
	hosts []string
}

func (p *recordingHookProvider) Ready() bool { return len(p.hosts) > 0 }
func (p *recordingHookProvider) Reset(raw []byte) {
	p.hosts = append(p.hosts, string(raw))
	p.open = len(p.hosts) > 0
}

func withHookProvider(t *testing.T, provider ext.Codec, build func(uint16, string) []byte) {
	t.Helper()
	prevProvider, prevBuild := ext.Default, BuildRuntimeHookConfig
	t.Cleanup(func() {
		ext.Bind(prevProvider)
		BuildRuntimeHookConfig = prevBuild
		ResetRoutingEngineCacheForTest()
	})
	ext.Bind(provider)
	BuildRuntimeHookConfig = build
	ResetRoutingEngineCacheForTest()
}

func TestStandaloneRoutingUsesDiskLists(t *testing.T) {
	withHookProvider(t, nil, func(uint16, string) []byte {
		t.Fatal("builder ran without a registered provider")
		return nil
	})
	t.Setenv("xray.location.asset", "")
	dir := t.TempDir()
	ConfigureRoutingEngine(DefaultState())
	if err := EnsureListsDir(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geosite.dat", "geoip.dat", "ru.dat", "ru-ip.dat"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Size() == 0 {
			t.Fatalf("missing or empty %s: %v", name, err)
		}
	}
	if got := PresetTokens("ru"); !reflect.DeepEqual(got, []string{"ext:ru.dat:RU", "ext-ip:ru-ip.dat:RU"}) {
		t.Fatalf("unexpected disk list selectors: %v", got)
	}
}

func TestRoutingProviderRefreshesForNewServer(t *testing.T) {
	provider := new(recordingHookProvider)
	withHookProvider(t, provider, func(_ uint16, host string) []byte {
		return []byte(host)
	})
	st := &State{ServerID: "one", Subs: []Subscription{{Servers: []ServerNode{
		{ID: "one", Address: "one.example"},
		{ID: "two", Address: "two.example"},
	}}}}
	ConfigureRoutingEngine(st)
	ConfigureRoutingEngine(st)
	st.ServerID = "two"
	ConfigureRoutingEngine(st)
	if want := []string{"one.example", "two.example"}; !reflect.DeepEqual(provider.hosts, want) {
		t.Fatalf("configured hosts %v, want %v", provider.hosts, want)
	}
	if got := PresetTokens("ru"); !reflect.DeepEqual(got, []string{"geosite:ru-direct", "geoip:ru"}) {
		t.Fatalf("unexpected provider selectors: %v", got)
	}
}

func TestRoutingProviderRetriesEmptyConfig(t *testing.T) {
	provider := new(recordingHookProvider)
	retry := true
	withHookProvider(t, provider, func(_ uint16, host string) []byte {
		if host == "two.example" && retry {
			retry = false
			return nil
		}
		return []byte(host)
	})
	st := &State{ServerID: "one", Subs: []Subscription{{Servers: []ServerNode{
		{ID: "one", Address: "one.example"},
		{ID: "two", Address: "two.example"},
	}}}}
	ConfigureRoutingEngine(st)
	st.ServerID = "two"
	ConfigureRoutingEngine(st)
	ConfigureRoutingEngine(st)
	if want := []string{"one.example", "two.example"}; !reflect.DeepEqual(provider.hosts, want) {
		t.Fatalf("configured hosts %v, want %v", provider.hosts, want)
	}
}

func TestCompileConfiguresSelectedFallback(t *testing.T) {
	withHookProvider(t, nil, nil)
	prev := OnConfigureRouting
	t.Cleanup(func() { OnConfigureRouting = prev })
	var configured string
	OnConfigureRouting = func(st *State) { configured = st.ServerID }
	t.Setenv("xray.location.asset", "")
	st := DefaultState()
	st.Routes = nil
	st.Subs[0].Servers = []ServerNode{
		{ID: "down", Address: "192.0.2.1", Dead: true},
		{ID: "up", Address: "192.0.2.2", Port: 443, Proto: "VLESS",
			UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none"},
	}
	st.ServerID = "down"
	if _, err := BuildCoreConfig(st, CompileOptions{ListsDir: t.TempDir(), UseRedirect: true}); err != nil {
		t.Fatal(err)
	}
	if st.ServerID != "up" || configured != st.ServerID {
		t.Fatalf("configured %q, selected %q; both should use fallback", configured, st.ServerID)
	}
}

func TestActivateRuntimeHookEphemeralRouterFlow(t *testing.T) {
	provider := new(recordingHookProvider)
	prevAct := ActivateRuntimeHook
	withHookProvider(t, provider, nil)
	t.Cleanup(func() {
		ActivateRuntimeHook = prevAct
		ResetRoutingEngineCacheForTest()
	})

	ActivateRuntimeHook = func(flags uint16, host string) bool {
		provider.Reset([]byte(host))
		return flags != 0
	}
	st := &State{ServerID: "r1", Subs: []Subscription{{Servers: []ServerNode{
		{ID: "r1", Address: "router1.example"},
		{ID: "r2", Address: "router2.example"},
	}}}}
	ConfigureRoutingEngine(st)
	ConfigureRoutingEngine(st)
	st.ServerID = "r2"
	ConfigureRoutingEngine(st)
	if want := []string{"router1.example", "router2.example"}; !reflect.DeepEqual(provider.hosts, want) {
		t.Fatalf("ActivateRuntimeHook hosts = %v, want %v", provider.hosts, want)
	}
}
