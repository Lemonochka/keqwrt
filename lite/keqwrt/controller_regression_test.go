package keqwrt

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/proto"
)

func TestControllerRuleTagSuffixCollision(t *testing.T) {
	dir := t.TempDir()
	path, pb := filepath.Join(dir, "state.json"), filepath.Join(dir, "config.pb")
	st := DefaultState()
	st.Subs[0].Servers = []ServerNode{
		{ID: "main", Proto: "VLESS", Address: "192.0.2.1", Port: 443, UUID: "5c7bd1be-afa2-47a6-ace3-e2ba79625a39", Encryption: "none"},
		{ID: "other", Address: "backup.example.org"},
	}
	st.ServerID = "main"
	// The IP and hostname produce "Сервер прокси" and "Сервер прокси #2".
	st.Routes[0].On, st.Routes[0].Name = true, "Сервер прокси #2"
	if err := SaveState(path, st); err != nil {
		t.Fatal(err)
	}
	if RunCLI([]string{"compile", "-state", path, "-out", pb, "-lists", dir, "-sock", filepath.Join(dir, "ctl.sock")}) != 0 {
		t.Fatal("compile failed")
	}
	raw, err := os.ReadFile(pb)
	if err != nil {
		t.Fatal(err)
	}
	cfg := new(core.Config)
	if err := proto.Unmarshal(raw, cfg); err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = inst.Close()
}

func TestControllerBackupMerge(t *testing.T) {
	dir := t.TempDir()
	path, sock := filepath.Join(dir, "state.json"), filepath.Join(dir, "ctl.sock")
	local := DefaultState()
	local.Routes = append(local.Routes, RouteEntry{ID: "copied", Kind: "rule", Target: "local.example.org", Out: "direct", On: true})
	local.Subs[0].Servers = []ServerNode{{ID: "local", Name: "Local", Address: "192.0.2.1", Proto: "VLESS", Port: 443}}
	if err := SaveState(path, local); err != nil {
		t.Fatal(err)
	}
	incoming := DefaultState()
	peer := local.Subs[0].Servers[0]
	peer.ID, peer.Name = "remote", "Alias"
	incoming.Subs[0].Servers = []ServerNode{peer}
	incoming.DevModes["192.0.2.8"] = "server:remote"
	ads := &incoming.Routes[0]
	ads.On, ads.Devices, ads.Network, ads.Ports = true, []string{"192.0.2.9"}, "tcp", "443"
	incoming.Routes = append(incoming.Routes, RouteEntry{ID: "copied", Kind: "rule", Target: "remote.example.org", Out: "server", ServerID: "remote", On: true})
	raw, err := ExportRouterBackup(incoming)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{"mode": "merge", "data": string(raw)})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := HandleRPC("import_backup", input, path, dir, sock); err != nil {
			t.Fatal(err)
		}
	}
	st, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, rt := range st.Routes {
		if ids[rt.ID] {
			t.Errorf("duplicate route ID: %q", rt.ID)
		}
		ids[rt.ID] = true
		if rt.ID == "p_ads" && (!rt.On || !slices.Equal(rt.Devices, ads.Devices) || rt.Network != "tcp" || rt.Ports != "443") {
			t.Errorf("scoped preset widened: %+v", rt)
		}
		if rt.Target == "remote.example.org" && (rt.ServerID != "local" || rt.Out != "server") {
			t.Errorf("server alias not remapped: %+v", rt)
		}
	}
	if len(st.Routes) != 5 || len(st.AllServers()) != 1 || !ids["copied"] {
		t.Errorf("expected 5 routes and one server after two merges; got %d and %d", len(st.Routes), len(st.AllServers()))
	}
	if got := st.DevModes["192.0.2.8"]; got != "server:local" {
		t.Errorf("device points to %q", got)
	}
	_, block := buildDNSAndRoutingInputs(st, st.ActiveServer(), dir)
	if len(block) != 0 {
		t.Errorf("scoped rule leaked to global DNS: %d", len(block))
	}
}

func TestControllerManualDevice(t *testing.T) {
	dir := t.TempDir()
	rpc := func(method, payload string) FullViewResponse {
		t.Helper()
		res, err := HandleRPC(method, []byte(payload), filepath.Join(dir, "state.json"), dir, filepath.Join(dir, "ctl.sock"))
		if err != nil {
			t.Fatal(err)
		}
		return res.(FullViewResponse)
	}
	const mac = "02:23:45:67:89:ab"
	v := rpc("save_device", `{"name":"TV","mac":"02-23-45-67-89-AB","icon":"tv","manual":true}`)
	if !slices.ContainsFunc(v.Devices, func(d LANDevice) bool {
		return d.ID == mac && d.MAC == mac && d.Name == "TV" && d.IP == "" && !d.Online && d.Static
	}) {
		t.Error("saved offline device missing")
	}
	v = rpc("set_device", `{"id":"02-23-45-67-89-AB","mode":"proxy"}`)
	ips, _, macs, _ := ResolveDeviceFirewallTargets(v.State)
	if !slices.Equal(macs, []string{mac}) || len(ips) != 0 {
		t.Errorf("unexpected targets: %v %v", macs, ips)
	}
	rpc("save_route", `{"name":"TV","devices":"02-23-45-67-89-AB","target":"local.example.org","out":"direct"}`)
	v = rpc("save_device", `{"id":"02:23:45:67:89:ab","name":"TV","ip":"192.0.2.40","mac":"","manual":true}`)
	if len(v.State.CustomDevs) != 1 || v.State.CustomDevs[0].ID != "192.0.2.40" || v.State.CustomDevs[0].MAC != "" || v.State.DevModes["192.0.2.40"] != "proxy" {
		t.Errorf("old MAC survived edit: %+v %v", v.State.CustomDevs, v.State.DevModes)
	}
	for _, rt := range v.State.Routes {
		if rt.Name == "TV" && !slices.Equal(rt.Devices, []string{"192.0.2.40"}) {
			t.Errorf("binding: %v", rt.Devices)
		}
	}
}

func TestControllerAutoPingNeedsFreshReply(t *testing.T) {
	for _, tc := range []struct {
		name, sub string
		cli       bool
	}{
		{"unrelated", "other", false},
		{"failedHome", "home", false},
		{"failedBackground", "home", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, sock := filepath.Join(dir, "state.json"), filepath.Join(dir, "ctl.sock")
			st := DefaultState()
			// Unsupported protocol makes a deterministic failed probe before any dial.
			st.Subs = []Subscription{
				{ID: "home", Servers: []ServerNode{{ID: "a", Proto: "offline"}}},
				{ID: "backup", Servers: []ServerNode{{ID: "b", Proto: "offline"}}},
				{ID: "other", Servers: []ServerNode{{ID: "c", Proto: "offline"}}},
			}
			st.AutoSubID, st.AutoHomeID, st.ServerID = "home", "home", "b"
			if err := SaveState(path, st); err != nil {
				t.Fatal(err)
			}
			UpdatePingsCache(sock, nil, map[string]PingOutcome{"a": {OK: true, Ms: 9}})
			if tc.cli {
				if RunCLI([]string{"bg-ping", "-state", path, "-sock", sock, "-sub", tc.sub}) != 0 {
					t.Fatal("bg-ping failed")
				}
			} else if _, err := HandleRPC("ping_servers", []byte(`{"subId":"`+tc.sub+`"}`), path, dir, sock); err != nil {
				t.Fatal(err)
			}
			saved, err := LoadState(path)
			if err != nil {
				t.Fatal(err)
			}
			if saved.ServerID != "b" || saved.AutoHomeID != "home" {
				t.Errorf("lost backup without fresh reply: server=%q home=%q", saved.ServerID, saved.AutoHomeID)
			}
		})
	}
}

type listTestTransport func(*http.Request) (*http.Response, error)

func (f listTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestControllerUpdateListsReportsInvalidIPList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := DefaultState()
	for i := range st.Routes {
		st.Routes[i].On = st.Routes[i].PresetID == "ru"
	}
	if err := SaveState(path, st); err != nil {
		t.Fatal(err)
	}
	if err := EnsureListsDir(dir); err != nil {
		t.Fatal(err)
	}
	ipFile := filepath.Join(dir, "ru-ip.dat")
	old, err := os.ReadFile(ipFile)
	if err != nil {
		t.Fatal(err)
	}
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	http.DefaultTransport = listTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != RuIPsURL {
			t.Fatalf("unexpected URL: %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("192.0.2.0/24\n")), Header: make(http.Header)}, nil
	})
	if _, err := HandleRPC("update_lists", nil, path, dir, filepath.Join(dir, "ctl.sock")); err == nil {
		t.Error("reported success for a short IP list")
	}
	got, err := os.ReadFile(ipFile)
	if err != nil || !bytes.Equal(old, got) {
		t.Error("last good list not preserved")
	}
}

func TestControllerBackupKeepsExistingSelection(t *testing.T) {
	local := DefaultState()
	original := ServerNode{Proto: "VLESS", Address: "192.0.2.1", Port: 443, Transport: "ws", WSHost: "origin.example.org"}
	original.ID = computeServerNodeID(&original)
	local.Subs[0].Servers = []ServerNode{original}
	local.ServerID = original.ID

	// Two WS hosts can share the short display ID while differing as connections.
	remote := original
	remote.WSHost = "new.example.org"
	remote.ID = computeServerNodeID(&remote)
	incoming := DefaultState()
	incoming.Subs = append(incoming.Subs, Subscription{ID: "new", URL: "https://sub.example.org", Servers: []ServerNode{remote}})
	incoming.DevModes["192.0.2.9"] = "server:" + remote.ID
	raw, err := ExportRouterBackup(incoming)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := ApplyBackupImport(local, raw, "merge", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := local.ActiveServer(); got == nil || got.WSHost != original.WSHost {
		t.Error("active connection replaced during merge")
	}
	_, id := parseDevModeValue(local.DevModes["192.0.2.9"])
	if got := local.FindServer(id); got == nil || got.WSHost != remote.WSHost || len(local.AllServers()) != 2 {
		t.Error("lost imported binding or duplicate subscription")
	}
}
