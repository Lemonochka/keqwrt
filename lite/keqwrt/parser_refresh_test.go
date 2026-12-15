package keqwrt

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const refreshLink = importLink + "&sni=s.example&type=ws&path=/a&host="

// Start from a saved, explicitly selected node. The provider is local, the
// daemon is absent and VPN is off: a refresh must not touch the real router.
func refreshFixture(t *testing.T, body string, handler http.HandlerFunc) (string, string, *State) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	provider := httptest.NewServer(handler)
	t.Cleanup(provider.Close)
	_, nodes, err := ParseInput(body)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	st := DefaultState()
	st.Subs = append([]Subscription{{
		ID: "one", URL: provider.URL, HWID: subscriptionHWID{Mode: "off"}, Servers: nodes,
	}}, st.Subs...)
	st.ServerID = nodes[0].ID
	if err := SaveState(path, st); err != nil {
		t.Fatal(err)
	}
	return path, filepath.Join(dir, "ctl.sock"), st
}

func TestRefreshKeepsBindings(t *testing.T) {
	const a, b = refreshLink + "a.example#Same", refreshLink + "b.example#Same"
	for name, next := range map[string]string{
		"reorder": b + "\n" + a,
		"rename":  b + "\n" + refreshLink + "a.example#New",
		"insert":  refreshLink + "c.example#Same\n" + b + "\n" + a,
	} {
		t.Run(name, func(t *testing.T) {
			path, sock, st := refreshFixture(t, a+"\n"+b, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, next)
			})
			otherID := st.Subs[0].Servers[1].ID
			st.DevModes["192.168.1.3"] = "server:" + otherID
			if err := SaveState(path, st); err != nil {
				t.Fatal(err)
			}
			result, err := HandleRPC("refresh_sub", []byte(`{"id":"one"}`), path, filepath.Dir(path), sock)
			if err != nil {
				t.Fatal(err)
			}
			cur := result.(FullViewResponse).State
			_, deviceID := parseDevModeValue(cur.DevModes["192.168.1.3"])
			if n := cur.ActiveServer(); n == nil || n.ID != st.ServerID || n.WSHost != "a.example" || (name == "rename" && n.Name != "New") {
				t.Error("active selection followed list position rather than the connection")
			}
			if n := cur.FindServer(deviceID); n == nil || n.WSHost != "b.example" {
				t.Error("device pin changed")
			}
			if name == "insert" && len(cur.Subs[0].Servers) != 3 {
				t.Error("new connection dropped")
			}
		})
	}
}

func TestRefreshRebuildActive(t *testing.T) {
	path, sock, _ := refreshFixture(t, refreshLink+"old.example#Same", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, refreshLink+"new.example#Same")
	})
	if n, changed, _ := RefreshOverdueSubscriptions(path, sock, time.Now()); n != 1 || !changed {
		t.Fatalf("a new WS Host needs a live proxy swap, got refreshed=%d changed=%v", n, changed)
	}
	if n, changed, _ := RefreshOverdueSubscriptions(path, sock, time.Now().Add(25*time.Hour)); n != 1 || changed {
		t.Fatalf("unchanged parameters should not trigger another swap: %d %v", n, changed)
	}
}

func TestRefreshDiscardsStaleIdentity(t *testing.T) {
	paths := make(chan string, 1)
	// Simulate a user saving another identity while the old request is in flight.
	path, sock, _ := refreshFixture(t, importLink+"#Stored", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := ModifyState(<-paths, func(s *State) error {
			s.Subs[0].HWID = subscriptionHWID{Mode: "custom", Value: "NewDevice42"}
			return nil
		}); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, importLink+"#Stale")
	})
	paths <- path
	n, _, _ := RefreshOverdueSubscriptions(path, sock, time.Now())
	st, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || st.Subs[0].HWID.Value != "NewDevice42" || st.Subs[0].Servers[0].Name != "Stored" {
		t.Fatal("late auto-refresh overwrote a newly saved HWID or subscription")
	}
}

func TestSubscriptionBodyLimit(t *testing.T) {
	const limit = 4 << 20
	const prefix = importLink + "#Partial\n#"
	for name, size := range map[string]int{"exact": limit, "oversize": limit + 1} {
		t.Run(name, func(t *testing.T) {
			path, sock, _ := refreshFixture(t, importLink+"#Stored", func(w http.ResponseWriter, _ *http.Request) {
				w.(http.Flusher).Flush() // chunked, no Content-Length to rely on
				io.WriteString(w, prefix)
				io.WriteString(w, strings.Repeat("x", size-len(prefix)))
			})
			_, err := HandleRPC("refresh_sub", []byte(`{"id":"one"}`), path, filepath.Dir(path), sock)
			if size == limit {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "4 МиБ") {
				t.Errorf("expected explicit size error, got %v", err)
			}
			st, err := LoadState(path)
			if err != nil {
				t.Fatal(err)
			}
			if st.Subs[0].Servers[0].Name != "Stored" {
				t.Error("saved a truncated subscription")
			}
		})
	}
}

func TestSubscriptionBodyLimitAlsoProtectsLists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "list.dat")
	if err := os.WriteFile(p, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "192.0.2.0/24\n")
		io.WriteString(w, strings.Repeat("#"+strings.Repeat("x", 1022)+"\n", 4096))
	}))
	defer provider.Close()
	if err := refreshPlainList(provider.URL, p, "TEST", 0, scanPlainCIDRs); err == nil {
		t.Error("accepted a truncated domain/IP list")
	}
	if data, err := os.ReadFile(p); err != nil || string(data) != "previous" {
		t.Error("the previous IP list was replaced")
	}
}

func TestRefreshKeepsManualBindingOnAdd(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, refreshLink+"new.example#Same")
	}))
	defer provider.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := DefaultState()
	srv, err := ParseServerURI(refreshLink + "manual.example#Same")
	if err != nil {
		t.Fatal(err)
	}
	st.Subs[0].Servers = []ServerNode{srv}
	st.ServerID = srv.ID
	if err := SaveState(path, st); err != nil {
		t.Fatal(err)
	}
	res, err := HandleRPC("add_input", []byte(`{"text":"`+provider.URL+`","hwidMode":"off"}`), path, dir, filepath.Join(dir, "ctl.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if n := res.(FullViewResponse).State.ActiveServer(); n == nil || n.WSHost != "manual.example" {
		t.Fatal("adding a subscription stole the manual server's ID")
	}
}
