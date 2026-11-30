package keqwrt

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

const hwidTestServer = "vless://11111111-2222-4333-8444-555555555555@example.com:443?encryption=none"

func TestSubscriptionHWIDRPC(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	sockPath := filepath.Join(dir, "ctl.sock")
	received := make(chan http.Header, 10)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		if r.Header.Get("X-Hwid") == "Rejected-000" {
			w.Header().Set("X-Hwid-Max-Devices-Reached", "true")
			fmt.Fprintln(w, hwidTestServer+"#Placeholder")
			return
		}
		fmt.Fprintln(w, hwidTestServer+"#Working")
	}))
	defer provider.Close()

	rpc := func(method string, args map[string]string) (FullViewResponse, error) {
		t.Helper()
		payload, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		result, err := HandleRPC(method, payload, statePath, dir, sockPath)
		if err != nil {
			return FullViewResponse{}, err
		}
		return result.(FullViewResponse), nil
	}
	call := func(method string, args map[string]string) *State {
		t.Helper()
		result, err := rpc(method, args)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return result.State
	}
	expectHeaders := func(want, model string) {
		t.Helper()
		select {
		case headers := <-received:
			if got := headers.Get("X-Hwid"); got != want {
				t.Fatalf("HWID: got %q, want %q", got, want)
			}
			if got := headers.Get("X-Device-Os"); want != "" && got != "OpenWrt" || want == "" && got != "" {
				t.Fatalf("unexpected device OS header %q", got)
			}
			if got := headers.Get("X-Device-Model"); got != model {
				t.Fatalf("device model: got %q, want %q", got, model)
			}
		default:
			t.Fatal("provider received no request")
		}
	}

	const model = "Cudy WR300 v1"
	st := call("add_input", map[string]string{
		"text": provider.URL + "/custom", "hwidMode": "custom", "hwidValue": "MyDevice-42", "deviceModel": model,
	})
	expectHeaders("MyDevice-42", model)
	if st.RouterHWID != "" {
		t.Fatal("a custom HWID became the router HWID")
	}
	id := st.Subs[0].ID
	st = call("add_input", map[string]string{"text": provider.URL + "/router"})
	routerID := st.RouterHWID
	if !hwidPattern.MatchString(routerID) {
		t.Fatalf("invalid router HWID %q", routerID)
	}
	expectHeaders(routerID, "")
	call("refresh_sub", map[string]string{"id": st.Subs[1].ID})
	expectHeaders(routerID, "")
	call("refresh_sub", map[string]string{"id": id})
	expectHeaders("MyDevice-42", model)

	_, err := rpc("set_sub_hwid", map[string]string{
		"id": id, "hwidMode": "custom", "hwidValue": "Rejected-000", "deviceModel": "Other model",
	})
	if !errors.Is(err, errHWIDLimit) {
		t.Fatalf("expected device-limit error, got %v", err)
	}
	expectHeaders("Rejected-000", "Other model")
	st, err = LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	sub := st.FindSub(id)
	if sub.HWID.Value != "MyDevice-42" || sub.HWID.Model != model || len(sub.Servers) != 1 || sub.Servers[0].Name != "Working" || st.RouterHWID != routerID {
		t.Fatalf("failed refresh changed the stored subscription: %+v", sub)
	}

	st = call("set_sub_hwid", map[string]string{"id": id, "hwidMode": "off", "deviceModel": model})
	expectHeaders("", "")
	if st.FindSub(id).HWID != (subscriptionHWID{Mode: "off", Model: model}) {
		t.Fatal("off mode or saved model was lost")
	}
	call("refresh_sub", map[string]string{"id": id})
	expectHeaders("", "")
	st = call("set_sub_hwid", map[string]string{"id": id, "hwidMode": "auto", "deviceModel": model})
	expectHeaders(routerID, model)
	if st.FindSub(id).HWID != (subscriptionHWID{Model: model}) {
		t.Fatal("automatic mode retained the custom HWID or lost the model")
	}

	if _, err := rpc("set_sub_hwid", map[string]string{"id": id, "hwidMode": "custom", "hwidValue": "bad value"}); err == nil {
		t.Fatal("accepted invalid HWID")
	}
	if _, err := rpc("set_sub_hwid", map[string]string{"id": id, "hwidMode": "auto", "deviceModel": "Header\nSplit"}); err == nil {
		t.Fatal("accepted invalid model")
	}
	if len(received) != 0 {
		t.Fatal("invalid HWID reached the provider")
	}
}

func TestSubscriptionHWIDFallback(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ctl.sock")
	socket, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	relay := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fetch" || r.Header.Get("X-Hwid") != "Fallback-42" ||
			r.Header.Get("X-Device-Model") != "Cudy WR300" || r.URL.Query().Get("url") == "" {
			t.Error("did not forward the subscription request to the tunnel")
		}
		w.Header().Set("X-Hwid-Not-Supported", "true")
		w.WriteHeader(http.StatusNotFound)
	})}
	defer relay.Close()
	go relay.Serve(socket)
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer direct.Close()

	_, err = fetchSubscription(direct.URL, "", "", sockPath, subscriptionHWID{Mode: "custom", Value: "Fallback-42", Model: "Cudy WR300"})
	if !errors.Is(err, errHWIDRequired) {
		t.Fatalf("expected provider HWID error from the tunnel, got %v", err)
	}
}

func TestSubscriptionHWIDRedirect(t *testing.T) {
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "" || r.Header.Get("X-Device-Os") != "" || r.Header.Get("X-Device-Model") != "" {
			t.Error("device headers leaked to a different origin")
		}
		fmt.Fprintln(w, hwidTestServer)
	}))
	defer redirectTarget.Close()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "Redirect-42" || r.Header.Get("X-Device-Model") != "Cudy WR300" {
			t.Error("original subscription endpoint did not receive HWID and model")
		}
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer provider.Close()

	if _, err := fetchSubscription(provider.URL, "", "", "", subscriptionHWID{Mode: "custom", Value: "Redirect-42", Model: "Cudy WR300"}); err != nil {
		t.Fatal(err)
	}
}
