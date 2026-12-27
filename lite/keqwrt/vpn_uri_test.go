package keqwrt_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/lite/distro/core"
	"github.com/xtls/xray-core/lite/keqwrt"
)

func makeWGTestKey(t *testing.T) (b64 string, hexStr string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := k.Bytes()
	return base64.StdEncoding.EncodeToString(raw), hex.EncodeToString(raw)
}

func TestParseVPNURIAndAWGv3(t *testing.T) {
	privB64, _ := makeWGTestKey(t)
	pubB64, _ := makeWGTestKey(t)
	hpkB64, hpkHex := makeWGTestKey(t)

	ini := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.8.1.4/32
DNS = 8.8.8.8, 8.8.4.4
MTU = 1403
Jc = 3
Jmin = 62
Jmax = 208
S1 = 27
S2 = 20
S3 = 44
S4 = 17
H1 = 408132023
H2 = 1055441196
H3 = 1281168078
H4 = 1930256182
I1 = <r 252>
HeaderProtectionKey = %s
ContentPaddingAddition = 15-26
RekeyAfterTime = 120-141
RekeyTimeout = 4-8
RejectAfterTime = 189-259
KeepaliveTimeout = 9-13
MaxHandshakeAttempts = 16-26
RandomTrailers = on
DisableCookies = off

# 🇩🇪 AWG
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:39624
PersistentKeepalive = 25`, privB64, hpkB64, pubB64)

	rawURL := "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(ini))
	stdB64 := "vpn://" + base64.StdEncoding.EncodeToString([]byte(ini))

	for _, tc := range []struct {
		name     string
		uri      string
		wantName string
		wantFlag string
	}{
		{"raw-url-b64", rawURL, "AWG", "DE"},
		{"std-b64-with-fragment", stdB64 + "#🇫🇮 Finland AWG", "Finland AWG", "FI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := keqwrt.ParseServerURI(tc.uri)
			if err != nil {
				t.Fatalf("ParseServerURI: %v", err)
			}
			if srv.Proto != "AWG" || srv.Name != tc.wantName || srv.Flag != tc.wantFlag || srv.Port != 39624 || srv.WGMTU != 1403 || srv.WGKeepAlive != 25 {
				t.Fatalf("unexpected server: %+v", srv)
			}
			for _, want := range []string{
				"header_protection_key=" + hpkHex,
				"content_padding_addition=15-26",
				"rekey_after_time=120-141",
				"rekey_timeout=4-8",
				"reject_after_time=189-259",
				"keepalive_timeout=9-13",
				"max_handshake_attempts=16-26",
				"random_trailers=true",
				"disable_cookies=false",
			} {
				if !strings.Contains(srv.WGAmnezia, want+"\n") {
					t.Fatalf("WGAmnezia missing %q:\n%s", want, srv.WGAmnezia)
				}
			}

			// Feed into real amneziawg-go/v3 IpcSet via core.Dial against a local UDP socket.
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			srv.Port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)

			st := keqwrt.DefaultState()
			st.VpnOn = true
			st.FinalOut = "proxy"
			st.Subs[0].Servers = []keqwrt.ServerNode{srv}
			st.ServerID = srv.ID
			cfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{
				ListsDir:       filepath.Join(t.TempDir(), "lists"),
				UseRedirect:    true,
				SkipHookConfig: true,
			})
			if err != nil {
				t.Fatalf("BuildCoreConfig: %v", err)
			}
			pcfg := &core.Config{
				App: []*serial.TypedMessage{
					serial.ToTypedMessage(&dispatcher.Config{}),
					serial.ToTypedMessage(&proxyman.InboundConfig{}),
					serial.ToTypedMessage(&proxyman.OutboundConfig{}),
					serial.ToTypedMessage(&apppolicy.Config{}),
				},
				Outbound: cfg.Outbound[:1],
			}
			inst, err := core.New(pcfg)
			if err != nil {
				t.Fatalf("core.New: %v", err)
			}
			if err := inst.Start(); err != nil {
				inst.Close()
				t.Fatalf("inst.Start: %v", err)
			}
			defer inst.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			dest := xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 80)
			conn, derr := core.Dial(session.SetForcedOutboundTagToContext(ctx, "proxy"), inst, dest)
			if conn != nil {
				_ = conn.Close()
			}
			if derr != nil && (strings.Contains(derr.Error(), "UAPI") || strings.Contains(derr.Error(), "failed to parse") || strings.Contains(derr.Error(), "failed to set")) {
				t.Fatalf("amneziawg-go/v3 rejected UAPI config: %v", derr)
			}
		})
	}

	t.Run("mixed-subscription-keeps-vpn-uri", func(t *testing.T) {
		body := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@example.com:443?security=none#V1\n" + rawURL
		encBody := base64.StdEncoding.EncodeToString([]byte(body))
		_, srvs, err := keqwrt.ParseInput(encBody)
		if err != nil || len(srvs) != 2 || srvs[0].Proto != "VLESS" || srvs[1].Proto != "AWG" {
			t.Fatalf("expected [VLESS, AWG], got %+v err=%v", srvs, err)
		}
	})

	t.Run("invalid-cases", func(t *testing.T) {
		badCases := []struct {
			name string
			raw  string
		}{
			{"bad-base64", "vpn://%%%not-base64%%%"},
			{"non-ini", "vpn://" + base64.RawURLEncoding.EncodeToString([]byte("hello world"))},
			{"bad-hpk", "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(ini, hpkB64, "short", 1)))},
			{"bad-range", "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(ini, "15-26", "30-10", 1)))},
			{"bad-bool", "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(ini, "RandomTrailers = on", "RandomTrailers = maybe", 1)))},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := keqwrt.ParseServerURI(tc.raw); err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
			})
		}
	})
}
