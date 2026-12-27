package keqwrt_test

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/lite/distro/core"
	"github.com/xtls/xray-core/lite/keqwrt"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	transtls "github.com/xtls/xray-core/transport/internet/tls"
)

func extractVLESSAccount(t *testing.T, srv keqwrt.ServerNode) (*vless.Account, error) {
	t.Helper()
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
		return nil, err
	}
	obInst, err := cfg.Outbound[0].ProxySettings.GetInstance()
	if err != nil {
		return nil, err
	}
	accInst, err := obInst.(*vlessout.Config).Vnext.User.Account.GetInstance()
	if err != nil {
		return nil, err
	}
	return accInst.(*vless.Account), nil
}

func TestVLESSEncryptionCompileAndValidation(t *testing.T) {
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xPub := base64.RawURLEncoding.EncodeToString(x25519Key.PublicKey().Bytes())

	mlkemKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	mPub := base64.RawURLEncoding.EncodeToString(mlkemKey.EncapsulationKey().Bytes())

	const base = "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@example.com:443?type=tcp&security=none"
	valid := []struct {
		name    string
		enc     string
		wantEnc string
		wantXor uint32
		wantSec uint32
		wantPad string
	}{
		{"empty", "", "none", 0, 0, ""},
		{"none", "none", "none", 0, 0, ""},
		{"none-upper", "NONE", "none", 0, 0, ""},
		{"native-0rtt-x25519", "mlkem768x25519plus.native.0rtt." + xPub, xPub, 0, 1, ""},
		{"xorpub-1rtt-padding", "mlkem768x25519plus.xorpub.1rtt.100-111-1111.75-0-75." + xPub, xPub, 1, 0, "100-111-1111.75-0-75"},
		{"random-0rtt-mlkem768", "mlkem768x25519plus.random.0rtt." + mPub, mPub, 2, 1, ""},
		{"chain-two-keys", "mlkem768x25519plus.native.0rtt." + xPub + "." + mPub, xPub + "." + mPub, 0, 1, ""},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			uri := base
			if tc.enc != "" {
				uri += "&encryption=" + tc.enc
			}
			srv, err := keqwrt.ParseServerURI(uri)
			if err != nil {
				t.Fatalf("ParseServerURI: %v", err)
			}
			acc, err := extractVLESSAccount(t, srv)
			if err != nil {
				t.Fatalf("BuildCoreConfig: %v", err)
			}
			if acc.Encryption != tc.wantEnc || acc.XorMode != tc.wantXor || acc.Seconds != tc.wantSec || acc.Padding != tc.wantPad {
				t.Fatalf("got enc=%q xor=%d sec=%d pad=%q; want enc=%q xor=%d sec=%d pad=%q",
					acc.Encryption, acc.XorMode, acc.Seconds, acc.Padding,
					tc.wantEnc, tc.wantXor, tc.wantSec, tc.wantPad)
			}
		})
	}

	shortKey := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	invalid := []struct {
		name string
		enc  string
	}{
		{"unknown-scheme", "aes-128-gcm"},
		{"missing-key-segment", "mlkem768x25519plus.native.0rtt"},
		{"bad-mode", "mlkem768x25519plus.bogus.0rtt." + xPub},
		{"bad-rtt", "mlkem768x25519plus.native.2rtt." + xPub},
		{"padding-only", "mlkem768x25519plus.native.0rtt.100-111-1111"},
		{"trailing-padding", "mlkem768x25519plus.native.0rtt." + xPub + ".100-111-1111"},
		{"trailing-dot", "mlkem768x25519plus.native.0rtt." + xPub + "."},
		{"empty-padding", "mlkem768x25519plus.native.0rtt..100-111-1111." + xPub},
		{"wrong-key-len", "mlkem768x25519plus.native.0rtt." + shortKey},
		{"bad-base64", "mlkem768x25519plus.native.0rtt." + xPub + "="},
	}
	for _, tc := range invalid {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			srv, err := keqwrt.ParseServerURI(base + "&encryption=" + tc.enc)
			if err != nil {
				t.Fatalf("ParseServerURI: %v", err)
			}
			if _, err := extractVLESSAccount(t, srv); err == nil {
				t.Fatalf("expected error for encryption=%q", tc.enc)
			}
		})
	}

	t.Run("xray-json-import", func(t *testing.T) {
		raw := `{"outbounds":[{"protocol":"vless","settings":{"address":"example.com","port":443,"id":"5c7bd1be-afa2-47a6-ace3-e2ba79625a39","encryption":"mlkem768x25519plus.native.0rtt.` + xPub + `"},"streamSettings":{"network":"tcp","security":"none"}}]}`
		_, nodes, err := keqwrt.ParseInput(raw)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("ParseInput: count=%d err=%v", len(nodes), err)
		}
		acc, err := extractVLESSAccount(t, nodes[0])
		if err != nil || acc.Encryption != xPub || acc.Seconds != 1 || acc.XorMode != 0 {
			t.Fatalf("unexpected account from JSON: %+v err=%v", acc, err)
		}
	})
}

func TestLiveVLESSEncryptionRoundTrip(t *testing.T) {
	ts204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts204.Close()

	origPingURL := keqwrt.ProxyPingURL
	keqwrt.ProxyPingURL = ts204.URL + "/generate_204"
	defer func() { keqwrt.ProxyPingURL = origPingURL }()

	certPEM, keyPEM, _ := makeSelfSignedCert(t, "enc.keqwrt.local")
	tlsCert := &transtls.Certificate{Certificate: certPEM, Key: keyPEM}

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xPrivB64 := base64.RawURLEncoding.EncodeToString(xPriv.Bytes())
	xPubB64 := base64.RawURLEncoding.EncodeToString(xPriv.PublicKey().Bytes())

	mPriv, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	mPrivB64 := base64.RawURLEncoding.EncodeToString(mPriv.Bytes())
	mPubB64 := base64.RawURLEncoding.EncodeToString(mPriv.EncapsulationKey().Bytes())

	pNative0RTT := freeTCPPort(t)
	pXorPad1RTT := freeTCPPort(t)
	pRandom0RTT := freeTCPPort(t)

	const testUUID = "5c7bd1be-afa2-47a6-ace3-e2ba79625a39"
	vlessUser := &protocol.User{
		Account: serial.ToTypedMessage(&vless.Account{Id: testUUID}),
	}
	listenLoopback := xnet.NewIPOrDomain(xnet.LocalHostIP)
	tlsMsg := serial.ToTypedMessage(&transtls.Config{Certificate: []*transtls.Certificate{tlsCert}})

	mkInbound := func(tag string, port int, useTLS bool, dec string, xorMode uint32, secFrom int64, pad string) *core.InboundHandlerConfig {
		stream := &internet.StreamConfig{ProtocolName: "tcp"}
		if useTLS {
			stream.SecurityType = tlsMsg.Type
			stream.SecuritySettings = []*serial.TypedMessage{tlsMsg}
		}
		return &core.InboundHandlerConfig{
			Tag: tag,
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList:       singlePortList(port),
				Listen:         listenLoopback,
				StreamSettings: stream,
			}),
			ProxySettings: serial.ToTypedMessage(&vlessin.Config{
				Users:       []*protocol.User{vlessUser},
				Decryption:  dec,
				XorMode:     xorMode,
				SecondsFrom: secFrom,
				Padding:     pad,
			}),
		}
	}

	srvCfg := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&apppolicy.Config{}),
		},
		Inbound: []*core.InboundHandlerConfig{
			mkInbound("in-native-0rtt", pNative0RTT, true, xPrivB64, 0, 60, ""),
			mkInbound("in-xor-pad-1rtt", pXorPad1RTT, true, mPrivB64, 1, 0, "100-64-128.50-0-10"),
			mkInbound("in-random-0rtt", pRandom0RTT, false, xPrivB64, 2, 60, ""),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag: "direct",
			ProxySettings: serial.ToTypedMessage(&freedom.Config{
				Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			}),
		}},
	}
	srvInst, err := core.New(srvCfg)
	if err != nil {
		t.Fatalf("server core.New: %v", err)
	}
	if err := srvInst.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	defer srvInst.Close()

	uris := []struct {
		label string
		uri   string
	}{
		{"native-0rtt-x25519", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=tls&sni=enc.keqwrt.local&insecure=1&encryption=mlkem768x25519plus.native.0rtt.%s#Native0RTT", testUUID, pNative0RTT, xPubB64)},
		{"xorpub-1rtt-mlkem768", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=tls&sni=enc.keqwrt.local&insecure=1&encryption=mlkem768x25519plus.xorpub.1rtt.100-64-128.50-0-10.%s#XorPad1RTT", testUUID, pXorPad1RTT, mPubB64)},
		{"random-0rtt-x25519", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none&encryption=mlkem768x25519plus.random.0rtt.%s#Random0RTT", testUUID, pRandom0RTT, xPubB64)},
	}
	nodes := make([]keqwrt.ServerNode, len(uris))
	for i, tc := range uris {
		n, err := keqwrt.ParseServerURI(tc.uri)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.label, err)
		}
		nodes[i] = n
	}

	outcomes := keqwrt.PingServersProxy(nodes, false, 4*time.Second)
	for i, tc := range uris {
		if !outcomes[i].OK {
			t.Fatalf("%s failed ping", tc.label)
		}
	}

	// Two separate TCP connections on one core.Instance exercise cached 0-RTT tickets.
	for _, tc := range []struct {
		label string
		node  keqwrt.ServerNode
	}{
		{"native-0rtt-x25519", nodes[0]},
		{"random-0rtt-x25519", nodes[2]},
	} {
		t.Run("0rtt-reuse-"+tc.label, func(t *testing.T) {
			st := keqwrt.DefaultState()
			st.VpnOn = true
			st.FinalOut = "proxy"
			st.Subs[0].Servers = []keqwrt.ServerNode{tc.node}
			st.ServerID = tc.node.ID
			cfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{
				ListsDir:       filepath.Join(t.TempDir(), "lists"),
				UseRedirect:    true,
				SkipHookConfig: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Inbound = nil
			inst, err := core.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := inst.Start(); err != nil {
				inst.Close()
				t.Fatal(err)
			}
			defer inst.Close()

			tr := &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					dest, derr := xnet.ParseDestination("tcp:" + addr)
					if derr != nil {
						return nil, derr
					}
					return core.Dial(session.SetForcedOutboundTagToContext(ctx, "proxy"), inst, dest)
				},
			}
			cli := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			for reqNum := 1; reqNum <= 2; reqNum++ {
				resp, err := cli.Get(ts204.URL + "/generate_204")
				if err != nil {
					t.Fatalf("request %d: %v", reqNum, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("request %d: status %d", reqNum, resp.StatusCode)
				}
			}
		})
	}
}
