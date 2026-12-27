package keqwrt_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/lite/distro/core"
	"github.com/xtls/xray-core/lite/keqwrt"
	"github.com/xtls/xray-core/proxy/freedom"
	proxyhy "github.com/xtls/xray-core/proxy/hysteria"
	hyacc "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	mkcpaes "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	mkcpheader "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	transgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	httpheader "github.com/xtls/xray-core/transport/internet/headers/http"
	transhu "github.com/xtls/xray-core/transport/internet/httpupgrade"
	transhy "github.com/xtls/xray-core/transport/internet/hysteria"
	transkcp "github.com/xtls/xray-core/transport/internet/kcp"
	transtcp "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	transtls "github.com/xtls/xray-core/transport/internet/tls"
	transws "github.com/xtls/xray-core/transport/internet/websocket"
)

func TestParseAllProtocolsAndFragments(t *testing.T) {
	// 1. VLESS Reality + Vision + spaces & '#' & emoji in fragment
	vlessRaw := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=6ba85179e30d4fc2&type=tcp#🇫🇮 Финляндия #1 | Быстрый"
	srv1, err := keqwrt.ParseServerURI(vlessRaw)
	if err != nil {
		t.Fatalf("parse vless raw: %v", err)
	}
	if srv1.Flag != "FI" || srv1.Name != "Финляндия #1 | Быстрый" || srv1.Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected vless parsed: %+v", srv1)
	}

	// 2. VLESS XHTTP + Reality + extra JSON
	vlessXHTTP := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@de.example.com:443?type=xhttp&path=%2Fx7q&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D&security=reality&sni=www.microsoft.com&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=abc#🇩🇪 Германия"
	srv2, err := keqwrt.ParseServerURI(vlessXHTTP)
	if err != nil {
		t.Fatalf("parse vless xhttp: %v", err)
	}
	if srv2.Flag != "DE" || srv2.Transport != "xhttp" || srv2.XHTTPPath != "/x7q" || srv2.XHTTPExtra == "" {
		t.Fatalf("unexpected xhttp parsed: %+v", srv2)
	}

	// 3. Hysteria2 with authority port range + insecure=1 + base64 pin containing '+' + bandwidth
	rawPin := make([]byte, 32)
	rawPin[0], rawPin[1], rawPin[2] = 0xfb, 0xef, 0xff // base64 starts with "++//"
	pinB64 := base64.StdEncoding.EncodeToString(rawPin)
	hy2 := "hy2://my-secret-pass@se.example.com:20000-20010/?sni=hy.test&insecure=1&up=50&down=200mbps&hop-interval=10-20&obfs=salamander&obfs-password=obfspw&pinSHA256=" + pinB64 + "#🇸🇪 Швеция"
	srv3, err := keqwrt.ParseServerURI(hy2)
	if err != nil {
		t.Fatalf("parse hy2: %v", err)
	}
	if srv3.Flag != "SE" || srv3.Proto != "HY2" || srv3.Port != 20000 || srv3.Hy2MPort != "20000-20010" || !srv3.AllowInsecure || srv3.CertPinHex == "" {
		t.Fatalf("unexpected hy2 parsed: %+v", srv3)
	}
	// Reject Hysteria v1
	if _, err := keqwrt.ParseServerURI("hysteria://example.com:443?protocol=udp&auth_str=abc&upmbps=10&downmbps=50"); err == nil {
		t.Fatalf("expected hysteria v1 link to be rejected")
	}

	// 4. CDN-fronted VLESS nodes sharing host:port+uuid with different SNI must get unique IDs
	cdn1, _ := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@eu124.cdn77.icu:8443?security=reality&sni=na5.cdn77.icu&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk#США Чикаго")
	cdn2, _ := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@eu124.cdn77.icu:8443?security=reality&sni=na10.cdn77.icu&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk#США Феникс")
	if cdn1.ID == cdn2.ID || cdn1.Flag != "US" || cdn2.Flag != "US" {
		t.Fatalf("CDN nodes collided or missed US flag: %+v vs %+v", cdn1, cdn2)
	}

	// 5. VLESS gRPC, WS (with ?ed=2048), HTTPUpgrade, mKCP, TCP HTTP
	vGrpc, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?type=grpc&serviceName=gunSvc&mode=multi&authority=grpc.example.com&security=tls&sni=grpc.example.com#gRPC")
	if err != nil || vGrpc.Transport != "grpc" || !vGrpc.MultiMode || vGrpc.ServiceName != "gunSvc" {
		t.Fatalf("parse grpc failed: %+v, err=%v", vGrpc, err)
	}
	vWS, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?type=ws&path=%2Fws%3Fed%3D2048&host=ws.example.com&alpn=h2,http/1.1&security=tls#WS")
	if err != nil || vWS.Transport != "ws" || vWS.WSPath != "/ws" || vWS.EarlyData != 2048 {
		t.Fatalf("parse ws failed: %+v, err=%v", vWS, err)
	}
	vHU, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?type=httpupgrade&path=%2Fup&host=hu.example.com&security=tls#HU")
	if err != nil || vHU.Transport != "httpupgrade" || vHU.WSPath != "/up" {
		t.Fatalf("parse httpupgrade failed: %+v, err=%v", vHU, err)
	}
	vKCP, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:4000?type=kcp&headerType=wechat-video&seed=myseed&mtu=1350&tti=30#KCP")
	if err != nil || vKCP.Transport != "kcp" || vKCP.HeaderType != "wechat" || vKCP.KCPSeed != "myseed" {
		t.Fatalf("parse kcp failed: %+v, err=%v", vKCP, err)
	}
	vHTTP, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:80?type=tcp&headerType=http&host=cdn.example.com&path=%2Fvideo#TCP-HTTP")
	if err != nil || vHTTP.Transport != "tcp" || vHTTP.HeaderType != "http" {
		t.Fatalf("parse tcp-http failed: %+v, err=%v", vHTTP, err)
	}

	// 6. AmneziaWG 2.0 INI
	awgIni := `# Дача
[Interface]
PrivateKey = QHlTSdLIcXG5Ks9nKwymmyaAoIocIF9JS9PfaytaTW8=
Address = 10.66.0.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 33
H1 = 1206432101-1206432200
I1 = <b 0xc70000000108><r 24><t>

[Peer]
PublicKey = F9FTEQ+TXTE6UrRMZhE9z3nLPIFIcGLaBghcdl5Fv2k=
Endpoint = 95.165.1.2:51820
PersistentKeepalive = 25
AllowedIPs = 0.0.0.0/0
`
	_, awgSrvs, err := keqwrt.ParseInput(awgIni)
	if err != nil || len(awgSrvs) != 1 {
		t.Fatalf("parse awg: %v", err)
	}
	srv4 := awgSrvs[0]

	// 7. Compile config.pb for EVERY protocol and transport and instantiate real Xray core.New!
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")
	for _, tc := range []struct {
		name string
		srv  keqwrt.ServerNode
		red  bool
	}{
		{"vless-raw-tproxy", srv1, false},
		{"vless-xhttp-redirect", srv2, true},
		{"vless-grpc", vGrpc, false},
		{"vless-ws", vWS, false},
		{"vless-httpupgrade", vHU, false},
		{"vless-kcp", vKCP, false},
		{"vless-tcp-http", vHTTP, false},
		{"hy2-salamander-hop", srv3, false},
		{"awg2", srv4, false},
	} {
		st := keqwrt.DefaultState()
		st.VpnOn = true
		st.Routes[0].On = true
		st.Subs[0].Servers = []keqwrt.ServerNode{tc.srv}
		st.ServerID = tc.srv.ID

		pbPath := filepath.Join(dir, tc.name+".pb")
		if err := keqwrt.CompileConfigFile(st, pbPath, keqwrt.CompileOptions{
			ListsDir:    listsDir,
			UseRedirect: tc.red,
		}); err != nil {
			t.Fatalf("%s compile failed: %v", tc.name, err)
		}
		rawPB, err := os.ReadFile(pbPath)
		if err != nil {
			t.Fatalf("%s read pb: %v", tc.name, err)
		}
		loaded, err := core.LoadConfig("protobuf", bytes.NewReader(rawPB))
		if err != nil {
			t.Fatalf("%s LoadConfig protobuf failed: %v", tc.name, err)
		}
		inst, err := core.New(loaded)
		if err != nil {
			t.Fatalf("%s core.New failed: %v", tc.name, err)
		}
		_ = inst.Close()
	}
}

func TestMicroListsCheckAndDaemonSocket(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	listsDir := filepath.Join(dir, "lists")
	sockPath := filepath.Join(dir, "ctl.sock")

	// Also verify legacy duplicate IDs in state.json get deduplicated on LoadState!
	legacyJSON := `{
		"vpnOn": false,
		"auto": true,
		"subs": [{
			"id": "manual",
			"name": "Вручную",
			"servers": [
				{"id":"n_dup","name":"США Чикаго","proto":"VLESS","address":"eu.cdn.test","port":8443,"uuid":"5c7bd1be-afa2-47a6-ace3-e2ba79625a39","security":"reality","sni":"na1.cdn.test","pbk":"XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk"},
				{"id":"n_dup","name":"США Майами","proto":"VLESS","address":"eu.cdn.test","port":8443,"uuid":"5c7bd1be-afa2-47a6-ace3-e2ba79625a39","security":"reality","sni":"na2.cdn.test","pbk":"XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk"}
			]
		}]
	}`
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := keqwrt.LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState legacy: %v", err)
	}
	if st.Subs[0].Servers[0].ID == st.Subs[0].Servers[1].ID {
		t.Fatalf("duplicate IDs were not repaired: %+v", st.Subs[0].Servers)
	}
	if st.AutoSubID != "manual" {
		t.Fatalf("legacy auto=true did not migrate to autoSubId: got %q", st.AutoSubID)
	}
	_ = keqwrt.SaveState(statePath, st)

	if _, err := keqwrt.HandleRPC("add_rule", []byte(`{"target":"geosite:openai","out":"proxy"}`), statePath, listsDir, sockPath); err != nil {
		t.Fatalf("rpc add_rule: %v", err)
	}
	if _, err := keqwrt.HandleRPC("add_rule", []byte(`{"target":"blocked-test.ru","out":"proxy"}`), statePath, listsDir, sockPath); err != nil {
		t.Fatalf("rpc add_rule ru exception: %v", err)
	}
	st, _ = keqwrt.LoadState(statePath)
	rule, verdict := keqwrt.CheckDomainMatch(st, listsDir, "chatgpt.com")
	if rule != "geosite:openai" || verdict != "proxy" {
		t.Fatalf("expected geosite:openai->proxy, got %s->%s", rule, verdict)
	}
	// Custom rule sits above Российские сайты by default -> matches proxy
	rule, verdict = keqwrt.CheckDomainMatch(st, listsDir, "blocked-test.ru")
	if rule != "blocked-test.ru" || verdict != "proxy" {
		t.Fatalf("expected top rule blocked-test.ru->proxy, got %s->%s", rule, verdict)
	}
	// Move Российские сайты (p_ru) above blocked-test.ru -> nowРоссийские сайты wins!
	if _, err := keqwrt.HandleRPC("move_route", []byte(`{"id":"p_ru","beforeId":"`+st.Routes[1].ID+`"}`), statePath, listsDir, sockPath); err != nil {
		t.Fatalf("rpc move_route: %v", err)
	}
	st, _ = keqwrt.LoadState(statePath)
	rule, verdict = keqwrt.CheckDomainMatch(st, listsDir, "blocked-test.ru")
	if rule != "Российские сайты" || verdict != "direct" {
		t.Fatalf("expected reordered Российские сайты->direct, got %s->%s", rule, verdict)
	}

	// Verify rpcd ACL covers every rpc.declare method in keqwrt.js so LuCI never gets -32002 Access denied.
	aclBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "openwrt", "files", "usr", "share", "rpcd", "acl.d", "luci-app-keqwrt.json"))
	if err != nil {
		t.Fatalf("read rpcd acl: %v", err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "openwrt", "files", "www", "luci-static", "resources", "view", "keqwrt.js"))
	if err != nil {
		t.Fatalf("read keqwrt.js: %v", err)
	}
	aclStr := string(aclBytes)
	for _, line := range bytes.Split(jsBytes, []byte("\n")) {
		idx := bytes.Index(line, []byte("method: '"))
		if idx < 0 {
			continue
		}
		rest := line[idx+len("method: '"):]
		end := bytes.IndexByte(rest, '\'')
		if end <= 0 {
			continue
		}
		m := string(rest[:end])
		if !bytes.Contains([]byte(aclStr), []byte(`"`+m+`"`)) {
			t.Fatalf("RPC method %q declared in keqwrt.js is missing from luci-app-keqwrt.json ACL!", m)
		}
	}

	cfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{ListsDir: listsDir, UseRedirect: true})
	if err != nil {
		t.Fatalf("BuildCoreConfig: %v", err)
	}
	for _, ib := range cfg.Inbound {
		if ib.Tag == "in-tproxy" || ib.Tag == "in-dev-proxy" {
			rcInst, err := ib.ReceiverSettings.GetInstance()
			if err != nil {
				t.Fatalf("ReceiverSettings.GetInstance(%s): %v", ib.Tag, err)
			}
			if !rcInst.(*proxyman.ReceiverConfig).ReceiveOriginalDestination {
				t.Fatalf("%s must set ReceiveOriginalDestination=true for TCP transparent proxy", ib.Tag)
			}
		}
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	defer inst.Close()

	rt, err := keqwrt.StartDaemonRuntime(inst, sockPath, statePath, listsDir)
	if err != nil {
		t.Fatalf("StartDaemonRuntime: %v", err)
	}
	defer rt.Close()

	ts := &dispatcher.TrackedSession{
		InboundTag:  "in-tproxy",
		OutboundTag: "proxy",
		RuleTag:     "u0:geosite:openai",
		SrcIP:       "192.168.1.31",
		OrigDest:    xnet.TCPDestination(xnet.ParseAddress("172.64.155.209"), 443),
		FinalDest:   xnet.TCPDestination(xnet.ParseAddress("chatgpt.com"), 443),
	}
	done := dispatcher.OnTrackSession(ts)
	ts.DownBytes.Add(1450000)
	ts.UpBytes.Add(220000)

	conns := keqwrt.QueryDaemonConnections(sockPath)
	if len(conns) != 1 || conns[0].Target != "chatgpt.com:443" || conns[0].Rule != "geosite:openai" {
		t.Fatalf("unexpected conns: %+v", conns)
	}
	det, err := keqwrt.QueryDaemonConnDetail(sockPath, conns[0].ID)
	if err != nil || det.Lists == "нет в базе" {
		t.Fatalf("unexpected detail: %+v, err=%v", det, err)
	}
	done()
}

func TestLiveHysteria2TransportsProxyPingAndAutoFailover(t *testing.T) {
	// 1. Local HTTPS 204 target (stands in for connectivitycheck.gstatic.com/generate_204).
	ts204 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts204.Close()

	origPingURL := keqwrt.ProxyPingURL
	keqwrt.ProxyPingURL = ts204.URL + "/generate_204"
	defer func() { keqwrt.ProxyPingURL = origPingURL }()

	// 2. Self-signed TLS cert for local Hysteria2 + VLESS TLS inbounds.
	certPEM, keyPEM, pinB64 := makeSelfSignedCert(t, "test.keqwrt.local")
	tlsCert := &transtls.Certificate{Certificate: certPEM, Key: keyPEM}

	hyPort := freeUDPPort(t)
	grpcPort := freeTCPPort(t)
	wsPort := freeTCPPort(t)
	huPort := freeTCPPort(t)
	kcpPort := freeUDPPort(t)
	httpPort := freeTCPPort(t)
	deadPort := freeTCPPort(t)

	testUUID := "5c7bd1be-afa2-47a6-ace3-e2ba79625a39"
	vlessUser := &protocol.User{
		Account: serial.ToTypedMessage(&vless.Account{Id: testUUID}),
	}
	listenLoopback := xnet.NewIPOrDomain(xnet.LocalHostIP)

	mkTLSServer := func(alpn []string) *serial.TypedMessage {
		return serial.ToTypedMessage(&transtls.Config{
			Certificate:  []*transtls.Certificate{tlsCert},
			NextProtocol: alpn,
		})
	}

	// Build a real Xray 26 multi-inbound server hosting Hysteria2 + 5 VLESS transports!
	srvCfg := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&apppolicy.Config{}),
		},
		Inbound: []*core.InboundHandlerConfig{
			// Hysteria2 + salamander
			{
				Tag: "in-hy2",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(hyPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName:     "hysteria",
						SecurityType:     mkTLSServer([]string{"h3"}).Type,
						SecuritySettings: []*serial.TypedMessage{mkTLSServer([]string{"h3"})},
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "hysteria",
							Settings:     serial.ToTypedMessage(&transhy.Config{UdpIdleTimeout: 60}),
						}},
						Udpmasks: []*serial.TypedMessage{
							serial.ToTypedMessage(&salamander.Config{Password: "salapass"}),
						},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&proxyhy.ServerConfig{
					Users: []*protocol.User{{
						Account: serial.ToTypedMessage(&hyacc.Account{Auth: "hy2secret"}),
					}},
				}),
			},
			// VLESS gRPC + TLS
			{
				Tag: "in-grpc",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(grpcPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName:     "grpc",
						SecurityType:     mkTLSServer([]string{"h2"}).Type,
						SecuritySettings: []*serial.TypedMessage{mkTLSServer([]string{"h2"})},
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "grpc",
							Settings:     serial.ToTypedMessage(&transgrpc.Config{ServiceName: "keqgrpc"}),
						}},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessin.Config{
					Users:      []*protocol.User{vlessUser},
					Decryption: "none",
				}),
			},
			// VLESS WebSocket + TLS
			{
				Tag: "in-ws",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(wsPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName:     "websocket",
						SecurityType:     mkTLSServer([]string{"http/1.1"}).Type,
						SecuritySettings: []*serial.TypedMessage{mkTLSServer([]string{"http/1.1"})},
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "websocket",
							Settings:     serial.ToTypedMessage(&transws.Config{Path: "/ws"}),
						}},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessin.Config{
					Users:      []*protocol.User{vlessUser},
					Decryption: "none",
				}),
			},
			// VLESS HTTPUpgrade + TLS
			{
				Tag: "in-hu",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(huPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName:     "httpupgrade",
						SecurityType:     mkTLSServer([]string{"http/1.1"}).Type,
						SecuritySettings: []*serial.TypedMessage{mkTLSServer([]string{"http/1.1"})},
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "httpupgrade",
							Settings:     serial.ToTypedMessage(&transhu.Config{Path: "/hu"}),
						}},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessin.Config{
					Users:      []*protocol.User{vlessUser},
					Decryption: "none",
				}),
			},
			// VLESS mKCP + seed + wechat header
			{
				Tag: "in-kcp",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(kcpPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "mkcp",
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "mkcp",
							Settings:     serial.ToTypedMessage(&transkcp.Config{Mtu: 1350, Tti: 20}),
						}},
						Udpmasks: []*serial.TypedMessage{
							serial.ToTypedMessage(&mkcpaes.Config{Password: "kcpseed"}),
							serial.ToTypedMessage(&mkcpheader.Config{ID: 4}),
						},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessin.Config{
					Users:      []*protocol.User{vlessUser},
					Decryption: "none",
				}),
			},
			// VLESS TCP + HTTP header
			{
				Tag: "in-tcp-http",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: singlePortList(httpPort),
					Listen:   listenLoopback,
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "tcp",
						TransportSettings: []*internet.TransportConfig{{
							ProtocolName: "tcp",
							Settings: serial.ToTypedMessage(&transtcp.Config{
								HeaderSettings: serial.ToTypedMessage(&httpheader.Config{
									Response: &httpheader.ResponseConfig{},
								}),
							}),
						}},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessin.Config{
					Users:      []*protocol.User{vlessUser},
					Decryption: "none",
				}),
			},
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

	links := []struct {
		label   string
		uri     string
		wantOK  bool
	}{
		{"hy2-insecure", fmt.Sprintf("hy2://hy2secret@127.0.0.1:%d?sni=test.keqwrt.local&insecure=1&obfs=salamander&obfs-password=salapass#HY2 Insecure", hyPort), true},
		{"hy2-pinned", fmt.Sprintf("hysteria2://hy2secret@127.0.0.1:%d?sni=test.keqwrt.local&pinSHA256=%s&obfs=salamander&obfs-password=salapass#HY2 Pinned", hyPort, pinB64), true},
		{"vless-grpc", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=grpc&serviceName=keqgrpc&security=tls&sni=test.keqwrt.local&insecure=1#gRPC", testUUID, grpcPort), true},
		{"vless-ws", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=ws&path=%%2Fws%%3Fed%%3D2048&alpn=h2,http/1.1&security=tls&sni=test.keqwrt.local&insecure=1#WS", testUUID, wsPort), true},
		{"vless-hu", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=httpupgrade&path=%%2Fhu&security=tls&sni=test.keqwrt.local&insecure=1#HTTPUpgrade", testUUID, huPort), true},
		{"vless-kcp", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=kcp&headerType=wechat-video&seed=kcpseed&mtu=1350&tti=20#mKCP", testUUID, kcpPort), true},
		{"vless-http", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&headerType=http&host=cdn.local&path=%%2F#TCP-HTTP", testUUID, httpPort), true},
		{"dead-node", fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none#Dead", testUUID, deadPort), false},
	}

	nodes := make([]keqwrt.ServerNode, len(links))
	for i, l := range links {
		n, err := keqwrt.ParseServerURI(l.uri)
		if err != nil {
			t.Fatalf("parse %s: %v", l.label, err)
		}
		nodes[i] = n
	}

	t.Run("bad neighbor in subscription", func(t *testing.T) {
		link := links[3].uri
		body := "vless://invalid-uuid-too-long-to-be-a-custom-identifier@127.0.0.1:443#Bad\n" + link
		_, sub, err := keqwrt.ParseInput(base64.StdEncoding.EncodeToString([]byte(body)))
		if err != nil || len(sub) != 2 || sub[1].ID != nodes[3].ID {
			t.Fatalf("subscription parse: %d nodes, %v", len(sub), err)
		}
		solo := []keqwrt.ServerNode{nodes[3]}
		if !keqwrt.PingServersProxy(solo, false, 4*time.Second)[0].OK {
			t.Fatal("standalone probe failed")
		}
		res := keqwrt.PingServersProxy(sub, false, 4*time.Second)
		if res[0].OK || sub[0].FailCount != 1 || !res[1].OK || sub[1].Dead {
			t.Errorf("mixed subscription: %+v", res)
		}
	})
	t.Run("temporary failure", func(t *testing.T) {
		var requests atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer target.Close()
		prev := keqwrt.ProxyPingURL
		keqwrt.ProxyPingURL = target.URL
		defer func() { keqwrt.ProxyPingURL = prev }()
		pair := []keqwrt.ServerNode{nodes[3], nodes[7]}
		seen := map[string]bool{}
		keqwrt.PingServersBatched(pair, false, 4*time.Second, func(part map[string]keqwrt.PingOutcome) {
			for id, res := range part {
				if seen[id] || res.OK != (id == pair[0].ID) {
					t.Errorf("published %+v", part)
				}
				seen[id] = true
			}
		})
		if len(seen) != 2 || pair[0].Ping == nil || pair[0].FailCount != 0 || !pair[1].Dead || pair[1].FailCount != 1 {
			t.Errorf("seen=%v failures=%d,%d", seen, pair[0].FailCount, pair[1].FailCount)
		}
	})
	t.Run("fast results before slow neighbor", func(t *testing.T) {
		list := []keqwrt.ServerNode{nodes[7], nodes[3], nodes[0], nodes[2], nodes[4]}
		start := time.Now()
		var fast time.Duration
		keqwrt.PingServersBatched(list, false, time.Second, func(part map[string]keqwrt.PingOutcome) {
			if part[list[4].ID].OK {
				fast = time.Since(start)
			}
		})
		t.Logf("fifth result %v, total %v", fast, time.Since(start))
		if fast == 0 || fast >= time.Second {
			t.Error("fifth server blocked by first")
		}
	})

	outcomes := keqwrt.PingServersProxy(nodes, false, 4*time.Second)
	for i, l := range links {
		t.Logf("probe %-14s => OK=%v ms=%d", l.label, outcomes[i].OK, outcomes[i].Ms)
		if outcomes[i].OK != l.wantOK {
			t.Errorf("proxy ping %s: got OK=%v (ms=%d), want %v", l.label, outcomes[i].OK, outcomes[i].Ms, l.wantOK)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	// 3. Test Auto mode watchdog failover + in-memory HotSwapProxyOutbound!
	shortDir, err := os.MkdirTemp("", "kw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	statePath := filepath.Join(shortDir, "s.json")
	listsDir := filepath.Join(shortDir, "lists")
	sockPath := filepath.Join(shortDir, "c.sock")

	deadNode := nodes[len(nodes)-1]
	deadNode.Dead = false // pretend it was alive when connected, then died mid-session
	liveHy2 := nodes[0]

	st := keqwrt.DefaultState()
	st.VpnOn = true
	st.AutoSubID = "sub_test"
	st.Auto = true
	st.Subs = []keqwrt.Subscription{
		{
			ID:      "sub_test",
			Name:    "Test Sub",
			URL:     "https://example.com/sub",
			Servers: []keqwrt.ServerNode{deadNode, liveHy2},
		},
		{ID: "manual", Name: "Вручную", Servers: []keqwrt.ServerNode{}},
	}
	st.ServerID = deadNode.ID
	if err := keqwrt.SaveState(statePath, st); err != nil {
		t.Fatal(err)
	}

	// Build minimal client instance starting on deadNode as "proxy"
	deadOutCfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{ListsDir: listsDir, UseRedirect: true})
	if err != nil {
		t.Fatalf("BuildCoreConfig client: %v", err)
	}
	// Strip inbounds so test doesn't bind privileged DNS/TProxy ports
	deadOutCfg.Inbound = nil
	cliInst, err := core.New(deadOutCfg)
	if err != nil {
		t.Fatalf("client core.New: %v", err)
	}
	if err := cliInst.Start(); err != nil {
		t.Fatalf("client Start: %v", err)
	}
	defer cliInst.Close()

	rt, err := keqwrt.StartDaemonRuntime(cliInst, sockPath, statePath, listsDir)
	if err != nil {
		t.Fatalf("StartDaemonRuntime: %v", err)
	}
	defer rt.Close()

	// Simulate 6 consecutive seconds of silent uplink traffic (sent > 0, received == 0)
	switched := false
	deadline := time.Now().Add(9 * time.Second)
	for time.Now().Before(deadline) {
		dispatcher.TotalProxyUpBytes.Add(2048)
		time.Sleep(1050 * time.Millisecond)
		curSt, _ := keqwrt.LoadState(statePath)
		if curSt != nil && curSt.ServerID == liveHy2.ID {
			switched = true
			break
		}
	}
	if !switched {
		curSt, _ := keqwrt.LoadState(statePath)
		t.Fatalf("auto watchdog did not fail over from dead node %s to live HY2 %s (cur=%v)", deadNode.ID, liveHy2.ID, curSt.ServerID)
	}
}

func makeSelfSignedCert(t *testing.T, cn string) (certPEM, keyPEM []byte, pinB64 string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pinB64 = base64.StdEncoding.EncodeToString(sum[:])

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, pinB64
}

func singlePortList(port int) *xnet.PortList {
	return &xnet.PortList{Range: []*xnet.PortRange{{From: uint32(port), To: uint32(port)}}}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestXHTTPXmuxDefaultsAndDNSServeStale(t *testing.T) {
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")

	extractSplitHTTP := func(t *testing.T, extra string) (*splithttp.Config, *appdns.Config) {
		t.Helper()
		srv, err := keqwrt.ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@pl.example.com:443?type=xhttp&mode=auto&security=reality&sni=cdn.example.com&fp=firefox&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=abc#Poland")
		if err != nil {
			t.Fatalf("parse xhttp: %v", err)
		}
		srv.XHTTPExtra = extra
		st := keqwrt.DefaultState()
		st.VpnOn = true
		st.FinalOut = "proxy"
		st.Subs[0].Servers = []keqwrt.ServerNode{srv}
		st.ServerID = srv.ID

		cfg, err := keqwrt.BuildCoreConfig(st, keqwrt.CompileOptions{ListsDir: listsDir})
		if err != nil {
			t.Fatalf("compile failed: %v", err)
		}
		inst, err := core.New(cfg)
		if err != nil {
			t.Fatalf("core.New failed: %v", err)
		}
		_ = inst.Close()

		var shCfg *splithttp.Config
		for _, ob := range cfg.Outbound {
			if ob.Tag != "proxy" {
				continue
			}
			scInst, err := ob.SenderSettings.GetInstance()
			if err != nil {
				t.Fatalf("SenderSettings.GetInstance: %v", err)
			}
			sc := scInst.(*proxyman.SenderConfig)
			for _, ts := range sc.StreamSettings.TransportSettings {
				if ts.ProtocolName == "splithttp" {
					instTS, err := ts.Settings.GetInstance()
					if err != nil {
						t.Fatalf("TransportSettings.GetInstance: %v", err)
					}
					shCfg = instTS.(*splithttp.Config)
				}
			}
		}
		if shCfg == nil || shCfg.Xmux == nil {
			t.Fatalf("expected splithttp.Config with non-nil Xmux, got %+v", shCfg)
		}

		var dnsCfg *appdns.Config
		for _, appMsg := range cfg.App {
			appInst, err := appMsg.GetInstance()
			if err != nil {
				t.Fatalf("App.GetInstance: %v", err)
			}
			if dc, ok := appInst.(*appdns.Config); ok {
				dnsCfg = dc
			}
		}
		if dnsCfg == nil {
			t.Fatalf("expected appdns.Config in compiled core.Config")
		}
		return shCfg, dnsCfg
	}

	// 1. Remnawave-style extra without xmux block must still get 4-socket pool + rotation defaults and DNS serveStale
	sh1, dns1 := extractSplitHTTP(t, `{"mode":"auto","xPaddingBytes":"100-1342"}`)
	if sh1.Xmux.GetNormalizedMaxConnections().From != 4 || sh1.Xmux.GetNormalizedMaxConnections().To != 4 {
		t.Fatalf("expected default MaxConnections 4..4, got %+v", sh1.Xmux.MaxConnections)
	}
	if sh1.Xmux.GetNormalizedHMaxRequestTimes().From != 600 || sh1.Xmux.GetNormalizedHMaxRequestTimes().To != 900 {
		t.Fatalf("expected default HMaxRequestTimes 600..900, got %+v", sh1.Xmux.HMaxRequestTimes)
	}
	if sh1.Xmux.GetNormalizedHMaxReusableSecs().From != 1800 || sh1.Xmux.GetNormalizedHMaxReusableSecs().To != 3000 {
		t.Fatalf("expected default HMaxReusableSecs 1800..3000, got %+v", sh1.Xmux.HMaxReusableSecs)
	}
	if !dns1.ServeStale || dns1.ServeExpiredTTL != 3600 {
		t.Fatalf("expected DNS ServeStale=true ServeExpiredTTL=3600, got stale=%v ttl=%d", dns1.ServeStale, dns1.ServeExpiredTTL)
	}
	for _, ns := range dns1.NameServer {
		if ns.TimeoutMs != 2500 {
			t.Fatalf("nameserver %s expected TimeoutMs=2500, got %d", ns.Id, ns.TimeoutMs)
		}
	}

	// 2. Partial xmux with maxConcurrency (and conflicting maxConnections) drops maxConnections and fills rotation
	sh2, _ := extractSplitHTTP(t, `{"xmux":{"maxConcurrency":"16-32","maxConnections":2}}`)
	if sh2.Xmux.GetNormalizedMaxConcurrency().From != 16 || sh2.Xmux.GetNormalizedMaxConcurrency().To != 32 {
		t.Fatalf("expected MaxConcurrency 16..32, got %+v", sh2.Xmux.MaxConcurrency)
	}
	if sh2.Xmux.GetNormalizedMaxConnections().To != 0 {
		t.Fatalf("expected MaxConnections cleared when MaxConcurrency is set, got %+v", sh2.Xmux.MaxConnections)
	}
	if sh2.Xmux.GetNormalizedHMaxRequestTimes().From != 600 || sh2.Xmux.GetNormalizedHMaxReusableSecs().From != 1800 {
		t.Fatalf("expected unspecified rotation fields to get defaults, got %+v", sh2.Xmux)
	}

	// 3. Explicit 0 override in xmux disables that specific rotation limit
	sh3, _ := extractSplitHTTP(t, `{"xmux":{"maxConnections":2,"hMaxRequestTimes":0}}`)
	if sh3.Xmux.GetNormalizedMaxConnections().From != 2 || sh3.Xmux.GetNormalizedMaxConnections().To != 2 {
		t.Fatalf("expected explicit MaxConnections 2..2, got %+v", sh3.Xmux.MaxConnections)
	}
	if sh3.Xmux.GetNormalizedHMaxRequestTimes().To != 0 {
		t.Fatalf("expected explicit hMaxRequestTimes:0 to disable request limit, got %+v", sh3.Xmux.HMaxRequestTimes)
	}
	if sh3.Xmux.GetNormalizedHMaxReusableSecs().From != 1800 {
		t.Fatalf("expected unspecified hMaxReusableSecs to retain default, got %+v", sh3.Xmux.HMaxReusableSecs)
	}
}
