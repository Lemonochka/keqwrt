package keqwrt

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	approuter "github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

func sealTestKeqdroidBackup(t *testing.T, plainJSON []byte, version byte, keyID byte, masterKey []byte, trailing []byte) []byte {
	t.Helper()
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(plainJSON); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := gzBuf.Bytes()

	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)

	var header []byte
	if version == keqbVer1 {
		header = make([]byte, keqbHeaderV1)
		copy(header[0:4], keqbMagic[:])
		header[4] = keqbVer1
		header[5] = keyID
		copy(header[6:22], salt)
	} else {
		header = make([]byte, keqbHeaderV2)
		copy(header[0:4], keqbMagic[:])
		header[4] = keqbVer2
		header[5] = keyID
		copy(header[6:22], salt)
		boxLen := uint32(len(nonce) + len(compressed) + keqbTagLen)
		binary.BigEndian.PutUint32(header[22:26], boxLen)
	}

	fileKey := hkdfSHA256Key32(masterKey, salt, keqbHKDFInfo)
	block, err := aes.NewCipher(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, nonce, compressed, header)

	out := append([]byte{}, header...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	out = append(out, trailing...)
	return out
}

func TestKeqdroidEncryptedBackupV1AndV2Import(t *testing.T) {
	vless1 := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@se.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=6ba85179e30d4fc2&type=tcp#🇸🇪 Швеция"
	vless2 := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@de.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=6ba85179e30d4fc2&type=tcp#🇩🇪 Германия"

	backupMap := map[string]interface{}{
		"format":     "keqdis_backup",
		"version":    1,
		"exportedAt": "2026-12-13T10:00:00Z",
		"data": map[string]interface{}{
			"subscriptions": []map[string]interface{}{
				{
					"id":                  "sub-uuid-1",
					"name":                "Моя подписка",
					"url":                 "https://sub.example.test/api/v1",
					"usedBytes":           1073741824,
					"totalBytes":          int64(10737418240),
					"expiresAt":           "2027-05-01T00:00:00Z",
					"autoUpdate":          true,
					"updateIntervalHours": 6,
					"nameIsAuto":          false,
					"autoSelect":          true,
					"fetchIdentity": map[string]interface{}{
						"enabled":     true,
						"hwid":        "CustomPhoneHWID123",
						"deviceModel": "Keenetic Hopper",
					},
				},
			},
			"servers": map[string]interface{}{
				"activeServerId": "srv-uuid-se",
				"items": []map[string]interface{}{
					{
						"id":             "srv-uuid-se",
						"config":         vless1,
						"type":           "subscription",
						"subscriptionId": "sub-uuid-1",
					},
					{
						"id":         "srv-uuid-de",
						"config":     vless2,
						"type":       "manual",
						"customName": "🇩🇪 Франкфурт Игры",
					},
				},
			},
			"routes": []map[string]interface{}{
				{
					"id":      "rt-ai",
					"enabled": true,
					"content": "sites",
					"sites":   "cat:ai",
					"target":  "server",
					"server":  "srv-uuid-de",
				},
				{
					"id":      "rt-android-only",
					"enabled": true,
					"apps":    []string{"com.whatsapp"},
					"content": "allTraffic",
					"target":  "vpn",
				},
				{
					"id":      "rt-ads",
					"enabled": true,
					"content": "preset",
					"preset":  "ads",
					"target":  "block",
				},
			},
			"appSettings": map[string]interface{}{
				"finalOutbound": "direct",
			},
		},
	}
	plainBytes, err := json.Marshal(backupMap)
	if err != nil {
		t.Fatal(err)
	}
	// Append leftover trailing bytes as old Android overwrites sometimes produced.
	plainWithTail := append(append([]byte{}, plainBytes...), []byte("trailing-old-json}")...)

	devKey := sha256.Sum256([]byte("keqdroid public backup key 1"))
	relKey := sha256.Sum256([]byte("test-only-release-key-for-keqwrt"))
	testReleaseBackupKey = relKey[:]
	defer func() { testReleaseBackupKey = nil }()

	sealedV2Release := sealTestKeqdroidBackup(t, plainWithTail, keqbVer2, keqbKeyRelease, relKey[:], []byte("leftover-tail"))
	sealedV1Dev := sealTestKeqdroidBackup(t, plainBytes, keqbVer1, keqbKeyDev, devKey[:], nil)

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"v2-release-with-tails", sealedV2Release},
		{"v1-dev", sealedV1Dev},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			sockPath := filepath.Join(dir, "ctl.sock")

			b64 := base64.StdEncoding.EncodeToString(tc.raw)
			// Test chunked stage_backup + inspect_backup + import_backup via HandleRPC.
			mid := len(b64) / 2
			// Align split on 4-char base64 boundary.
			mid -= mid % 4
			if _, err := HandleRPC("stage_backup", []byte(`{"chunk":"`+b64[:mid]+`","reset":true}`), statePath, dir, sockPath); err != nil {
				t.Fatalf("stage_backup 1: %v", err)
			}
			if _, err := HandleRPC("stage_backup", []byte(`{"chunk":"`+b64[mid:]+`","reset":false}`), statePath, dir, sockPath); err != nil {
				t.Fatalf("stage_backup 2: %v", err)
			}
			inspRes, err := HandleRPC("inspect_backup", []byte(`{"staged":true}`), statePath, dir, sockPath)
			if err != nil {
				t.Fatalf("inspect_backup: %v", err)
			}
			sum := inspRes.(*BackupSummary)
			if sum.Format != "keqdroid" || !sum.Encrypted || sum.SubsCount != 1 || sum.ServersCount != 2 || sum.RoutesCount != 2 {
				t.Fatalf("unexpected inspect summary: %+v", sum)
			}

			if _, err := HandleRPC("import_backup", []byte(`{"staged":true,"mode":"replace"}`), statePath, dir, sockPath); err != nil {
				t.Fatalf("import_backup: %v", err)
			}
			st, err := LoadState(statePath)
			if err != nil {
				t.Fatal(err)
			}
			if len(st.AllServers()) != 2 {
				t.Fatalf("expected 2 servers imported, got %d", len(st.AllServers()))
			}
			if st.ActiveServer() == nil || st.ActiveServer().Flag != "SE" {
				t.Fatalf("expected active server SE, got %+v", st.ActiveServer())
			}
			if !st.PresetOn("ads") {
				t.Fatalf("expected ads preset enabled from backup")
			}
			// Verify route targeting dedicated server srv-uuid-de was remapped to imported DE server ID.
			foundAI := false
			for _, rt := range st.Routes {
				if rt.Target == "cat:ai" {
					foundAI = true
					srv := st.FindServer(rt.ServerID)
					if rt.Out != "server" || srv == nil || srv.Name != "Франкфурт Игры" || rt.Name != "ИИ-сервисы" {
						t.Fatalf("unexpected AI route mapping: %+v (srv=%+v)", rt, srv)
					}
				}
			}
			if !foundAI {
				t.Fatalf("cat:ai route missing after import: %+v", st.Routes)
			}
		})
	}
}

func TestMultiServerRoutesScopedDNSIsolationAndSleepingDeviceGuard(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	sockPath := filepath.Join(dir, "ctl.sock")

	srvMain, _ := ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@se.example.com:443?security=reality&sni=www.microsoft.com&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=abc#🇸🇪 Швеция")
	srvGame, _ := ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@de.example.com:443?security=reality&sni=www.microsoft.com&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=def#🇩🇪 Германия")
	srvTV, _ := ParseServerURI("vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@nl.example.com:443?security=reality&sni=www.microsoft.com&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=123#🇳🇱 Нидерланды")

	st := DefaultState()
	st.VpnOn = true
	st.Subs[0].Servers = []ServerNode{srvMain, srvGame, srvTV}
	st.ServerID = srvMain.ID
	if err := SaveState(statePath, st); err != nil {
		t.Fatal(err)
	}

	// 1. Add static custom device (PS5 at 192.168.1.55) and pin another static device (TV at 192.168.1.60) to srvTV.
	if _, err := HandleRPC("save_device", []byte(`{"name":"PS5 в гостиной","ip":"192.168.1.55","mac":"AA:BB:CC:11:22:33","icon":"game","manual":true}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_device PS5: %v", err)
	}
	if _, err := HandleRPC("save_device", []byte(`{"name":"Телевизор LG","ip":"192.168.1.60","icon":"tv","manual":true}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_device TV: %v", err)
	}
	if _, err := HandleRPC("set_device", []byte(`{"id":"192.168.1.60","mode":"server","serverId":"`+srvTV.ID+`"}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("set_device TV->srvTV: %v", err)
	}

	// 2. Add device+port-scoped route (PS5 UDP 3074, 50000-65535 -> srvGame) and a device-scoped block on youtube.com.
	if _, err := HandleRPC("save_route", []byte(`{
		"name":"Игровые порты PS5",
		"devices":"aa:bb:cc:11:22:33",
		"allTraffic":true,
		"network":"udp",
		"ports":"3074, 50000-65535",
		"out":"server",
		"serverId":"`+srvGame.ID+`"
	}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_route PS5 ports: %v", err)
	}
	if _, err := HandleRPC("save_route", []byte(`{
		"name":"Блок YouTube только на PS5",
		"devices":"aa:bb:cc:11:22:33",
		"target":"youtube.com",
		"out":"block"
	}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_route scoped block: %v", err)
	}
	// 3. Add a route for a sleeping MAC-only device (no IP known) -> MUST NOT expand into a router-wide block!
	if _, err := HandleRPC("save_route", []byte(`{
		"name":"Спящий планшет",
		"devices":"de:ad:be:ef:00:01",
		"allTraffic":true,
		"out":"block"
	}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_route sleeping MAC: %v", err)
	}

	loaded, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// Enable NamesFallback on srvMain via pings.json and verify TargetStrategy is compiled.
	SetServerNamesFallback(sockPath, srvMain.ID, time.Now().Add(time.Hour).Unix())

	cfg, err := BuildCoreConfig(loaded, CompileOptions{ListsDir: dir, SockPath: sockPath})
	if err != nil {
		t.Fatalf("BuildCoreConfig: %v", err)
	}
	// Instantiate real Xray core to prove every generated outbound, DNS StaticHost, and router rule loads cleanly!
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New failed on multi-server config: %v", err)
	}
	_ = inst.Close()

	// Verify outbounds contain "proxy", "srv_<srvGame>", and "srv_<srvTV>", and "proxy" has TargetStrategy=USE_IP4.
	outTags := map[string]*core.OutboundHandlerConfig{}
	for _, ob := range cfg.Outbound {
		outTags[ob.Tag] = ob
	}
	if outTags["srv_"+srvGame.ID] == nil || outTags["srv_"+srvTV.ID] == nil {
		t.Fatalf("expected dedicated srv_ outbounds, got %v", len(cfg.Outbound))
	}
	rawSender, err := outTags["proxy"].SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if rawSender.(*proxyman.SenderConfig).TargetStrategy != internet.DomainStrategy_USE_IP4 {
		t.Fatalf("expected NamesFallback TargetStrategy USE_IP4 on proxy outbound, got %v", rawSender.(*proxyman.SenderConfig).TargetStrategy)
	}

	// Verify scoped block on youtube.com did NOT leak into global DNS NXDOMAIN blockRules, and sleeping MAC route was skipped.
	_, blockDomains := buildDNSAndRoutingInputs(loaded, loaded.ActiveServer(), dir)
	if len(blockDomains) != 0 {
		t.Fatalf("device-scoped block rule leaked into global DNS NXDOMAIN: %+v", blockDomains)
	}
	var routerCfg *approuter.Config
	var dnsCfg *appdns.Config
	for _, appMsg := range cfg.App {
		instMsg, _ := appMsg.GetInstance()
		switch v := instMsg.(type) {
		case *approuter.Config:
			routerCfg = v
		case *appdns.Config:
			dnsCfg = v
		}
	}
	if len(dnsCfg.StaticHosts) < 5 {
		t.Fatalf("expected DoH bootstrap StaticHosts in app/dns, got %d", len(dnsCfg.StaticHosts))
	}
	for _, rr := range routerCfg.Rule {
		if strings.Contains(rr.RuleTag, "Спящий планшет") {
			t.Fatalf("sleeping MAC-only route without IP must never compile into a global rule: %+v", rr)
		}
	}
}

func TestSubscriptionDeduplicationRenameAndAutoRefresh(t *testing.T) {
	vlessBase := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=6ba85179e30d4fc2&type=tcp"
	vlessAltSNI := "vless://5c7bd1be-afa2-47a6-ace3-e2ba79625a39@1.2.3.4:443?encryption=none&security=reality&sni=cdn2.microsoft.com&fp=chrome&pbk=XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk&sid=6ba85179e30d4fc2&type=tcp"

	subBody := strings.Join([]string{
		vlessBase + "#🇩🇪 Канал 1",
		vlessBase + "#🇩🇪 Копия Канал 2",
		vlessAltSNI + "#🇩🇪 Другой SNI",
	}, "\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Profile-Title", "Provider Default Title")
		w.Header().Set("Profile-Update-Interval", "6")
		_, _ = w.Write([]byte(subBody))
	}))
	defer srv.Close()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	sockPath := filepath.Join(dir, "ctl.sock")

	res, err := HandleRPC("add_input", []byte(`{"text":"`+srv.URL+`","hwidMode":"off"}`), statePath, dir, sockPath)
	if err != nil {
		t.Fatalf("add_input sub: %v", err)
	}
	st := res.(FullViewResponse).State
	var subID string
	for _, s := range st.Subs {
		if s.URL != "" {
			subID = s.ID
			if len(s.Servers) != 2 {
				t.Fatalf("expected 2 deduplicated servers (1 collapsed, 1 distinct SNI), got %d", len(s.Servers))
			}
		}
	}

	// Rename subscription and set 24h autoUpdate via save_sub; verify refresh preserves both.
	if _, err := HandleRPC("save_sub", []byte(`{"id":"`+subID+`","name":"Домашний VPN","autoUpdate":"24h","hwidMode":"off"}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("save_sub: %v", err)
	}
	if _, err := HandleRPC("refresh_sub", []byte(`{"id":"`+subID+`"}`), statePath, dir, sockPath); err != nil {
		t.Fatalf("refresh_sub: %v", err)
	}
	st, _ = LoadState(statePath)
	sub := st.FindSub(subID)
	if sub == nil || sub.Name != "Домашний VPN" || !sub.CustomName || sub.AutoUpdate != "24h" {
		t.Fatalf("custom name or autoUpdate lost after refresh: %+v", sub)
	}

	// Not overdue yet -> RefreshOverdueSubscriptions does 0 fetches.
	if n, _, _ := RefreshOverdueSubscriptions(statePath, sockPath, time.Now().Add(2*time.Hour)); n != 0 {
		t.Fatalf("expected 0 refreshes before 24h interval, got %d", n)
	}
	// After 25h -> RefreshOverdueSubscriptions refreshes it and preserves custom name.
	if n, _, _ := RefreshOverdueSubscriptions(statePath, sockPath, time.Now().Add(25*time.Hour)); n != 1 {
		t.Fatalf("expected 1 overdue refresh after 25h, got %d", n)
	}
	st, _ = LoadState(statePath)
	if st.FindSub(subID).Name != "Домашний VPN" {
		t.Fatalf("custom name lost on background auto-refresh")
	}

	// Verify ParseCloudflareTrace.
	ip, cc := ParseCloudflareTrace("fl=21f1\nip=185.200.118.44\nts=123\nloc=se\nwarp=off\n")
	if ip != "185.200.118.44" || cc != "SE" {
		t.Fatalf("unexpected trace parse: ip=%q cc=%q", ip, cc)
	}
	if _, ccUnknown := ParseCloudflareTrace("ip=1.2.3.4\nloc=XX\n"); ccUnknown != "" {
		t.Fatalf("expected XX country placeholder to be ignored, got %q", ccUnknown)
	}
}

func TestCategoryChipsRoutingHooksAndRuleTagAttribution(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureListsDir(dir); err != nil {
		t.Fatalf("EnsureListsDir: %v", err)
	}

	// 1. Verify all quick category chips in the route editor classify and match cleanly against open micro-lists.
	for _, tc := range []struct {
		token      string
		sampleHost string
		wantProto  string
	}{
		{"cat:ai", "chatgpt.com", ""},
		{"cat:streaming", "netflix.com", ""},
		{"cat:messengers", "telegram.org", ""},
		{"cat:social", "instagram.com", ""},
		{"cat:gaming", "steampowered.com", ""},
		{"cat:ru-banks", "sberbank.ru", ""},
		{"cat:ru-gov", "gosuslugi.ru", ""},
		{"cat:dev", "github.com", ""},
		{"cat:ads", "doubleclick.net", ""},
		{"cat:torrent", "", "bittorrent"},
	} {
		domExpr, _, protoName, err := ClassifyRouteToken(tc.token)
		if err != nil {
			t.Fatalf("ClassifyRouteToken(%s): %v", tc.token, err)
		}
		if protoName != tc.wantProto {
			t.Fatalf("ClassifyRouteToken(%s) proto=%q, want %q", tc.token, protoName, tc.wantProto)
		}
		if tc.sampleHost != "" && !matchDomainExpr(domExpr, tc.sampleHost, false) {
			t.Fatalf("expected %s (%s) to match %s", tc.token, domExpr, tc.sampleHost)
		}
	}

	// 2. Verify neutral runtime hook slot OnConfigureRouting receives live state updates (including DpiReflex).
	var gotReflex bool
	OnConfigureRouting = func(s *State) {
		if s != nil {
			gotReflex = s.DpiReflexEnabled()
		}
	}
	defer func() { OnConfigureRouting = nil }()

	st := DefaultState()
	if rule, verdict := CheckDomainMatch(st, dir, "youtube.com"); rule != "Заблокировано в РФ (Re-filter)" || verdict != "proxy" {
		t.Fatalf("expected youtube.com -> refilter/proxy, got %q/%q", rule, verdict)
	}
	if rule, verdict := CheckDomainMatch(st, dir, "gosuslugi.ru"); rule != "Российские сайты" || verdict != "direct" {
		t.Fatalf("expected gosuslugi.ru -> ru/direct, got %q/%q", rule, verdict)
	}
	if dom, ip, _, err := ClassifyRouteToken("ext:ru-ip.dat:RU"); err != nil || dom != "" || ip != "ext:ru-ip.dat:RU" {
		t.Fatalf("ext:ru-ip.dat:RU must classify as IP rule, got dom=%q ip=%q err=%v", dom, ip, err)
	}
	st.SetDpiReflex(false)
	ConfigureRoutingEngine(st)
	if gotReflex {
		t.Fatalf("expected DpiReflex=false passed to OnConfigureRouting")
	}
	st.SetDpiReflex(true)
	ConfigureRoutingEngine(st)
	if !gotReflex {
		t.Fatalf("expected DpiReflex=true passed to OnConfigureRouting")
	}

	// 3. Verify cleanRuleTag strips both uN: prefix and #N deduplication suffix, and scoped ads block does not trigger global HasActiveAdsBlock.
	if got := cleanRuleTag("u2:ИИ-сервисы #2"); got != "ИИ-сервисы" {
		t.Fatalf("unexpected cleanRuleTag: %q", got)
	}
	_ = xnet.Network_TCP
	scopedSt := DefaultState()
	scopedSt.Routes = append(scopedSt.Routes, RouteEntry{
		ID:      "r_ads_tv",
		Kind:    "rule",
		Target:  "cat:ads",
		Devices: []string{"192.168.1.60"},
		Out:     "block",
		On:      true,
	})
	if scopedSt.HasActiveAdsBlock() {
		t.Fatalf("device-scoped cat:ads block must not mark global ads block active")
	}
}

func TestStreamFetchViaDaemonTunnelAndRunCLI(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "ctl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	// Payload > 4 MiB (5 MiB) to verify release packages larger than subscription maxFetchBytes stream cleanly.
	payload := bytes.Repeat([]byte("keqwrt-stream-chunk-"), (5<<20)/20)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fetch" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if strings.HasPrefix(q.Get("url"), "https://") && q.Get("https_only") != "1" {
			t.Errorf("expected https_only=1 for https URL, got query %q", r.URL.RawQuery)
		}
		if strings.Contains(q.Get("url"), "/fail") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		maxN, _ := strconv.ParseInt(q.Get("max"), 10, 64)
		w.WriteHeader(http.StatusOK)
		if maxN > 0 && int64(len(payload)) > maxN+1 {
			_, _ = w.Write(payload[:maxN+1])
			return
		}
		_, _ = w.Write(payload)
	})}
	defer srv.Close()
	go srv.Serve(ln)

	outOK := filepath.Join(dir, "pkg.tar.gz")
	rc := RunCLI([]string{
		"fetch",
		"-sock", sockPath,
		"-url", "https://github.com/Lemonochka/keqwrt/releases/download/v0.2.3/keqwrt-0.2.3-arm64.tar.gz",
		"-out", outOK,
		"-max", strconv.Itoa(len(payload)),
		"-timeout", "30",
	})
	if rc != 0 {
		t.Fatalf("expected RunCLI fetch rc=0, got %d", rc)
	}
	got, err := os.ReadFile(outOK)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("streamed file mismatch: err=%v len=%d want=%d", err, len(got), len(payload))
	}

	// Oversized response (max = len(payload)-1) must fail and leave neither outPath nor .part behind.
	outBig := filepath.Join(dir, "too_big.tar.gz")
	if err := StreamFetchViaDaemonTunnel(sockPath, "https://github.com/test.bin", outBig, int64(len(payload)-1), 10*time.Second); err == nil {
		t.Fatalf("expected oversized response to fail")
	}
	if _, err := os.Stat(outBig); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist", outBig)
	}
	if _, err := os.Stat(outBig + ".part"); !os.IsNotExist(err) {
		t.Fatalf("expected %s.part to be cleaned up", outBig)
	}

	// Upstream 502 error must return non-zero and leave no partial file.
	outFail := filepath.Join(dir, "fail.tar.gz")
	if rc := RunCLI([]string{"fetch", "-sock", sockPath, "-url", "https://github.com/fail", "-out", outFail, "-max", "1024", "-timeout", "10"}); rc == 0 {
		t.Fatalf("expected HTTP 502 fetch to return non-zero")
	}
	if _, err := os.Stat(outFail); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist on failure", outFail)
	}
}
