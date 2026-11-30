package keqwrt

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"

	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
)

type quietLogHandler struct{}

func (quietLogHandler) Handle(clog.Message)     {}
func (quietLogHandler) Severity() clog.Severity { return clog.Severity_Unknown }

type overviewData struct {
	State       *State      `json:"state"`
	Devices     []LANDevice `json:"devices"`
	CoreVersion string      `json:"coreVersion"`
	PingRev     int64       `json:"pingRev"`
	Pinging     bool        `json:"pinging"`
}

type FullViewResponse struct {
	overviewData
	Live LiveStatus `json:"live"`
}

func RunCLI(args []string) int {
	if total := systemMemoryBytes(); total > 0 && total <= 96<<20 && debug.SetMemoryLimit(-1) > 20<<20 {
		debug.SetMemoryLimit(20 << 20)
	}
	// Prevent geodata debug logs from polluting stdout JSON read by rpcd.
	clog.RegisterHandler(quietLogHandler{})
	if os.Getenv("SSL_CERT_DIR") == "" {
		if st, err := os.Stat("/etc/ssl/certs"); err == nil && st.IsDir() {
			_ = os.Setenv("SSL_CERT_DIR", "/etc/ssl/certs")
		}
	}

	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: xray ctl <compile|firewall-vars|rpc|bg-ping|update-lists> [flags]")
		return 1
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "compile":
		fs := flag.NewFlagSet("compile", flag.ContinueOnError)
		stateFile := fs.String("state", DefaultStatePath, "state.json")
		listsDir := fs.String("lists", DefaultListsDir, "lists dir")
		outFile := fs.String("out", DefaultRunDir+"/config.pb", "output config.pb")
		sockFile := fs.String("sock", DefaultControlSck, "control socket")
		useRedirect := fs.Bool("redirect", false, "use TCP redirect instead of tproxy")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		st, _, _, err := LoadStateWithRuntime(*stateFile, *sockFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "state:", err)
			return 1
		}
		prevSrv := st.ServerID
		if err := CompileConfigFile(st, *outFile, CompileOptions{
			ListsDir:    *listsDir,
			UseRedirect: *useRedirect,
		}); err != nil {
			fmt.Fprintln(os.Stderr, "compile:", err)
			return 1
		}
		if st.ServerID != prevSrv {
			_, _ = ModifyState(*stateFile, func(s *State) error {
				s.ServerID = st.ServerID
				return nil
			})
		}
		return 0

	case "firewall-vars":
		fs := flag.NewFlagSet("firewall-vars", flag.ContinueOnError)
		stateFile := fs.String("state", DefaultStatePath, "state.json")
		if err := fs.Parse(rest); err != nil {
			return 1
		}
		st, err := LoadState(*stateFile)
		if err != nil {
			return 1
		}
		proxyIPs, directIPs, proxyMACs, directMACs := ResolveDeviceFirewallTargets(st)
		bool01 := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		fmt.Printf("VPN_ON=%d\n", bool01(st.VpnOn))
		fmt.Printf("HIJACK_DNS=%d\n", bool01(st.HijackDns))
		fmt.Printf("KILLSWITCH=%d\n", bool01(st.Killswitch))
		fmt.Printf("IPV6=%d\n", bool01(st.routeIPv6()))
		fmt.Printf("IPV6_DISABLED=%d\n", bool01(st.routerIPv6Off))
		fmt.Printf("TPROXY_PORT=%d\n", TProxyPort)
		fmt.Printf("DEV_PROXY_PORT=%d\n", DevProxyPort)
		fmt.Printf("DNS_PORT=%d\n", DNSListenPort)
		fmt.Printf("FWMARK=0x%x\n", OutboundMark)
		fmt.Printf("PROXY_IPS=%q\n", strings.Join(proxyIPs, ","))
		fmt.Printf("DIRECT_IPS=%q\n", strings.Join(directIPs, ","))
		fmt.Printf("PROXY_MACS=%q\n", strings.Join(proxyMACs, ","))
		fmt.Printf("DIRECT_MACS=%q\n", strings.Join(directMACs, ","))
		return 0

	case "update-lists":
		fs := flag.NewFlagSet("update-lists", flag.ContinueOnError)
		stateFile := fs.String("state", DefaultStatePath, "state.json")
		listsDir := fs.String("lists", DefaultListsDir, "lists dir")
		_ = fs.Parse(rest)
		st, _ := LoadState(*stateFile)
		if err := UpdateMicroLists(*listsDir, st); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0

	case "bg-ping":
		fs := flag.NewFlagSet("bg-ping", flag.ContinueOnError)
		stateFile := fs.String("state", DefaultStatePath, "state.json")
		sockFile := fs.String("sock", DefaultControlSck, "control socket")
		subID := fs.String("sub", "", "subscription id")
		_ = fs.Parse(rest)
		onFlag := true
		UpdatePingsCache(*sockFile, &onFlag, nil)
		defer func() {
			offFlag := false
			UpdatePingsCache(*sockFile, &offFlag, nil)
		}()
		RunBatchedPingJob(*stateFile, *sockFile, *subID, nil)
		st, _, _, err := LoadStateWithRuntime(*stateFile, *sockFile)
		if err == nil && st.AutoSubID != "" {
			if best := st.BestInSub(st.AutoSubID, st.ServerID, true); best != nil && best.ID != st.ServerID {
				_, _ = ModifyState(*stateFile, func(s *State) error {
					s.ServerID = best.ID
					s.AutoHomeID = ""
					return nil
				})
			}
		}
		return 0

	case "rpc":
		if len(rest) == 0 {
			writeRPCError("missing rpc method")
			return 1
		}
		method := rest[0]
		rawIn, _ := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		res, err := HandleRPC(method, rawIn, DefaultStatePath, DefaultListsDir, DefaultControlSck)
		if err != nil {
			writeRPCError(err.Error())
			return 0
		}
		b, _ := json.Marshal(res)
		os.Stdout.Write(b)
		os.Stdout.Write([]byte("\n"))
		return 0

	default:
		fmt.Fprintln(os.Stderr, "unknown ctl command:", sub)
		return 1
	}
}

func writeRPCError(msg string) {
	b, _ := json.Marshal(map[string]interface{}{"ok": false, "error": msg})
	os.Stdout.Write(b)
	os.Stdout.Write([]byte("\n"))
}

func RunBatchedPingJob(statePath, sockPath, subID string, onStep func()) map[string]PingOutcome {
	st, _, _, err := LoadStateWithRuntime(statePath, sockPath)
	if err != nil {
		return nil
	}
	var targets []ServerNode
	for i := range st.Subs {
		if subID == "" || st.Subs[i].ID == subID {
			targets = append(targets, st.Subs[i].Servers...)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	all := make(map[string]PingOutcome, len(targets))
	PingServersBatched(targets, st.routeIPv6(), DefaultPingTimeout, func(part map[string]PingOutcome) {
		for k, v := range part {
			all[k] = v
		}
		UpdatePingsCache(sockPath, nil, part)
		if onStep != nil {
			onStep()
		}
	})
	return all
}

func TriggerBackgroundPing(statePath, sockPath, subID string) {
	if RequestDaemonAsyncPing(sockPath, subID) {
		return
	}
	exe, err := os.Executable()
	if err != nil || strings.Contains(exe, ".test") {
		return
	}
	onFlag := true
	UpdatePingsCache(sockPath, &onFlag, nil)
	InvalidatePollCache(sockPath)

	cmd := exec.Command(exe, "ctl", "bg-ping", "-state", statePath, "-sock", sockPath, "-sub", subID)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	} else {
		offFlag := false
		UpdatePingsCache(sockPath, &offFlag, nil)
	}
}

func HandleRPC(method string, payload []byte, statePath, listsDir, sockPath string) (interface{}, error) {
	var in map[string]interface{}
	if len(strings.TrimSpace(string(payload))) > 0 {
		_ = json.Unmarshal(payload, &in)
	}
	if in == nil {
		in = map[string]interface{}{}
	}
	str := func(k string) string {
		if v, ok := in[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		return ""
	}
	boolVal := func(k string, def bool) bool {
		v, ok := in[k]
		if !ok || v == nil {
			return def
		}
		switch x := v.(type) {
		case bool:
			return x
		case string:
			return x == "1" || strings.EqualFold(x, "true")
		case float64:
			return x != 0
		default:
			return def
		}
	}

	buildFull := func() (FullViewResponse, error) {
		cur, rev, pinging, err := LoadStateWithRuntime(statePath, sockPath)
		if err != nil {
			return FullViewResponse{}, err
		}
		return FullViewResponse{
			overviewData: overviewData{
				State:       cur,
				Devices:     DiscoverLANDevices(cur),
				CoreVersion: core.Version(),
				PingRev:     rev,
				Pinging:     pinging,
			},
			Live: QueryDaemonStatus(sockPath),
		}, nil
	}

	switchOrApply := func(vpnOn bool, flushConns bool) {
		InvalidatePollCache(sockPath)
		if !vpnOn {
			return
		}
		if RequestDaemonSwitch(sockPath) {
			if flushConns {
				reloadFirewallOnly(true)
			}
			return
		}
		applyServiceState(true, flushConns)
	}

	reloadRoutesOrApply := func(vpnOn bool, flushConns bool, ipv6Changed bool, needFirewall bool) {
		InvalidatePollCache(sockPath)
		if !vpnOn {
			return
		}
		if RequestDaemonReload(sockPath, ipv6Changed) {
			if needFirewall || flushConns {
				reloadFirewallOnly(flushConns)
			}
			return
		}
		applyServiceState(true, flushConns)
	}

	switch method {
	case "get_overview":
		return buildFull()

	case "poll_status":
		st, rev, pinging, err := LoadStateWithRuntime(statePath, sockPath)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"vpnOn":     st.VpnOn,
			"serverId":  st.ServerID,
			"autoSubId": st.AutoSubID,
			"pingRev":   rev,
			"pinging":   pinging,
			"live":      QueryDaemonStatus(sockPath),
		}, nil

	case "toggle_vpn":
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			if _, has := in["on"]; has {
				st.VpnOn = boolVal("on", !st.VpnOn)
			} else {
				st.VpnOn = !st.VpnOn
			}
			if st.VpnOn && len(st.AllServers()) == 0 {
				return errors.New("сначала добавьте подписку или сервер")
			}
			if st.VpnOn && st.AutoSubID != "" && st.AutoHomeID == "" {
				if best := st.BestInSub(st.AutoSubID, st.ServerID, true); best != nil {
					st.ServerID = best.ID
				}
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		InvalidatePollCache(sockPath)
		applyServiceState(vpnOn, false)
		return buildFull()

	case "pick_server":
		id := str("id")
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			found := false
			for _, s := range st.AllServers() {
				if s.ID == id {
					st.ServerID = id
					st.AutoSubID = ""
					st.AutoHomeID = ""
					st.Auto = false
					found = true
					break
				}
			}
			if !found {
				return errors.New("сервер не найден")
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		switchOrApply(vpnOn, true)
		return buildFull()

	case "set_auto":
		reqSubID := str("subId")
		_, hasAuto := in["auto"]
		stSnap, _, _, err := LoadStateWithRuntime(statePath, sockPath)
		if err != nil {
			return nil, err
		}
		subID := reqSubID
		if subID == "" {
			if curSub := stSnap.SubOfServer(stSnap.ServerID); curSub != nil {
				subID = curSub.ID
			} else {
				for i := range stSnap.Subs {
					if len(stSnap.Subs[i].Servers) > 0 {
						subID = stSnap.Subs[i].ID
						break
					}
				}
			}
		}
		enable := boolVal("auto", stSnap.AutoSubID != subID)
		if !hasAuto {
			enable = stSnap.AutoSubID != subID
		}

		needBgPing := false
		if enable && subID != "" {
			sub := stSnap.FindSub(subID)
			if sub == nil || len(sub.Servers) == 0 {
				return nil, errors.New("подписка пуста")
			}
			hasAlivePing := false
			for i := range sub.Servers {
				if !sub.Servers[i].Dead && sub.Servers[i].Ping != nil {
					hasAlivePing = true
					break
				}
			}
			if !hasAlivePing {
				needBgPing = true
			}
		}

		var vpnOn, srvChanged bool
		_, err = ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			prevSrv := st.ServerID
			if !enable || subID == "" {
				st.AutoSubID = ""
				st.AutoHomeID = ""
				st.Auto = false
			} else {
				sub := st.FindSub(subID)
				if sub == nil || len(sub.Servers) == 0 {
					return errors.New("подписка пуста")
				}
				st.AutoSubID = subID
				st.AutoHomeID = ""
				st.Auto = true
				if best := st.BestInSub(subID, "", false); best != nil {
					st.ServerID = best.ID
				}
			}
			vpnOn = st.VpnOn
			srvChanged = st.ServerID != prevSrv
			return nil
		})
		if err != nil {
			return nil, err
		}
		InvalidatePollCache(sockPath)
		if vpnOn && srvChanged {
			switchOrApply(true, true)
		}
		if needBgPing {
			TriggerBackgroundPing(statePath, sockPath, subID)
		}
		return buildFull()

	case "add_input":
		raw := str("text")
		subURL, servers, err := ParseInput(raw)
		if err != nil {
			return nil, err
		}
		var fetchedSub Subscription
		targetSubID := "manual"
		if subURL != "" {
			identity, err := parseSubscriptionHWID(str("hwidMode"), str("hwidValue"), str("deviceModel"))
			if err != nil {
				return nil, err
			}
			fetchedSub, err = fetchSubscription(subURL, "", statePath, sockPath, identity)
			if err != nil {
				if err == errHWIDRequired || err == errHWIDLimit {
					return nil, err
				}
				return nil, fmt.Errorf("не удалось загрузить подписку: %w", err)
			}
			targetSubID = fetchedSub.ID
		}

		var vpnOn, srvChanged bool
		_, err = ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			prevSrv := st.ServerID
			if subURL != "" {
				idx := len(st.Subs)
				for i := range st.Subs {
					if st.Subs[i].ID == "manual" {
						idx = i
						break
					}
				}
				st.Subs = append(st.Subs[:idx], append([]Subscription{fetchedSub}, st.Subs[idx:]...)...)
			} else {
				for i := range st.Subs {
					if st.Subs[i].ID == "manual" {
						existing := map[string]bool{}
						for _, e := range st.Subs[i].Servers {
							existing[e.ID] = true
						}
						for _, ns := range servers {
							if !existing[ns.ID] {
								st.Subs[i].Servers = append(st.Subs[i].Servers, ns)
							}
						}
						break
					}
				}
			}
			st.normalize()
			vpnOn = st.VpnOn
			srvChanged = st.ServerID != prevSrv
			return nil
		})
		if err != nil {
			return nil, err
		}
		if vpnOn {
			if srvChanged {
				switchOrApply(true, true)
			} else {
				reloadRoutesOrApply(true, false, false, false)
			}
		}
		TriggerBackgroundPing(statePath, sockPath, targetSubID)
		return buildFull()

	case "refresh_sub", "set_sub_hwid":
		subID := str("id")
		edit := method == "set_sub_hwid"
		var identity subscriptionHWID
		if edit {
			if subID == "" {
				return nil, errors.New("Subscription not found.")
			}
			var err error
			identity, err = parseSubscriptionHWID(str("hwidMode"), str("hwidValue"), str("deviceModel"))
			if err != nil {
				return nil, err
			}
		}
		stSnap, err := LoadState(statePath)
		if err != nil {
			return nil, err
		}
		type subUpdate struct {
			previous Subscription
			next     Subscription
		}
		var updates []subUpdate
		for _, sub := range stSnap.Subs {
			if sub.URL == "" || (subID != "" && sub.ID != subID) {
				continue
			}
			choice := sub.HWID
			if edit {
				choice = identity
			}
			updated, ferr := fetchSubscription(sub.URL, sub.ID, statePath, sockPath, choice)
			if ferr != nil {
				return nil, ferr
			}
			updates = append(updates, subUpdate{previous: sub, next: updated})
		}
		if edit && len(updates) == 0 {
			return nil, errors.New("Subscription not found.")
		}

		var vpnOn, srvChanged bool
		_, err = ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			prevSrv := st.ServerID
			for _, u := range updates {
				current := st.FindSub(u.previous.ID)
				if current == nil || current.URL != u.previous.URL || current.HWID != u.previous.HWID {
					if edit {
						return errors.New("Subscription changed. Open the HWID settings again.")
					}
					continue
				}
				*current = u.next
			}
			st.normalize()
			vpnOn = st.VpnOn
			srvChanged = st.ServerID != prevSrv
			return nil
		})
		if err != nil {
			return nil, err
		}
		if vpnOn {
			if srvChanged {
				switchOrApply(true, true)
			} else {
				reloadRoutesOrApply(true, false, false, false)
			}
		}
		TriggerBackgroundPing(statePath, sockPath, subID)
		return buildFull()

	case "del_sub":
		id := str("id")
		var vpnOn, srvChanged bool
		_, err := ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			prevSrv := st.ServerID
			if id == "manual" {
				for i := range st.Subs {
					if st.Subs[i].ID == "manual" {
						st.Subs[i].Servers = []ServerNode{}
					}
				}
			} else {
				kept := st.Subs[:0]
				for _, s := range st.Subs {
					if s.ID != id {
						kept = append(kept, s)
					}
				}
				st.Subs = kept
			}
			st.normalize()
			if len(st.AllServers()) == 0 {
				st.VpnOn = false
			}
			vpnOn = st.VpnOn
			srvChanged = st.ServerID != prevSrv
			return nil
		})
		if err != nil {
			return nil, err
		}
		InvalidatePollCache(sockPath)
		if !vpnOn {
			applyServiceState(false, false)
		} else if srvChanged {
			switchOrApply(true, true)
		} else {
			reloadRoutesOrApply(true, false, false, false)
		}
		return buildFull()

	case "del_server":
		id := str("id")
		var vpnOn, srvChanged bool
		_, err := ModifyState(statePath, func(st *State) error {
			ApplyPingsCache(st, sockPath)
			prevSrv := st.ServerID
			for i := range st.Subs {
				kept := st.Subs[i].Servers[:0]
				for _, srv := range st.Subs[i].Servers {
					if srv.ID != id {
						kept = append(kept, srv)
					}
				}
				st.Subs[i].Servers = kept
			}
			st.normalize()
			if len(st.AllServers()) == 0 {
				st.VpnOn = false
			}
			vpnOn = st.VpnOn
			srvChanged = st.ServerID != prevSrv
			return nil
		})
		if err != nil {
			return nil, err
		}
		InvalidatePollCache(sockPath)
		if !vpnOn {
			applyServiceState(false, false)
		} else if srvChanged {
			switchOrApply(true, true)
		} else {
			reloadRoutesOrApply(true, false, false, false)
		}
		return buildFull()

	case "ping_servers":
		subID := str("subId")
		if boolVal("async", false) {
			TriggerBackgroundPing(statePath, sockPath, subID)
			return buildFull()
		}
		RunBatchedPingJob(statePath, sockPath, subID, nil)
		stSnap, _, _, err := LoadStateWithRuntime(statePath, sockPath)
		if err == nil && stSnap.AutoSubID != "" {
			if best := stSnap.BestInSub(stSnap.AutoSubID, stSnap.ServerID, true); best != nil && best.ID != stSnap.ServerID {
				var vpnOn bool
				_, _ = ModifyState(statePath, func(st *State) error {
					st.ServerID = best.ID
					st.AutoHomeID = ""
					vpnOn = st.VpnOn
					return nil
				})
				if vpnOn {
					switchOrApply(true, true)
				}
			}
		}
		return buildFull()

	case "set_routing":
		fo := str("finalOut")
		pid := firstNonEmpty(str("routeId"), str("presetId"))
		stCheck, err := LoadState(statePath)
		if err != nil {
			return nil, err
		}
		if pid == "ads" || pid == "p_ads" {
			if boolVal("on", !stCheck.PresetOn("ads")) && !stCheck.PresetOn("ads") {
				ensureAdsListFetched(listsDir)
			}
		}
		var vpnOn bool
		_, err = ModifyState(statePath, func(st *State) error {
			if fo == "proxy" || fo == "direct" || fo == "block" {
				st.FinalOut = fo
			}
			if pid != "" {
				for i := range st.Routes {
					if st.Routes[i].ID == pid || (st.Routes[i].Kind == "preset" && st.Routes[i].PresetID == pid) {
						st.Routes[i].On = boolVal("on", !st.Routes[i].On)
					}
				}
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "toggle_route":
		id := str("id")
		stCheck, err := LoadState(statePath)
		if err != nil {
			return nil, err
		}
		if id == "ads" || id == "p_ads" {
			if boolVal("on", !stCheck.PresetOn("ads")) && !stCheck.PresetOn("ads") {
				ensureAdsListFetched(listsDir)
			}
		}
		var vpnOn bool
		_, err = ModifyState(statePath, func(st *State) error {
			for i := range st.Routes {
				if st.Routes[i].ID == id || (st.Routes[i].Kind == "preset" && st.Routes[i].PresetID == id) {
					st.Routes[i].On = boolVal("on", !st.Routes[i].On)
					break
				}
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "move_route":
		id := str("id")
		dir := str("dir")
		beforeID := str("beforeId")
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			moveRouteInSection(st, id, dir, beforeID)
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "add_rule":
		target := str("target")
		out := str("out")
		parts := splitRouteTargets(target)
		if len(parts) == 0 {
			return nil, errors.New("пустое правило")
		}
		if out != "proxy" && out != "direct" && out != "block" {
			out = "proxy"
		}
		_ = EnsureListsDir(listsDir)
		for _, p := range parts {
			if strings.HasPrefix(p, "geosite:") {
				if !EnsureGeoSiteCode(listsDir, strings.TrimPrefix(p, "geosite:")) {
					return nil, fmt.Errorf("неизвестная категория %s", p)
				}
			}
		}
		cleanTarget := strings.Join(parts, ", ")
		entry := RouteEntry{
			ID:     randID("r_"),
			Kind:   "rule",
			Target: cleanTarget,
			Out:    out,
			On:     true,
		}
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			if out == "block" {
				st.Routes = append([]RouteEntry{entry}, st.Routes...)
			} else {
				ins := 0
				for ins < len(st.Routes) && st.Routes[ins].Out == "block" {
					ins++
				}
				st.Routes = append(st.Routes[:ins], append([]RouteEntry{entry}, st.Routes[ins:]...)...)
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "cycle_rule":
		id := str("id")
		order := []string{"proxy", "direct", "block"}
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			for i := range st.Routes {
				if st.Routes[i].ID == id && st.Routes[i].Kind == "rule" {
					for idx, o := range order {
						if o == st.Routes[i].Out {
							st.Routes[i].Out = order[(idx+1)%3]
							break
						}
					}
					break
				}
			}
			st.normalize()
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "del_rule":
		id := str("id")
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			kept := st.Routes[:0]
			for _, rt := range st.Routes {
				if rt.ID == id && rt.Kind == "rule" {
					continue
				}
				kept = append(kept, rt)
			}
			st.Routes = kept
			st.normalize()
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, false, false, false)
		return buildFull()

	case "check_domain":
		q := str("query")
		if rule, verdict, ok := QueryDaemonCheckDomain(sockPath, q); ok {
			return map[string]string{"rule": rule, "verdict": verdict}, nil
		}
		st, err := LoadState(statePath)
		if err != nil {
			return nil, err
		}
		rule, verdict := CheckDomainMatch(st, listsDir, q)
		return map[string]string{"rule": rule, "verdict": verdict}, nil

	case "set_device":
		id := str("id")
		mode := str("mode")
		if id == "" {
			return nil, errors.New("не указано устройство")
		}
		var vpnOn bool
		_, err := ModifyState(statePath, func(st *State) error {
			if mode == "proxy" || mode == "direct" {
				st.DevModes[id] = mode
			} else {
				delete(st.DevModes, id)
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		InvalidatePollCache(sockPath)
		if vpnOn {
			reloadFirewallOnly(true)
		}
		return buildFull()

	case "connections":
		return map[string]interface{}{
			"connections": QueryDaemonConnections(sockPath),
			"live":        QueryDaemonStatus(sockPath),
		}, nil

	case "conn_detail":
		c, err := QueryDaemonConnDetail(sockPath, str("id"))
		if err != nil {
			return nil, err
		}
		return c, nil

	case "set_settings":
		var vpnOn, ipv6Changed, fwChanged bool
		_, err := ModifyState(statePath, func(st *State) error {
			if v := str("dnsProxy"); v != "" {
				st.DnsProxy = v
			}
			if v := str("dnsDirect"); v != "" {
				st.DnsDirect = v
			}
			if _, ok := in["hijackDns"]; ok {
				next := boolVal("hijackDns", st.HijackDns)
				if next != st.HijackDns {
					fwChanged = true
					st.HijackDns = next
				}
			}
			if _, ok := in["killswitch"]; ok {
				next := boolVal("killswitch", st.Killswitch)
				if next != st.Killswitch {
					fwChanged = true
					st.Killswitch = next
				}
			}
			if _, ok := in["ipv6"]; ok {
				next := boolVal("ipv6", st.IPv6)
				if next != st.IPv6 {
					ipv6Changed = true
					fwChanged = true
					st.IPv6 = next
				}
			}
			vpnOn = st.VpnOn
			return nil
		})
		if err != nil {
			return nil, err
		}
		reloadRoutesOrApply(vpnOn, fwChanged, ipv6Changed, fwChanged)
		return buildFull()

	case "logs":
		return map[string]string{"logs": readSystemLogs()}, nil

	case "update_lists":
		st, err := LoadState(statePath)
		if err != nil {
			return nil, err
		}
		if err := UpdateMicroLists(listsDir, st); err != nil {
			return nil, err
		}
		reloadRoutesOrApply(st.VpnOn, false, false, false)
		return map[string]bool{"ok": true}, nil

	default:
		return nil, fmt.Errorf("unknown method: %s", method)
	}
}

func ensureAdsListFetched(listsDir string) {
	effDir := EffectiveListsDir(listsDir)
	p := effDir + "/ads.dat"
	if info, err := os.Stat(p); err == nil && info.Size() > 1024 {
		return
	}
	_ = refreshAdsList(effDir)
}

func moveRouteInSection(st *State, id, dir, beforeID string) {
	st.normalize()
	idx := -1
	for i := range st.Routes {
		if st.Routes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	split := 0
	for split < len(st.Routes) && st.Routes[split].Out == "block" {
		split++
	}
	secStart, secEnd := split, len(st.Routes)
	if st.Routes[idx].Out == "block" {
		secStart, secEnd = 0, split
	}
	if secEnd-secStart < 2 {
		return
	}

	if beforeID != "" {
		item := st.Routes[idx]
		sec := make([]RouteEntry, 0, secEnd-secStart)
		for i := secStart; i < secEnd; i++ {
			if i != idx {
				sec = append(sec, st.Routes[i])
			}
		}
		ins := len(sec)
		if beforeID != "__end__" {
			for i := range sec {
				if sec[i].ID == beforeID {
					ins = i
					break
				}
			}
		}
		sec = append(sec[:ins], append([]RouteEntry{item}, sec[ins:]...)...)
		copy(st.Routes[secStart:secEnd], sec)
		return
	}

	if dir == "up" && idx > secStart {
		st.Routes[idx], st.Routes[idx-1] = st.Routes[idx-1], st.Routes[idx]
	} else if dir == "down" && idx+1 < secEnd {
		st.Routes[idx], st.Routes[idx+1] = st.Routes[idx+1], st.Routes[idx]
	}
}

func applyServiceState(on bool, flushConns bool) {
	initScript := "/etc/init.d/keqwrt"
	if _, err := os.Stat(initScript); err != nil {
		return
	}
	action := "stop"
	if on {
		action = "restart"
	}
	cmd := exec.Command(initScript, action)
	if flushConns {
		cmd.Env = append(os.Environ(), "KEQWRT_FLUSH_CONNTRACK=1")
	}
	_ = cmd.Run()
}

func reloadFirewallOnly(flushConns bool) {
	InvalidatePollCache(DefaultControlSck)
	fw := "/usr/libexec/keqwrt/firewall.sh"
	if _, err := os.Stat(fw); err != nil {
		return
	}
	cmd := exec.Command(fw, "apply")
	if flushConns {
		cmd.Env = append(os.Environ(), "KEQWRT_FLUSH_CONNTRACK=1")
	}
	_ = cmd.Run()
}

func readSystemLogs() string {
	for _, args := range [][]string{
		{"logread", "-l", "80", "-e", "keqwrt|xray"},
		{"logread", "-l", "60"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).Output(); err == nil && len(out) > 0 {
			return strings.TrimSpace(string(out))
		}
	}
	if b, err := os.ReadFile("/var/run/keqwrt/core.log"); err == nil && len(b) > 0 {
		if len(b) > 8192 {
			b = b[len(b)-8192:]
		}
		return strings.TrimSpace(string(b))
	}
	return "Журнал пуст"
}
