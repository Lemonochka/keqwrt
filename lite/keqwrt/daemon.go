package keqwrt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
)

type ConnView struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Domain string `json:"domain,omitempty"`
	IP     string `json:"ip"`
	Net    string `json:"net"`
	V      string `json:"v"` // proxy | direct | block
	SrcIP  string `json:"srcIp"`
	Dev    string `json:"dev"`
	Rule   string `json:"rule"`
	Lists  string `json:"lists,omitempty"`
	DL     int64  `json:"dl"`
	UL     int64  `json:"ul"`
	Time   string `json:"time"`
	Cnt    int    `json:"cnt"`
	Active bool   `json:"active"`
}

type LiveStatus struct {
	Running bool  `json:"running"`
	Uptime  int64 `json:"uptime"`
	RxBps   int64 `json:"rxBps"`
	TxBps   int64 `json:"txBps"`
	RxTotal int64 `json:"rxTotal"`
	TxTotal int64 `json:"txTotal"`
	Active  int   `json:"activeConns"`
	Pid     int   `json:"pid"`
}

type trackedItem struct {
	id        uint64
	ts        *dispatcher.TrackedSession
	startedAt time.Time
	closedAt  time.Time // zero while active
}

type DaemonRuntime struct {
	instance  *core.Instance
	startedAt time.Time
	sockPath  string
	statePath string
	listsDir  string
	ln        net.Listener
	stopCh    chan struct{}

	mu          sync.Mutex
	nextID      uint64
	active      map[uint64]*trackedItem
	recent      []*trackedItem
	rxBps       atomic.Int64
	txBps       atomic.Int64
	rxTotal     atomic.Int64
	txTotal     atomic.Int64
	pingRunning atomic.Bool

	stateMu    sync.Mutex
	lastState  *State
	stateMtime time.Time
	stateSize  int64
	lastPings  *PingsCache
	pingsMtime time.Time
	pingsSize  int64

	devMu      sync.Mutex
	devState   *State
	devList    []LANDevice
	devMap     map[string]string
	devFetched time.Time

	overviewMu      sync.Mutex
	overviewState   *State
	overviewPings   *PingsCache
	overviewDevices []LANDevice
	overviewPinging bool
}

var memReclaimRunning atomic.Bool
var emptyPings PingsCache

// Two GC passes drop sync.Pool victim caches (32 KB / 128 KB buffers) before returning pages to Linux.
func releaseIdleMemory() {
	if !memReclaimRunning.CompareAndSwap(false, true) {
		return
	}
	defer memReclaimRunning.Store(false)
	runtime.GC()
	debug.FreeOSMemory()
}

func StartDaemonRuntime(inst *core.Instance, sockPath, statePath, listsDir string) (*DaemonRuntime, error) {
	if sockPath == "" {
		sockPath = DefaultControlSck
	}
	if statePath == "" {
		statePath = DefaultStatePath
	}
	listsDir = EffectiveListsDir(listsDir)

	runDir := filepath.Dir(sockPath)
	_ = os.MkdirAll(runDir, 0755)
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0660)
	_ = os.WriteFile(filepath.Join(runDir, "daemon.pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0644)

	rt := &DaemonRuntime{
		instance:  inst,
		startedAt: time.Now(),
		sockPath:  sockPath,
		statePath: statePath,
		listsDir:  listsDir,
		ln:        ln,
		stopCh:    make(chan struct{}),
		active:    make(map[uint64]*trackedItem, 64),
		recent:    make([]*trackedItem, 0, 96),
	}

	dispatcher.OnTrackSession = rt.onSession

	mux := http.NewServeMux()
	mux.HandleFunc("/status", rt.handleStatus)
	mux.HandleFunc("/connections", rt.handleConnections)
	mux.HandleFunc("/conn", rt.handleConnDetail)
	mux.HandleFunc("/fetch", rt.handleTunnelFetch)
	mux.HandleFunc("/switch", rt.handleSwitch)
	mux.HandleFunc("/reload", rt.handleReload)
	mux.HandleFunc("/check-domain", rt.handleCheckDomain)
	mux.HandleFunc("/ping", rt.handleAsyncPing)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	wdCh := make(chan wdTick, 8)
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()
	go func() { _ = srv.Serve(ln) }()
	go rt.statsLoop(wdCh)
	go rt.watchdogLoop(wdCh)

	return rt, nil
}

type wdTick struct {
	now  time.Time
	rx   int64
	tx   int64
	fail int64
}

func (rt *DaemonRuntime) Close() {
	select {
	case <-rt.stopCh:
		return
	default:
		close(rt.stopCh)
	}
	dispatcher.OnTrackSession = nil
	if rt.ln != nil {
		_ = rt.ln.Close()
	}
	runDir := filepath.Dir(rt.sockPath)
	_ = os.Remove(rt.sockPath)
	_ = os.Remove(filepath.Join(runDir, "daemon.pid"))
	_ = os.Remove(filepath.Join(runDir, "poll.json"))
	_ = os.Remove(filepath.Join(runDir, "overview.json"))
	_ = os.Remove(filepath.Join(runDir, "conns.json"))
}

func (rt *DaemonRuntime) cachedState() *State {
	rt.stateMu.Lock()
	defer rt.stateMu.Unlock()

	info, err := os.Stat(rt.statePath)
	if rt.lastState != nil && ((info != nil && info.ModTime().Equal(rt.stateMtime) && info.Size() == rt.stateSize) ||
		(os.IsNotExist(err) && rt.stateMtime.IsZero())) {
		return rt.lastState
	}
	st, lerr := LoadState(rt.statePath)
	if lerr != nil {
		if rt.lastState != nil {
			return rt.lastState
		}
		return DefaultState()
	}
	rt.lastState = st
	rt.stateMtime, rt.stateSize = time.Time{}, 0
	if info != nil {
		rt.stateMtime = info.ModTime()
		rt.stateSize = info.Size()
	}
	return st
}

func (rt *DaemonRuntime) cachedPings() *PingsCache {
	rt.stateMu.Lock()
	defer rt.stateMu.Unlock()

	p := pingsCachePath(rt.sockPath)
	info, err := os.Stat(p)
	if err != nil {
		rt.lastPings = nil
		return &emptyPings
	}
	if rt.lastPings != nil && info.ModTime().Equal(rt.pingsMtime) && info.Size() == rt.pingsSize {
		return rt.lastPings
	}
	pc := LoadPingsCache(rt.sockPath)
	rt.lastPings = pc
	rt.pingsMtime = info.ModTime()
	rt.pingsSize = info.Size()
	return pc
}

func (rt *DaemonRuntime) cachedDevices(st *State) ([]LANDevice, map[string]string) {
	rt.devMu.Lock()
	defer rt.devMu.Unlock()

	if rt.devMap != nil && rt.devState == st && time.Since(rt.devFetched) < 5*time.Second {
		return rt.devList, rt.devMap
	}
	var list []LANDevice
	m := map[string]string{}
	if st != nil {
		list = DiscoverLANDevices(st)
		for _, d := range list {
			m[d.IP] = d.Name
		}
	}
	rt.devState = st
	rt.devList = list
	rt.devMap = m
	rt.devFetched = time.Now()
	return list, m
}

func (rt *DaemonRuntime) cachedDevNames(st *State) map[string]string {
	_, m := rt.cachedDevices(st)
	return m
}

func (rt *DaemonRuntime) onSession(ts *dispatcher.TrackedSession) func() {
	rt.mu.Lock()
	rt.nextID++
	id := rt.nextID
	item := &trackedItem{
		id:        id,
		ts:        ts,
		startedAt: time.Now(),
	}
	// Cap active tracking map on tiny routers under connection floods.
	if len(rt.active) < 512 {
		rt.active[id] = item
	}
	rt.mu.Unlock()

	return func() {
		rt.mu.Lock()
		delete(rt.active, id)
		item.closedAt = time.Now()
		rt.recent = append(rt.recent, item)
		if len(rt.recent) > 96 {
			rt.recent = rt.recent[len(rt.recent)-96:]
		}
		rt.mu.Unlock()
	}
}

func (rt *DaemonRuntime) readProxyTotals(sm stats.Manager) (rx, tx int64) {
	if sm != nil {
		if c := sm.GetCounter("outbound>>>proxy>>>traffic>>>downlink"); c != nil {
			rx = c.Value()
		}
		if c := sm.GetCounter("outbound>>>proxy>>>traffic>>>uplink"); c != nil {
			tx = c.Value()
		}
	}
	if drx := dispatcher.TotalProxyDownBytes.Load(); drx > rx {
		rx = drx
	}
	if dtx := dispatcher.TotalProxyUpBytes.Load(); dtx > tx {
		tx = dtx
	}
	return rx, tx
}

func (rt *DaemonRuntime) liveStatusSnapshot() LiveStatus {
	rt.mu.Lock()
	act := len(rt.active)
	rt.mu.Unlock()

	sm, _ := rt.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	rx, tx := rt.readProxyTotals(sm)
	return LiveStatus{
		Running: true,
		Uptime:  int64(time.Since(rt.startedAt).Seconds()),
		RxBps:   rt.rxBps.Load(),
		TxBps:   rt.txBps.Load(),
		RxTotal: rx,
		TxTotal: tx,
		Active:  act,
		Pid:     os.Getpid(),
	}
}

func (rt *DaemonRuntime) writePollSnapshot() {
	select {
	case <-rt.stopCh:
		return
	default:
	}
	st := rt.cachedState()
	pc := rt.cachedPings()
	payload := map[string]interface{}{
		"vpnOn":     st.VpnOn,
		"serverId":  st.ServerID,
		"autoSubId": st.AutoSubID,
		"pingRev":   pc.Rev,
		"pinging":   pc.Pinging || rt.pingRunning.Load(),
		"live":      rt.liveStatusSnapshot(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	out := filepath.Join(filepath.Dir(rt.sockPath), "poll.json")
	tmp := out + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0644) == nil {
		_ = os.Rename(tmp, out)
	}
}

func cloneStateWithPings(base *State, pc *PingsCache) *State {
	cp := *base
	if pc == nil || len(pc.Nodes) == 0 {
		return &cp
	}
	cp.Subs = slices.Clone(base.Subs)
	for si, sub := range base.Subs {
		var servers []ServerNode
		for ni, node := range sub.Servers {
			snap, ok := pc.Nodes[node.ID]
			if !ok {
				continue
			}
			if servers == nil {
				servers = slices.Clone(sub.Servers)
				cp.Subs[si].Servers = servers
			}
			servers[ni].Ping = snap.Ping
			servers[ni].Dead = snap.Dead
			servers[ni].FailCount = snap.FailCount
		}
	}
	return &cp
}

func (rt *DaemonRuntime) writeOverviewSnapshot() {
	select {
	case <-rt.stopCh:
		return
	default:
	}
	rt.overviewMu.Lock()
	defer rt.overviewMu.Unlock()
	base := rt.cachedState()
	pc := rt.cachedPings()
	devs, _ := rt.cachedDevices(base)
	pinging := pc.Pinging || rt.pingRunning.Load()
	out := filepath.Join(filepath.Dir(rt.sockPath), "overview.json")
	if base == rt.overviewState && pc == rt.overviewPings && pinging == rt.overviewPinging && slices.Equal(devs, rt.overviewDevices) {
		if _, err := os.Stat(out); err == nil {
			return
		}
	}
	b, err := json.Marshal(overviewData{
		State:       cloneStateWithPings(base, pc),
		Devices:     devs,
		CoreVersion: core.Version(),
		PingRev:     pc.Rev,
		Pinging:     pinging,
	})
	if err != nil {
		return
	}
	tmp := out + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil && os.Rename(tmp, out) == nil {
		rt.overviewState = base
		rt.overviewPings = pc
		rt.overviewDevices = devs
		rt.overviewPinging = pinging
	}
}

func (rt *DaemonRuntime) maybeWriteConnsSnapshot() {
	runDir := filepath.Dir(rt.sockPath)
	info, err := os.Stat(filepath.Join(runDir, "want_conns"))
	if err != nil || time.Since(info.ModTime()) > 10*time.Second {
		return
	}
	payload := map[string]interface{}{
		"connections": rt.snapshotGroups(),
		"live":        rt.liveStatusSnapshot(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	out := filepath.Join(runDir, "conns.json")
	tmp := out + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0644) == nil {
		_ = os.Rename(tmp, out)
	}
}

func (rt *DaemonRuntime) statsLoop(wdCh chan<- wdTick) {
	var prevRx, prevTx, prevFail int64
	var unreclaimedBytes int64
	var idleTicks, tickCount, peakActive int
	t := time.NewTicker(time.Second)
	defer t.Stop()

	sm, _ := rt.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	overviewPath := filepath.Join(filepath.Dir(rt.sockPath), "overview.json")

	for {
		select {
		case <-rt.stopCh:
			return
		case now := <-t.C:
			tickCount++
			rx, tx := rt.readProxyTotals(sm)
			var rxDelta, txDelta, failDelta int64
			if rx >= prevRx {
				rxDelta = rx - prevRx
				rt.rxBps.Store(rxDelta)
			}
			if tx >= prevTx {
				txDelta = tx - prevTx
				rt.txBps.Store(txDelta)
			}
			prevRx, prevTx = rx, tx
			rt.rxTotal.Store(rx)
			rt.txTotal.Store(tx)
			unreclaimedBytes += rxDelta + txDelta

			fails := dispatcher.TotalProxyFailures.Load()
			if fails >= prevFail {
				failDelta = fails - prevFail
			}
			prevFail = fails

			select {
			case wdCh <- wdTick{now: now, rx: rxDelta, tx: txDelta, fail: failDelta}:
			default:
			}

			// Prune closed connections older than 60s.
			rt.mu.Lock()
			actCount := len(rt.active)
			kept := rt.recent[:0]
			for _, it := range rt.recent {
				if now.Sub(it.closedAt) <= 60*time.Second {
					kept = append(kept, it)
				}
			}
			for i := len(kept); i < len(rt.recent); i++ {
				rt.recent[i] = nil
			}
			rt.recent = kept
			rt.mu.Unlock()

			if actCount > peakActive {
				peakActive = actCount
			}
			if rxDelta+txDelta < 64*1024 {
				idleTicks++
				if idleTicks >= 10 && (unreclaimedBytes >= 16<<20 || (peakActive >= 120 && actCount < 80)) {
					unreclaimedBytes = 0
					peakActive = actCount
					idleTicks = 0
					go releaseIdleMemory()
				}
			} else {
				idleTicks = 0
			}

			rt.writePollSnapshot()
			if tickCount%3 == 0 {
				rt.writeOverviewSnapshot()
			} else if _, err := os.Stat(overviewPath); err != nil {
				rt.writeOverviewSnapshot()
			}
			rt.maybeWriteConnsSnapshot()
		}
	}
}

func (rt *DaemonRuntime) watchdogLoop(wdCh <-chan wdTick) {
	wd := newAutoWatchdog(rt)
	for {
		select {
		case <-rt.stopCh:
			return
		case tk := <-wdCh:
			wd.onTick(tk.now, tk.rx, tk.tx, tk.fail)
		}
	}
}

func (rt *DaemonRuntime) syncConfigPB(st *State) {
	cfgOut := filepath.Join(filepath.Dir(rt.sockPath), "config.pb")
	if _, err := os.Stat(cfgOut); err == nil {
		_ = CompileConfigFile(st, cfgOut, runtimeCompileOptions(rt.sockPath, rt.listsDir))
	}
}

func (rt *DaemonRuntime) handleSwitch(w http.ResponseWriter, _ *http.Request) {
	st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	srv := st.ActiveServer()
	if srv == nil {
		http.Error(w, "no active server", http.StatusBadRequest)
		return
	}
	if err := HotSwapProxyOutbound(rt.instance, srv, st.routeIPv6()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rt.syncConfigPB(st)
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()
	go releaseIdleMemory()
	writeJSON(w, map[string]bool{"ok": true})
}

func (rt *DaemonRuntime) handleReload(w http.ResponseWriter, r *http.Request) {
	st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("ipv6Changed") == "1" {
		if srv := st.ActiveServer(); srv != nil {
			_ = HotSwapProxyOutbound(rt.instance, srv, st.routeIPv6())
		}
	}
	if err := HotReloadRoutingAndDNS(rt.instance, st, rt.listsDir); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rt.syncConfigPB(st)
	rt.devMu.Lock()
	rt.devMap = nil
	rt.devMu.Unlock()
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()
	go releaseIdleMemory()
	writeJSON(w, map[string]bool{"ok": true})
}

func (rt *DaemonRuntime) handleCheckDomain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	st := rt.cachedState()
	rule, verdict := checkDomainMatch(st, rt.listsDir, q)
	writeJSON(w, map[string]string{"rule": rule, "verdict": verdict})
}

func (rt *DaemonRuntime) handleAsyncPing(w http.ResponseWriter, r *http.Request) {
	subID := r.URL.Query().Get("subId")
	rt.StartAsyncPing(subID)
	writeJSON(w, map[string]bool{"ok": true, "pinging": true})
}

func (rt *DaemonRuntime) StartAsyncPing(subID string) {
	if !rt.pingRunning.CompareAndSwap(false, true) {
		return
	}
	onFlag := true
	UpdatePingsCache(rt.sockPath, &onFlag, nil)
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()

	go func() {
		defer func() {
			offFlag := false
			UpdatePingsCache(rt.sockPath, &offFlag, nil)
			rt.pingRunning.Store(false)
			rt.writePollSnapshot()
			rt.writeOverviewSnapshot()
			releaseIdleMemory()
		}()

		RunBatchedPingJob(rt.statePath, rt.sockPath, subID, func() {
			rt.writePollSnapshot()
			rt.writeOverviewSnapshot()
		})

		st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
		if err != nil || !st.VpnOn || st.AutoSubID == "" {
			return
		}
		best := st.BestInSub(st.AutoSubID, st.ServerID, true)
		if best != nil && best.ID != st.ServerID {
			updated, merr := ModifyState(rt.statePath, func(s *State) error {
				s.ServerID = best.ID
				s.AutoHomeID = ""
				return nil
			})
			if merr == nil && updated != nil {
				if srv := updated.ActiveServer(); srv != nil {
					if HotSwapProxyOutbound(rt.instance, srv, updated.routeIPv6()) == nil {
						rt.syncConfigPB(updated)
					}
				}
			}
		}
	}()
}

func (rt *DaemonRuntime) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, rt.liveStatusSnapshot())
}

func (rt *DaemonRuntime) snapshotGroups() []ConnView {
	st := rt.cachedState()
	devNames := rt.cachedDevNames(st)

	rt.mu.Lock()
	items := make([]*trackedItem, 0, len(rt.active)+len(rt.recent))
	for _, it := range rt.active {
		items = append(items, it)
	}
	items = append(items, rt.recent...)
	rt.mu.Unlock()

	type groupAcc struct {
		view   ConnView
		latest time.Time
	}
	groups := map[string]*groupAcc{}

	for _, it := range items {
		ts := it.ts
		verdict := ts.OutboundTag
		if verdict != "proxy" && verdict != "direct" && verdict != "block" {
			verdict = "direct"
		}
		netStr := "TCP"
		if ts.OrigDest.Network == xnet.Network_UDP {
			netStr = "UDP"
		}
		var domain, ipStr string
		if ts.OrigDest.Address != nil && ts.OrigDest.Address.Family().IsIP() {
			ipStr = ts.OrigDest.Address.String()
		}
		if ts.FinalDest.Address != nil && ts.FinalDest.Address.Family().IsDomain() {
			domain = ts.FinalDest.Address.Domain()
		}
		hostDisp := domain
		if hostDisp == "" {
			if ts.FinalDest.Address != nil {
				hostDisp = ts.FinalDest.Address.String()
			} else {
				hostDisp = ipStr
			}
		}
		target := fmt.Sprintf("%s:%d", hostDisp, ts.FinalDest.Port)
		rule := cleanRuleTag(ts.RuleTag)
		key := fmt.Sprintf("%s|%s|%s|%s|%s", ts.SrcIP, target, netStr, verdict, rule)

		dev := devNames[ts.SrcIP]
		if dev == "" {
			if ts.SrcIP != "" {
				dev = ts.SrcIP
			} else {
				dev = "Роутер"
			}
		}

		g, exists := groups[key]
		if !exists {
			g = &groupAcc{
				view: ConnView{
					ID:     fmt.Sprintf("g_%x", hashString(key)),
					Target: target,
					Domain: domain,
					IP:     ipStr,
					Net:    netStr,
					V:      verdict,
					SrcIP:  ts.SrcIP,
					Dev:    dev,
					Rule:   rule,
				},
			}
			groups[key] = g
		}
		g.view.Cnt++
		g.view.DL += ts.DownBytes.Load()
		g.view.UL += ts.UpBytes.Load()
		if it.closedAt.IsZero() {
			g.view.Active = true
		}
		if it.startedAt.After(g.latest) {
			g.latest = it.startedAt
			g.view.Time = it.startedAt.Format("15:04:05")
		}
	}

	accs := make([]*groupAcc, 0, len(groups))
	for _, g := range groups {
		accs = append(accs, g)
	}
	sort.Slice(accs, func(i, j int) bool {
		if accs[i].view.Active != accs[j].view.Active {
			return accs[i].view.Active
		}
		return accs[i].latest.After(accs[j].latest)
	})
	if len(accs) > 120 {
		accs = accs[:120]
	}
	out := make([]ConnView, len(accs))
	for i, g := range accs {
		out[i] = g.view
	}
	return out
}

func (rt *DaemonRuntime) handleConnections(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, rt.snapshotGroups())
}

func (rt *DaemonRuntime) handleConnDetail(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	for _, c := range rt.snapshotGroups() {
		if c.ID == id {
			c.Lists = InspectMatchingLists(rt.listsDir, c.Domain, c.IP)
			writeJSON(w, c)
			return
		}
	}
	http.Error(w, "not found", http.StatusNotFound)
}

// handleTunnelFetch fetches an HTTPS/HTTP URL through the active "proxy" outbound via core.Dial.
func (rt *DaemonRuntime) handleTunnelFetch(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		http.Error(w, "bad url", http.StatusBadRequest)
		return
	}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dest, derr := xnet.ParseDestination("tcp:" + addr)
			if derr != nil {
				return nil, derr
			}
			pctx := session.SetForcedOutboundTagToContext(ctx, "proxy")
			return core.Dial(pctx, rt.instance, dest)
		},
	}
	defer tr.CloseIdleConnections()

	cli := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: checkFetchRedirect}
	req, err := http.NewRequestWithContext(r.Context(), "GET", targetURL, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Header.Set("User-Agent", clientUserAgent)
	setSubscriptionHeaders(req, r.Header.Get("X-Hwid"), r.Header.Get("X-Device-Model"))
	resp, err := cli.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for _, hk := range []string{"Subscription-Userinfo", "Profile-Title", "Profile-Update-Interval",
		"X-Hwid-Not-Supported", "X-Hwid-Max-Devices-Reached", "X-Hwid-Limit"} {
		if hv := resp.Header.Get(hk); hv != "" {
			w.Header().Set(hk, hv)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

func cleanRuleTag(tag string) string {
	if strings.HasPrefix(tag, "u") {
		if _, rest, ok := strings.Cut(tag, ":"); ok && rest != "" {
			return rest
		}
	}
	if tag == "" || tag == "Остальной трафик" {
		return "Всё остальное"
	}
	return tag
}

func hashString(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func unixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	if sockPath == "" {
		sockPath = DefaultControlSck
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func InvalidatePollCache(sockPath string) {
	if sockPath == "" {
		sockPath = DefaultControlSck
	}
	dir := filepath.Dir(sockPath)
	_ = os.Remove(filepath.Join(dir, "poll.json"))
	_ = os.Remove(filepath.Join(dir, "overview.json"))
}

func QueryDaemonStatus(sockPath string) LiveStatus {
	resp, err := unixHTTPClient(sockPath, 800*time.Millisecond).Get("http://unix/status")
	if err != nil {
		return LiveStatus{Running: false}
	}
	defer resp.Body.Close()
	var st LiveStatus
	_ = json.NewDecoder(resp.Body).Decode(&st)
	return st
}

func QueryDaemonConnections(sockPath string) []ConnView {
	resp, err := unixHTTPClient(sockPath, 1200*time.Millisecond).Get("http://unix/connections")
	if err != nil {
		return []ConnView{}
	}
	defer resp.Body.Close()
	var out []ConnView
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out == nil {
		return []ConnView{}
	}
	return out
}

func QueryDaemonConnDetail(sockPath, id string) (*ConnView, error) {
	resp, err := unixHTTPClient(sockPath, 1500*time.Millisecond).Get("http://unix/conn?id=" + url.QueryEscape(id))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out ConnView
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func RequestDaemonSwitch(sockPath string) bool {
	resp, err := unixHTTPClient(sockPath, 2*time.Second).Post("http://unix/switch", "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func RequestDaemonReload(sockPath string, ipv6Changed bool) bool {
	u := "http://unix/reload"
	if ipv6Changed {
		u += "?ipv6Changed=1"
	}
	resp, err := unixHTTPClient(sockPath, 3*time.Second).Post(u, "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func QueryDaemonCheckDomain(sockPath, query string) (string, string, bool) {
	resp, err := unixHTTPClient(sockPath, 800*time.Millisecond).Get("http://unix/check-domain?q=" + url.QueryEscape(query))
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", false
	}
	var out struct {
		Rule    string `json:"rule"`
		Verdict string `json:"verdict"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return "", "", false
	}
	return out.Rule, out.Verdict, true
}

func RequestDaemonAsyncPing(sockPath, subID string) bool {
	resp, err := unixHTTPClient(sockPath, 800*time.Millisecond).Post("http://unix/ping?subId="+url.QueryEscape(subID), "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func fetchViaDaemonTunnel(rawURL string, subscription *subscriptionFetch) (*http.Response, error) {
	req, err := http.NewRequest("GET", "http://unix/fetch?url="+url.QueryEscape(rawURL), nil)
	if err != nil {
		return nil, err
	}
	sockPath := DefaultControlSck
	if subscription != nil {
		sockPath = subscription.sockPath
		setSubscriptionHeaders(req, subscription.hwid, subscription.model)
	}
	return unixHTTPClient(sockPath, 16*time.Second).Do(req)
}
