package keqwrt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
	fdns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

type ConnView struct {
	ID       string `json:"id"`
	Target   string `json:"target"`
	Domain   string `json:"domain,omitempty"`
	IP       string `json:"ip"`
	Net      string `json:"net"`
	V        string `json:"v"` // proxy | server | direct | block
	ServerID string `json:"serverId,omitempty"`
	ExitName string `json:"exitName,omitempty"`
	ExitFlag string `json:"exitFlag,omitempty"`
	SrcIP    string `json:"srcIp"`
	Dev      string `json:"dev"`
	Rule     string `json:"rule"`
	Lists    string `json:"lists,omitempty"`
	DL       int64  `json:"dl"`
	UL       int64  `json:"ul"`
	Time     string `json:"time"`
	Cnt      int    `json:"cnt"`
	Active   bool   `json:"active"`
}

type LiveStatus struct {
	Running     bool   `json:"running"`
	Uptime      int64  `json:"uptime"`
	RxBps       int64  `json:"rxBps"`
	TxBps       int64  `json:"txBps"`
	RxTotal     int64  `json:"rxTotal"`
	TxTotal     int64  `json:"txTotal"`
	Active      int    `json:"activeConns"`
	Pid         int    `json:"pid"`
	ExitIP      string `json:"exitIp,omitempty"`
	ExitCountry string `json:"exitCountry,omitempty"`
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

	exitMu             sync.Mutex
	exitIP             string
	exitCountry        string
	exitSrvID          string
	exitProbing        atomic.Bool
	namesWakeCh        chan struct{}
	subRefreshMu       sync.Mutex
	applyMu            sync.Mutex
	appliedState       *State
	appliedPlanSig     string
	appliedNamesActive bool
	appliedNamesSrvID  string
	appliedEpoch       atomic.Uint64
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
		instance:    inst,
		startedAt:   time.Now(),
		sockPath:    sockPath,
		statePath:   statePath,
		listsDir:    listsDir,
		ln:          ln,
		stopCh:      make(chan struct{}),
		active:      make(map[uint64]*trackedItem, 64),
		recent:      make([]*trackedItem, 0, 96),
		namesWakeCh: make(chan struct{}, 1),
	}

	rt.appliedEpoch.Store(1)
	hookOwnedByDaemon.Store(true)
	if initSt, _, _, ierr := LoadStateWithRuntime(statePath, sockPath); ierr == nil && initSt != nil {
		srv := initSt.ActiveServer()
		if srv == nil {
			srv = initSt.BestOrFirstServer()
		}
		if _, herr := ConfigureRoutingEngineChecked(initSt); herr != nil && initSt.VpnOn {
			hookOwnedByDaemon.Store(false)
			_ = ln.Close()
			_ = os.Remove(sockPath)
			_ = os.Remove(filepath.Join(runDir, "daemon.pid"))
			return nil, herr
		}
		rt.appliedState = cloneStateDeep(initSt)
		rt.appliedPlanSig = computeRoutingPlanSignature(initSt, srv)
		if srv != nil {
			rt.appliedNamesSrvID = srv.ID
			rt.appliedNamesActive = srv.NamesFallback
		}
	}

	if inst != nil {
		dc, _ := inst.GetFeature(fdns.ClientType()).(fdns.Client)
		om, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
		internet.PinSystemDialer(dc, om)
	}
	dispatcher.SetOnTrackSession(rt.onSession)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", rt.handleStatus)
	mux.HandleFunc("/connections", rt.handleConnections)
	mux.HandleFunc("/conn", rt.handleConnDetail)
	mux.HandleFunc("/fetch", rt.handleTunnelFetch)
	mux.HandleFunc("/switch", rt.handleSwitch)
	mux.HandleFunc("/reload", rt.handleReload)
	mux.HandleFunc("/check-domain", rt.handleCheckDomain)
	mux.HandleFunc("/ping", rt.handleAsyncPing)
	mux.HandleFunc("/exit-ip", rt.handleExitIP)
	mux.HandleFunc("/auto-refresh", rt.handleAutoRefresh)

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
	go rt.namesMonitorLoop()
	go rt.subAutoUpdateLoop()
	go func() {
		select {
		case <-rt.stopCh:
			return
		case <-time.After(2 * time.Second):
			rt.probeExitIPAsync(false)
		}
	}()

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
	hookOwnedByDaemon.Store(false)
	if rt.instance != nil {
		internet.UnpinSystemDialer()
	}
	dispatcher.SetOnTrackSession(nil)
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
			if d.IP != "" {
				m[d.IP] = d.Name
			}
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

	var sm stats.Manager
	if rt.instance != nil {
		sm, _ = rt.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	}
	rx, tx := rt.readProxyTotals(sm)
	exitIP, exitCC := rt.currentExitInfo()
	return LiveStatus{
		Running:     true,
		Uptime:      int64(time.Since(rt.startedAt).Seconds()),
		RxBps:       rt.rxBps.Load(),
		TxBps:       rt.txBps.Load(),
		RxTotal:     rx,
		TxTotal:     tx,
		Active:      act,
		Pid:         os.Getpid(),
		ExitIP:      exitIP,
		ExitCountry: exitCC,
	}
}

func (rt *DaemonRuntime) currentExitInfo() (string, string) {
	st := rt.cachedState()
	curID := ""
	if st != nil {
		curID = st.ServerID
	}
	rt.exitMu.Lock()
	defer rt.exitMu.Unlock()
	if curID != "" && rt.exitSrvID == curID {
		return rt.exitIP, rt.exitCountry
	}
	return "", ""
}

func (rt *DaemonRuntime) onActiveServerChanged() {
	rt.exitMu.Lock()
	rt.exitIP = ""
	rt.exitCountry = ""
	rt.exitSrvID = ""
	rt.exitMu.Unlock()

	select {
	case rt.namesWakeCh <- struct{}{}:
	default:
	}
	go rt.probeExitIPAsync(true)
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
		"vpnOn":         st.VpnOn,
		"serverId":      st.ServerID,
		"autoSubId":     st.AutoSubID,
		"subsUpdatedAt": st.subscriptionsUpdatedAt(),
		"pingRev":       pc.Rev,
		"pinging":       pc.Pinging || rt.pingRunning.Load(),
		"live":          rt.liveStatusSnapshot(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	out := filepath.Join(filepath.Dir(rt.sockPath), "poll.json")
	_ = writeFileAtomic(out, append(b, '\n'), 0644)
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
	if writeFileAtomic(out, b, 0600) == nil {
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
	_ = writeFileAtomic(out, append(b, '\n'), 0644)
}

func (rt *DaemonRuntime) statsLoop(wdCh chan<- wdTick) {
	var prevRx, prevTx, prevFail int64
	var unreclaimedBytes int64
	var idleTicks, tickCount, peakActive int
	t := time.NewTicker(time.Second)
	defer t.Stop()

	var sm stats.Manager
	if rt.instance != nil {
		sm, _ = rt.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	}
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

func cloneStateDeep(st *State) *State {
	if st == nil {
		return nil
	}
	b, err := json.Marshal(st)
	if err != nil {
		cp := *st
		return &cp
	}
	var out State
	if err := json.Unmarshal(b, &out); err != nil {
		cp := *st
		return &cp
	}
	out.routerIPv6Off = st.routerIPv6Off
	return &out
}

func (rt *DaemonRuntime) prepareConfigPB(st *State) (string, []byte, error) {
	cfgOut := filepath.Join(filepath.Dir(rt.sockPath), "config.pb")
	if _, err := os.Stat(cfgOut); err != nil {
		if os.IsNotExist(err) {
			return "", nil, nil
		}
		return "", nil, err
	}
	cp := *st
	cfg, err := BuildCoreConfig(&cp, runtimeCompileOptions(rt.sockPath, rt.listsDir))
	if err != nil {
		return "", nil, err
	}
	pbBytes, err := proto.Marshal(cfg)
	if err != nil {
		return "", nil, err
	}
	return cfgOut, pbBytes, nil
}

func (rt *DaemonRuntime) rollbackLiveLocked() {
	prev := rt.appliedState
	if prev == nil {
		return
	}
	_, _ = ConfigureRoutingEngineChecked(prev)
	if rt.instance != nil {
		if srv := prev.ActiveServer(); srv != nil {
			_ = HotSwapProxyOutbound(rt.instance, srv, prev.routeIPv6())
		}
		_ = hotReloadRoutingAndDNSInternal(rt.instance, prev, rt.listsDir, "", true)
	}
}

func (rt *DaemonRuntime) applyServerSwitchLocked(st *State) error {
	if st == nil {
		return errors.New("nil state")
	}
	if err := validateProxyDNS(st.DnsProxy); err != nil {
		return err
	}
	srv := st.ActiveServer()
	if srv == nil {
		return errors.New("no active server")
	}
	if _, err := buildServerOutboundWithStrategy("proxy", srv, st.routeIPv6()); err != nil {
		return err
	}
	cfgOut, pbBytes, err := rt.prepareConfigPB(st)
	if err != nil {
		return err
	}

	reopened, herr := ConfigureRoutingEngineChecked(st)
	if herr != nil {
		rt.rollbackLiveLocked()
		return herr
	}
	if rt.instance != nil {
		if err := HotSwapProxyOutbound(rt.instance, srv, st.routeIPv6()); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	nextSig := computeRoutingPlanSignature(st, srv)
	needReload := reopened || (rt.appliedPlanSig != "" && rt.appliedPlanSig != nextSig)
	if rt.instance != nil && needReload {
		if err := hotReloadRoutingAndDNSInternal(rt.instance, st, rt.listsDir, "", true); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	if cfgOut != "" {
		if err := writeFileAtomic(cfgOut, pbBytes, 0600); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	rt.appliedState = cloneStateDeep(st)
	rt.appliedPlanSig = nextSig
	rt.appliedNamesSrvID = srv.ID
	rt.appliedNamesActive = srv.NamesFallback
	rt.appliedEpoch.Add(1)
	return nil
}

func (rt *DaemonRuntime) applyFullReloadLocked(st *State, swapOutbound bool) error {
	if st == nil {
		return errors.New("nil state")
	}
	if err := validateProxyDNS(st.DnsProxy); err != nil {
		return err
	}
	srv := st.ActiveServer()
	if srv == nil {
		srv = st.BestOrFirstServer()
	}
	if swapOutbound && srv != nil {
		if _, err := buildServerOutboundWithStrategy("proxy", srv, st.routeIPv6()); err != nil {
			return err
		}
	}
	cfgOut, pbBytes, err := rt.prepareConfigPB(st)
	if err != nil {
		return err
	}

	if _, herr := ConfigureRoutingEngineChecked(st); herr != nil {
		rt.rollbackLiveLocked()
		return herr
	}
	if swapOutbound && rt.instance != nil && srv != nil {
		if err := HotSwapProxyOutbound(rt.instance, srv, st.routeIPv6()); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	if rt.instance != nil {
		if err := hotReloadRoutingAndDNSInternal(rt.instance, st, rt.listsDir, "", true); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	if cfgOut != "" {
		if err := writeFileAtomic(cfgOut, pbBytes, 0600); err != nil {
			rt.rollbackLiveLocked()
			return err
		}
	}
	rt.appliedState = cloneStateDeep(st)
	rt.appliedPlanSig = computeRoutingPlanSignature(st, srv)
	if srv != nil {
		rt.appliedNamesSrvID = srv.ID
		rt.appliedNamesActive = srv.NamesFallback
	}
	rt.appliedEpoch.Add(1)
	return nil
}

func (rt *DaemonRuntime) handleSwitch(w http.ResponseWriter, _ *http.Request) {
	rt.applyMu.Lock()
	st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
	if err != nil {
		rt.applyMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if st.ActiveServer() == nil {
		rt.applyMu.Unlock()
		http.Error(w, "no active server", http.StatusBadRequest)
		return
	}
	if err := rt.applyServerSwitchLocked(st); err != nil {
		rt.applyMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rt.applyMu.Unlock()

	rt.onActiveServerChanged()
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()
	go releaseIdleMemory()
	writeJSON(w, map[string]bool{"ok": true})
}

func (rt *DaemonRuntime) handleReload(w http.ResponseWriter, r *http.Request) {
	rt.applyMu.Lock()
	st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
	if err != nil {
		rt.applyMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := rt.applyFullReloadLocked(st, r.URL.Query().Get("ipv6Changed") == "1"); err != nil {
		rt.applyMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rt.applyMu.Unlock()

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
	rule, verdict := checkDomainMatchReadOnly(st, rt.listsDir, q)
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

		var startAutoSub, startConnKey string
		if initSt, _, _, ierr := LoadStateWithRuntime(rt.statePath, rt.sockPath); ierr == nil && initSt != nil {
			startAutoSub = initSt.AutoSubID
			startConnKey = activeConnectionKey(initSt)
		}
		startEpoch := rt.appliedEpoch.Load()

		outcomes := RunBatchedPingJob(rt.statePath, rt.sockPath, subID, func() {
			rt.writePollSnapshot()
			rt.writeOverviewSnapshot()
		})

		rt.applyMu.Lock()
		if rt.appliedEpoch.Load() == startEpoch {
			var prevSrvID string
			if curSt, err := LoadState(rt.statePath); err == nil && curSt != nil {
				prevSrvID = curSt.ServerID
			}
			if updated := selectAfterPingChecked(rt.statePath, rt.sockPath, outcomes, true, startAutoSub, startConnKey); updated != nil {
				ApplyPingsCache(updated, rt.sockPath)
				if rt.applyServerSwitchLocked(updated) == nil {
					rt.applyMu.Unlock()
					rt.onActiveServerChanged()
					return
				}
				if prevSrvID != "" {
					_, _ = ModifyState(rt.statePath, func(s *State) error {
						if s.ServerID == updated.ServerID {
							s.ServerID = prevSrvID
						}
						return nil
					})
				}
			}
		}
		rt.applyMu.Unlock()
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

	_, exitCC := rt.currentExitInfo()
	var activeSrv *ServerNode
	if st != nil {
		activeSrv = st.ActiveServer()
	}

	for _, it := range items {
		ts := it.ts
		verdict := ts.OutboundTag
		var srvID, exitName, exitFlag string
		switch {
		case strings.HasPrefix(verdict, "srv_"):
			srvID = strings.TrimPrefix(verdict, "srv_")
			verdict = "server"
			if st != nil {
				if s := st.FindServer(srvID); s != nil {
					exitName = s.Name
					exitFlag = s.Flag
				}
			}
		case verdict == "proxy":
			if activeSrv != nil {
				srvID = activeSrv.ID
				exitName = activeSrv.Name
				exitFlag = activeSrv.Flag
				if exitCC != "" {
					exitFlag = exitCC
				}
			}
		case verdict != "direct" && verdict != "block":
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
		key := fmt.Sprintf("%s|%s|%s|%s|%s|%s", ts.SrcIP, target, netStr, verdict, srvID, rule)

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
					ID:       fmt.Sprintf("g_%x", hashString(key)),
					Target:   target,
					Domain:   domain,
					IP:       ipStr,
					Net:      netStr,
					V:        verdict,
					ServerID: srvID,
					ExitName: exitName,
					ExitFlag: exitFlag,
					SrcIP:    ts.SrcIP,
					Dev:      dev,
					Rule:     rule,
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

const maxStreamFetchBytes = 32 << 20

// handleTunnelFetch fetches an HTTPS/HTTP URL through the active "proxy" outbound via core.Dial.
func (rt *DaemonRuntime) handleTunnelFetch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	targetURL := q.Get("url")
	httpsOnly := q.Get("https_only") == "1"
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || (httpsOnly && u.Scheme != "https") {
		http.Error(w, "bad url", http.StatusBadRequest)
		return
	}

	limitBytes := int64(maxFetchBytes)
	if rawMax := strings.TrimSpace(q.Get("max")); rawMax != "" {
		n, perr := strconv.ParseInt(rawMax, 10, 64)
		if perr != nil || n <= 0 || n > maxStreamFetchBytes {
			http.Error(w, "bad max", http.StatusBadRequest)
			return
		}
		limitBytes = n
	}

	timeout := 15 * time.Second
	if rawTimeout := strings.TrimSpace(q.Get("timeout")); rawTimeout != "" {
		sec, perr := strconv.Atoi(rawTimeout)
		if perr != nil || sec <= 0 || sec > 180 {
			http.Error(w, "bad timeout", http.StatusBadRequest)
			return
		}
		timeout = time.Duration(sec) * time.Second
	}

	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if rt.instance == nil {
				return nil, errors.New("core instance unavailable")
			}
			dest, derr := xnet.ParseDestination("tcp:" + addr)
			if derr != nil {
				return nil, derr
			}
			pctx := session.SetForcedOutboundTagToContext(ctx, "proxy")
			return core.Dial(pctx, rt.instance, dest)
		},
	}
	defer tr.CloseIdleConnections()

	redirectPolicy := checkFetchRedirect
	if httpsOnly {
		redirectPolicy = func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("refusing non-https redirect")
			}
			return checkFetchRedirect(req, via)
		}
	}

	cli := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: redirectPolicy}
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
	// Forward one extra byte so the reader also detects oversized tunnel responses.
	_, _ = io.CopyBuffer(w, io.LimitReader(resp.Body, limitBytes+1), make([]byte, 32*1024))
}

func cleanRuleTag(tag string) string {
	if strings.HasPrefix(tag, "u") {
		if _, rest, ok := strings.Cut(tag, ":"); ok && rest != "" {
			tag = rest
		}
	}
	if idx := strings.LastIndex(tag, " #"); idx > 0 {
		digits := tag[idx+2:]
		allDigits := len(digits) > 0
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			tag = tag[:idx]
		}
	}
	if tag == "" || tag == "final" || tag == "matched" || tag == "Остальной трафик" {
		return "Всё остальное"
	}
	return tag
}

// ParseCloudflareTrace extracts external IP and ISO-2 country code from Cloudflare /cdn-cgi/trace body.
func ParseCloudflareTrace(body string) (ip, country string) {
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "ip":
			if parsed := net.ParseIP(v); parsed != nil {
				ip = parsed.String()
			}
		case "loc":
			cc := strings.ToUpper(v)
			if len(cc) == 2 && cc != "XX" && cc != "T1" &&
				cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
				country = cc
			}
		}
	}
	return ip, country
}

func (rt *DaemonRuntime) newProxyHTTPTransport(skipTargetDNS bool) *http.Transport {
	return &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if rt.instance == nil {
				return nil, errors.New("core instance unavailable")
			}
			dest, derr := xnet.ParseDestination("tcp:" + addr)
			if derr != nil {
				return nil, derr
			}
			pctx := session.SetForcedOutboundTagToContext(ctx, "proxy")
			if skipTargetDNS {
				content := session.ContentFromContext(pctx)
				if content == nil {
					content = new(session.Content)
					pctx = session.ContextWithContent(pctx, content)
				}
				content.SkipDNSResolve = true
			}
			return core.Dial(pctx, rt.instance, dest)
		},
	}
}

func (rt *DaemonRuntime) probeExitIPSlow() (ip, country string) {
	if rt.instance == nil {
		return "", ""
	}
	tr := rt.newProxyHTTPTransport(false)
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 7 * time.Second}

	for _, traceURL := range []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://1.1.1.1/cdn-cgi/trace",
	} {
		req, err := http.NewRequest("GET", traceURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", clientUserAgent)
		resp, err := cli.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if gotIP, gotCC := ParseCloudflareTrace(string(b)); gotIP != "" {
				return gotIP, gotCC
			}
		}
	}
	return "", ""
}

func (rt *DaemonRuntime) probeExitIPAsync(force bool) {
	st := rt.cachedState()
	if st == nil || !st.VpnOn || st.ServerID == "" {
		return
	}
	targetSrvID := st.ServerID
	startEpoch := rt.appliedEpoch.Load()
	if !force {
		if ip, _ := rt.currentExitInfo(); ip != "" {
			return
		}
	}
	if !rt.exitProbing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer rt.exitProbing.Store(false)
		ip, cc := rt.probeExitIPSlow()
		if ip == "" {
			return
		}
		cur := rt.cachedState()
		if cur == nil || !cur.VpnOn || cur.ServerID != targetSrvID || rt.appliedEpoch.Load() != startEpoch {
			return
		}
		rt.exitMu.Lock()
		rt.exitIP = ip
		rt.exitCountry = cc
		rt.exitSrvID = targetSrvID
		rt.exitMu.Unlock()
		rt.writePollSnapshot()
	}()
}

func (rt *DaemonRuntime) handleExitIP(w http.ResponseWriter, r *http.Request) {
	ip, cc := rt.currentExitInfo()
	if ip == "" || r.URL.Query().Get("force") == "1" {
		st := rt.cachedState()
		targetSrvID := ""
		if st != nil && st.VpnOn {
			targetSrvID = st.ServerID
		}
		startEpoch := rt.appliedEpoch.Load()
		if targetSrvID != "" && rt.exitProbing.CompareAndSwap(false, true) {
			gotIP, gotCC := rt.probeExitIPSlow()
			rt.exitProbing.Store(false)
			cur := rt.cachedState()
			if gotIP != "" && cur != nil && cur.VpnOn && cur.ServerID == targetSrvID && rt.appliedEpoch.Load() == startEpoch {
				rt.exitMu.Lock()
				rt.exitIP = gotIP
				rt.exitCountry = gotCC
				rt.exitSrvID = targetSrvID
				rt.exitMu.Unlock()
				ip, cc = gotIP, gotCC
				rt.writePollSnapshot()
			}
		}
	}
	writeJSON(w, map[string]string{"exitIp": ip, "exitCountry": cc})
}

type namesVerdict uint8

const (
	namesFine namesVerdict = iota
	namesBroken
	namesUnreachable
)

func (rt *DaemonRuntime) probeNamesOnce() namesVerdict {
	if rt.instance == nil {
		return namesUnreachable
	}
	tr := rt.newProxyHTTPTransport(true)
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqName, err := http.NewRequest("GET", "http://connectivitycheck.gstatic.com/generate_204", nil)
	if err == nil {
		if resp, derr := cli.Do(reqName); derr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if resp.StatusCode > 0 && resp.StatusCode < 500 {
				return namesFine
			}
		}
	}

	reqAddr, err := http.NewRequest("GET", "http://1.1.1.1/cdn-cgi/trace", nil)
	if err == nil {
		if resp, derr := cli.Do(reqAddr); derr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if resp.StatusCode > 0 && resp.StatusCode < 500 {
				return namesBroken
			}
		}
	}
	return namesUnreachable
}

// namesMonitorLoop automatically enables 24h TargetStrategy when an exit server resolves IPs but stalls on domain names.
func (rt *DaemonRuntime) namesMonitorLoop() {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-rt.stopCh:
			return
		case <-rt.namesWakeCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(5 * time.Second)
			continue
		case <-timer.C:
		}

		st := rt.cachedState()
		if st != nil && st.VpnOn && st.ServerID != "" {
			srvID := st.ServerID
			now := time.Now()
			fbActive := IsServerNamesFallbackActive(rt.sockPath, srvID, now)

			// Re-swap outbound back to normal TargetStrategy once a 24h fallback window expires.
			rt.applyMu.Lock()
			expiredOnActive := rt.appliedNamesSrvID == srvID && rt.appliedNamesActive && !fbActive
			if expiredOnActive {
				if fullSt, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath); err == nil && fullSt != nil && fullSt.ServerID == srvID {
					_ = rt.applyServerSwitchLocked(fullSt)
				}
			}
			startEpoch := rt.appliedEpoch.Load()
			rt.applyMu.Unlock()
			if expiredOnActive {
				rt.writeOverviewSnapshot()
			}

			if !fbActive {
				startConnKey := activeConnectionKey(st)
				if rt.probeNamesOnce() == namesBroken {
					select {
					case <-rt.stopCh:
						return
					case <-time.After(3 * time.Second):
					}
					cur := rt.cachedState()
					if cur != nil && cur.VpnOn && cur.ServerID == srvID && activeConnectionKey(cur) == startConnKey &&
						rt.appliedEpoch.Load() == startEpoch && !IsServerNamesFallbackActive(rt.sockPath, srvID, time.Now()) {
						if rt.probeNamesOnce() == namesBroken {
							rt.applyMu.Lock()
							applied := false
							if rt.appliedEpoch.Load() == startEpoch {
								if fullSt, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath); err == nil &&
									fullSt != nil && fullSt.VpnOn && fullSt.ServerID == srvID && activeConnectionKey(fullSt) == startConnKey {
									until := time.Now().Add(24 * time.Hour).Unix()
									if SetServerNamesFallback(rt.sockPath, srvID, until) {
										ApplyPingsCache(fullSt, rt.sockPath)
										if rt.applyServerSwitchLocked(fullSt) == nil {
											applied = true
										} else {
											_ = SetServerNamesFallback(rt.sockPath, srvID, 0)
										}
									}
								}
							}
							rt.applyMu.Unlock()
							if applied {
								rt.writeOverviewSnapshot()
								go rt.probeExitIPAsync(true)
							}
						}
					}
				}
			}
		}
		timer.Reset(60 * time.Second)
	}
}

func (rt *DaemonRuntime) subAutoUpdateLoop() {
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-rt.stopCh:
			return
		case <-timer.C:
		}
		_ = rt.refreshDueSubscriptions()
		timer.Reset(15 * time.Minute)
	}
}

func (rt *DaemonRuntime) handleAutoRefresh(w http.ResponseWriter, _ *http.Request) {
	n := rt.refreshDueSubscriptions()
	writeJSON(w, map[string]interface{}{"ok": true, "updated": n})
}

func (rt *DaemonRuntime) refreshDueSubscriptions() int {
	rt.subRefreshMu.Lock()
	defer rt.subRefreshMu.Unlock()

	updatedCount, srvChanged, autoRefreshedSub := RefreshOverdueSubscriptions(rt.statePath, rt.sockPath, time.Now())
	if updatedCount == 0 {
		return 0
	}
	rt.applyMu.Lock()
	st, _, _, err := LoadStateWithRuntime(rt.statePath, rt.sockPath)
	appliedOK := true
	if err == nil && st != nil && st.VpnOn {
		if rerr := rt.applyFullReloadLocked(st, srvChanged); rerr != nil {
			appliedOK = false
		}
	}
	rt.applyMu.Unlock()

	if appliedOK && srvChanged {
		rt.onActiveServerChanged()
	}
	rt.writePollSnapshot()
	rt.writeOverviewSnapshot()
	if !appliedOK {
		return 0
	}
	if autoRefreshedSub != "" {
		rt.StartAsyncPing(autoRefreshedSub)
	} else {
		go releaseIdleMemory()
	}
	return updatedCount
}

// RefreshOverdueSubscriptions refreshes any URL subscription whose scheduled auto-update interval has elapsed.
func RefreshOverdueSubscriptions(statePath, sockPath string, now time.Time) (updatedCount int, srvChanged bool, pingSubID string) {
	stSnap, err := LoadState(statePath)
	if err != nil || stSnap == nil {
		return 0, false, ""
	}
	type subUpdate struct {
		prev Subscription
		next Subscription
	}
	var updates []subUpdate
	nowUnix := now.Unix()
	for _, sub := range stSnap.Subs {
		iv := sub.EffectiveUpdateInterval()
		if iv <= 0 {
			continue
		}
		if sub.UpdatedAt > 0 && nowUnix-sub.UpdatedAt < int64(iv.Seconds()) {
			continue
		}
		fetched, ferr := fetchSubscription(sub.URL, sub.ID, statePath, sockPath, sub.HWID)
		if ferr != nil {
			continue
		}
		updates = append(updates, subUpdate{prev: sub, next: fetched})
	}
	if len(updates) == 0 {
		return 0, false, ""
	}

	_, err = ModifyState(statePath, func(st *State) error {
		ApplyPingsCache(st, sockPath)
		prevSrv := activeConnectionKey(st)
		for _, u := range updates {
			cur := st.FindSub(u.prev.ID)
			if cur == nil || cur.URL != u.prev.URL || cur.HWID != u.prev.HWID {
				continue
			}
			*cur = mergeRefreshedSubscription(*cur, u.next, st)
			updatedCount++
			if st.AutoSubID == cur.ID {
				pingSubID = cur.ID
			}
		}
		st.normalize()
		srvChanged = activeConnectionKey(st) != prevSrv
		return nil
	})
	if err != nil {
		return 0, false, ""
	}
	return updatedCount, srvChanged, pingSubID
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

func QueryDaemonExitIP(sockPath string, force bool) (string, string) {
	u := "http://unix/exit-ip"
	if force {
		u += "?force=1"
	}
	resp, err := unixHTTPClient(sockPath, 8*time.Second).Post(u, "application/json", nil)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	var out struct {
		ExitIP      string `json:"exitIp"`
		ExitCountry string `json:"exitCountry"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.ExitIP, out.ExitCountry
}

func RequestDaemonAutoRefresh(sockPath string) bool {
	resp, err := unixHTTPClient(sockPath, 30*time.Second).Post("http://unix/auto-refresh", "application/json", nil)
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

// StreamFetchViaDaemonTunnel streams a URL through the running daemon's active VPN outbound directly to outPath.
func StreamFetchViaDaemonTunnel(sockPath, rawURL, outPath string, maxBytes int64, timeout time.Duration) error {
	if sockPath == "" {
		sockPath = DefaultControlSck
	}
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return errors.New("empty output path")
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("invalid fetch url")
	}
	if maxBytes <= 0 || maxBytes > maxStreamFetchBytes {
		return errors.New("invalid max bytes")
	}
	sec := int(timeout / time.Second)
	if sec <= 0 {
		sec = 60
	}
	if sec > 180 {
		sec = 180
	}

	q := url.Values{}
	q.Set("url", rawURL)
	q.Set("max", strconv.FormatInt(maxBytes, 10))
	q.Set("timeout", strconv.Itoa(sec))
	if parsed.Scheme == "https" {
		q.Set("https_only", "1")
	}

	resp, err := unixHTTPClient(sockPath, time.Duration(sec+5)*time.Second).Get("http://unix/fetch?" + q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	partPath := outPath + ".part"
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxBytes + 1}
	_, copyErr := io.CopyBuffer(f, limited, make([]byte, 32*1024))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(partPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(partPath)
		return closeErr
	}
	if limited.N == 0 {
		_ = os.Remove(partPath)
		return errors.New("response exceeds max bytes")
	}
	if err := os.Rename(partPath, outPath); err != nil {
		_ = os.Remove(partPath)
		return err
	}
	return nil
}
