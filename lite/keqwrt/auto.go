package keqwrt

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

const (
	wdSilenceSec       = 5
	wdProbeEvery       = 30 * time.Second
	wdPingTimeout      = 4 * time.Second
	wdQuietAfterSwitch = 5 * time.Second
	wdQuietAfterCheck  = 15 * time.Second
	wdSwitchWindow     = 3 * time.Minute
	wdMaxSwitches      = 3
	wdMaxCandidates    = 9
	wdMaxControls      = 2
	wdConfirmRounds    = 2
	wdHomeCheckEvery   = 60 * time.Second
	wdHomePauseEvery   = 15 * time.Minute
	wdHomeMaxMisses    = 5
)

// HotSwapProxyOutbound replaces the live "proxy" outbound handler (and matching "srv_<id>" handler if active) in-memory without restarting procd.
func HotSwapProxyOutbound(inst *core.Instance, srv *ServerNode, ipv6 bool) error {
	if inst == nil || srv == nil {
		return errors.New("hot-swap: empty instance or server")
	}
	ohm, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || ohm == nil {
		return errors.New("hot-swap: outbound manager unavailable")
	}
	swapTag := func(tag string) error {
		newCfg, err := buildServerOutboundWithStrategy(tag, srv, ipv6)
		if err != nil {
			return err
		}
		rawHandler, err := core.CreateObject(inst, newCfg)
		if err != nil {
			return err
		}
		newHandler, ok := rawHandler.(outbound.Handler)
		if !ok {
			return errors.New("hot-swap: invalid handler type")
		}
		ctx := context.Background()
		oldHandler := ohm.GetHandler(tag)
		_ = ohm.RemoveHandler(ctx, tag)
		if err := ohm.AddHandler(ctx, newHandler); err != nil {
			if oldHandler != nil {
				_ = ohm.AddHandler(ctx, oldHandler)
			}
			return err
		}
		if oldHandler != nil {
			go func() { _ = oldHandler.Close() }()
		}
		return nil
	}
	if err := swapTag("proxy"); err != nil {
		return err
	}
	if srv.ID != "" && ohm.GetHandler("srv_"+srv.ID) != nil {
		_ = swapTag("srv_" + srv.ID)
	}
	return nil
}

// selectAfterPing may only leave a working fallback for a server that
// actually answered this batch. BestInSub also has an unprobed/dead fallback
// for initial startup, which is not appropriate after a failed health check.
func selectAfterPing(statePath, sockPath string, outcomes map[string]PingOutcome, requireVPN bool) *State {
	if len(outcomes) == 0 {
		return nil
	}
	st, _, _, err := LoadStateWithRuntime(statePath, sockPath)
	if err != nil || st.AutoSubID == "" || (requireVPN && !st.VpnOn) {
		return nil
	}
	best := st.BestInSub(st.AutoSubID, st.ServerID, true)
	if best == nil || best.Dead || best.ID == st.ServerID || !outcomes[best.ID].OK {
		return nil
	}
	updated, err := ModifyState(statePath, func(s *State) error {
		// A user may have picked a server or edited subscriptions meanwhile.
		sub := s.SubOfServer(best.ID)
		if s.AutoSubID != st.AutoSubID || s.ServerID != st.ServerID || sub == nil ||
			sub.ID != st.AutoSubID || (requireVPN && !s.VpnOn) {
			return errors.New("auto selection changed")
		}
		s.ServerID = best.ID
		s.AutoHomeID = ""
		return nil
	})
	if err != nil {
		return nil
	}
	return updated
}

type autoWatchdog struct {
	rt *DaemonRuntime

	silentSec       int
	failBurst       int
	lastProbeAt     time.Time
	quietUntil      time.Time
	switchTimes     []time.Time
	netBackoff      time.Duration
	neighborConfirm int
	lastHomeCheck   time.Time
	homeMisses      int

	cachedState   *State
	cachedMtime   time.Time
	cachedPingRev int64
}

func newAutoWatchdog(rt *DaemonRuntime) *autoWatchdog {
	return &autoWatchdog{rt: rt}
}

func (w *autoWatchdog) loadCurrentState() *State {
	info, err := os.Stat(w.rt.statePath)
	pc := LoadPingsCache(w.rt.sockPath)
	if err == nil && w.cachedState != nil && info.ModTime().Equal(w.cachedMtime) && pc.Rev == w.cachedPingRev {
		return w.cachedState
	}
	st, err := LoadState(w.rt.statePath)
	if err != nil {
		return w.cachedState
	}
	ApplyPingsCache(st, w.rt.sockPath)
	w.cachedState = st
	w.cachedPingRev = pc.Rev
	if info != nil {
		w.cachedMtime = info.ModTime()
	}
	return st
}

func (w *autoWatchdog) onTick(now time.Time, rxDelta, txDelta, failDelta int64) {
	st := w.loadCurrentState()
	if st == nil || !st.VpnOn || st.AutoSubID == "" {
		w.silentSec = 0
		w.failBurst = 0
		w.neighborConfirm = 0
		return
	}

	// Periodic check to return from neighbor failover back to home subscription.
	if st.AutoHomeID != "" {
		if curSub := st.SubOfServer(st.ServerID); curSub == nil || curSub.ID != st.AutoSubID {
			pace := wdHomeCheckEvery
			if w.homeMisses >= wdHomeMaxMisses {
				pace = wdHomePauseEvery
			}
			if now.Sub(w.lastHomeCheck) >= pace {
				w.lastHomeCheck = now
				w.tryReturnHome(now)
			}
		}
	}

	if rxDelta > 0 {
		w.silentSec = 0
		w.failBurst = 0
		w.netBackoff = 0
		return
	}

	shouldCheck := false
	if txDelta > 0 && rxDelta == 0 {
		w.silentSec++
		if w.silentSec >= wdSilenceSec || (!w.lastProbeAt.IsZero() && now.Sub(w.lastProbeAt) >= wdProbeEvery) {
			shouldCheck = true
		}
	}
	if failDelta > 0 {
		w.failBurst += int(failDelta)
		if w.failBurst >= 2 || (w.failBurst >= 1 && w.silentSec >= 2) {
			shouldCheck = true
		}
	}

	if !shouldCheck || now.Before(w.quietUntil) {
		return
	}

	w.silentSec = 0
	w.failBurst = 0
	w.lastProbeAt = now
	w.judgeAndSwitch(now)
}

func (w *autoWatchdog) canSwitch(now time.Time) bool {
	kept := w.switchTimes[:0]
	for _, t := range w.switchTimes {
		if now.Sub(t) < wdSwitchWindow {
			kept = append(kept, t)
		}
	}
	w.switchTimes = kept
	return len(w.switchTimes) < wdMaxSwitches
}

func (w *autoWatchdog) recordSwitch(now time.Time) {
	w.switchTimes = append(w.switchTimes, now)
	w.quietUntil = now.Add(wdQuietAfterSwitch)
}

func (w *autoWatchdog) judgeAndSwitch(now time.Time) {
	st, _, _, err := LoadStateWithRuntime(w.rt.statePath, w.rt.sockPath)
	if err != nil || !st.VpnOn || st.AutoSubID == "" {
		return
	}
	homeSub := st.FindSub(st.AutoSubID)
	if homeSub == nil || len(homeSub.Servers) == 0 {
		return
	}

	cur := st.ActiveServer()
	probeList := buildWatchdogCandidates(cur, homeSub.Servers, wdMaxCandidates)
	if len(probeList) == 0 {
		return
	}

	outcomes := PingServersProxy(probeList, st.routeIPv6(), wdPingTimeout)
	outcomeByID := make(map[string]PingOutcome, len(probeList))
	for i := range probeList {
		outcomeByID[probeList[i].ID] = outcomes[i]
	}

	// 1. Current server answered HTTP 204 -> tunnel is healthy, stay put.
	if cur != nil {
		if res, ok := outcomeByID[cur.ID]; ok && res.OK {
			w.netBackoff = 0
			w.neighborConfirm = 0
			w.quietUntil = now.Add(wdQuietAfterCheck)
			w.persistOutcomes(outcomeByID, "", "", false)
			return
		}
	}

	// 2. Current server failed -> pick best answering server in AutoSubID.
	bestHome := pickBestAnswering(homeSub.Servers, outcomeByID, curID(cur))
	if bestHome != nil {
		w.netBackoff = 0
		w.neighborConfirm = 0
		if !w.canSwitch(now) {
			w.quietUntil = now.Add(wdQuietAfterCheck)
			w.persistOutcomes(outcomeByID, "", "", false)
			return
		}
		if updatedSrv := w.persistOutcomes(outcomeByID, bestHome.ID, "", true); updatedSrv != nil {
			if err := HotSwapProxyOutbound(w.rt.instance, updatedSrv, st.routeIPv6()); err == nil {
				w.recordSwitch(now)
				w.syncRuntimeConfigFile()
				w.rt.onActiveServerChanged()
				go releaseIdleMemory()
				return
			}
		}
		return
	}

	// 3. Entire AutoSubID failed -> distinguish WAN outage vs dead subscription using control servers.
	controls := pickControlServers(st, st.AutoSubID, wdMaxControls)
	if len(controls) > 0 {
		ctrlOut := PingServersProxy(controls, st.routeIPv6(), wdPingTimeout)
		ctrlMap := make(map[string]PingOutcome, len(controls))
		var bestCtrl *ServerNode
		for i := range controls {
			ctrlMap[controls[i].ID] = ctrlOut[i]
			if ctrlOut[i].OK {
				if bestCtrl == nil || controls[i].Ping != nil && (bestCtrl.Ping == nil || *controls[i].Ping < *bestCtrl.Ping) {
					cCopy := controls[i]
					bestCtrl = &cCopy
				}
			}
		}
		if bestCtrl == nil {
			// Both home and control subscriptions failed -> WAN outage, back off without marking dead.
			w.applyNetBackoff(now)
			return
		}
		w.netBackoff = 0
		w.neighborConfirm++
		if w.neighborConfirm >= wdConfirmRounds && w.canSwitch(now) {
			w.neighborConfirm = 0
			w.homeMisses = 0
			w.lastHomeCheck = now
			for k, v := range ctrlMap {
				outcomeByID[k] = v
			}
			if updatedSrv := w.persistOutcomes(outcomeByID, bestCtrl.ID, st.AutoSubID, true); updatedSrv != nil {
				if err := HotSwapProxyOutbound(w.rt.instance, updatedSrv, st.routeIPv6()); err == nil {
					w.recordSwitch(now)
					w.syncRuntimeConfigFile()
					w.rt.onActiveServerChanged()
					go releaseIdleMemory()
				}
			}
			return
		}
		w.quietUntil = now.Add(wdQuietAfterSwitch)
		return
	}

	// Single subscription only: check direct WAN before marking servers dead.
	if !probeDirectWAN(3 * time.Second) {
		w.applyNetBackoff(now)
		return
	}
	w.persistOutcomes(outcomeByID, "", "", false)
	w.applyNetBackoff(now)
}

func (w *autoWatchdog) tryReturnHome(now time.Time) {
	st, _, _, err := LoadStateWithRuntime(w.rt.statePath, w.rt.sockPath)
	if err != nil || !st.VpnOn || st.AutoSubID == "" {
		return
	}
	homeSub := st.FindSub(st.AutoSubID)
	if homeSub == nil || len(homeSub.Servers) == 0 {
		return
	}
	cands := buildWatchdogCandidates(nil, homeSub.Servers, 4)
	outcomes := PingServersProxy(cands, st.routeIPv6(), wdPingTimeout)
	outcomeByID := make(map[string]PingOutcome, len(cands))
	for i := range cands {
		outcomeByID[cands[i].ID] = outcomes[i]
	}
	bestHome := pickBestAnswering(homeSub.Servers, outcomeByID, "")
	if bestHome == nil {
		w.homeMisses++
		return
	}
	w.homeMisses = 0
	if updatedSrv := w.persistOutcomes(outcomeByID, bestHome.ID, "", true); updatedSrv != nil {
		if err := HotSwapProxyOutbound(w.rt.instance, updatedSrv, st.routeIPv6()); err == nil {
			w.recordSwitch(now)
			w.syncRuntimeConfigFile()
			w.rt.onActiveServerChanged()
			go releaseIdleMemory()
		}
	}
}

func (w *autoWatchdog) applyNetBackoff(now time.Time) {
	if w.netBackoff < 15*time.Second {
		w.netBackoff = 15 * time.Second
	} else {
		w.netBackoff *= 2
		if w.netBackoff > 120*time.Second {
			w.netBackoff = 120 * time.Second
		}
	}
	w.quietUntil = now.Add(w.netBackoff)
}

func (w *autoWatchdog) persistOutcomes(outcomes map[string]PingOutcome, switchToID string, autoHomeID string, updateHome bool) *ServerNode {
	pc := UpdatePingsCache(w.rt.sockPath, nil, outcomes)

	if switchToID == "" && !updateHome {
		st, err := LoadState(w.rt.statePath)
		if err != nil {
			return nil
		}
		ApplyPingsCache(st, w.rt.sockPath)
		w.cachedState = st
		w.cachedPingRev = pc.Rev
		if info, err := os.Stat(w.rt.statePath); err == nil {
			w.cachedMtime = info.ModTime()
		}
		w.rt.writePollSnapshot()
		w.rt.writeOverviewSnapshot()
		return st.ActiveServer()
	}

	st, err := ModifyState(w.rt.statePath, func(s *State) error {
		if switchToID != "" {
			s.ServerID = switchToID
		}
		if updateHome {
			s.AutoHomeID = autoHomeID
		}
		return nil
	})
	if err != nil || st == nil {
		return nil
	}
	ApplyPingsCache(st, w.rt.sockPath)
	if info, err := os.Stat(w.rt.statePath); err == nil {
		w.cachedState = st
		w.cachedMtime = info.ModTime()
		w.cachedPingRev = pc.Rev
	}
	w.rt.writePollSnapshot()
	w.rt.writeOverviewSnapshot()
	return st.ActiveServer()
}

func runtimeCompileOptions(sockPath, listsDir string) CompileOptions {
	mode, _ := os.ReadFile(filepath.Join(filepath.Dir(sockPath), "mode"))
	return CompileOptions{
		ListsDir:    listsDir,
		SockPath:    sockPath,
		UseRedirect: strings.TrimSpace(string(mode)) == "redirect",
	}
}

func (w *autoWatchdog) syncRuntimeConfigFile() {
	cfgOut := filepath.Join(filepath.Dir(w.rt.sockPath), "config.pb")
	if _, err := os.Stat(cfgOut); err != nil {
		return
	}
	st, err := LoadState(w.rt.statePath)
	if err != nil {
		return
	}
	_ = CompileConfigFile(st, cfgOut, runtimeCompileOptions(w.rt.sockPath, w.rt.listsDir))
}

func buildWatchdogCandidates(cur *ServerNode, pool []ServerNode, maxOthers int) []ServerNode {
	var out []ServerNode
	seen := map[string]bool{}
	if cur != nil {
		out = append(out, *cur)
		seen[cur.ID] = true
	}

	ranked := make([]ServerNode, 0, len(pool))
	for _, s := range pool {
		if !seen[s.ID] {
			ranked = append(ranked, s)
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := &ranked[i], &ranked[j]
		if a.Dead != b.Dead {
			return !a.Dead
		}
		if (a.Ping != nil) != (b.Ping != nil) {
			return a.Ping != nil
		}
		return nodeSwitchScore(a) < nodeSwitchScore(b)
	})
	if len(ranked) > maxOthers {
		ranked = ranked[:maxOthers]
	}
	out = append(out, ranked...)
	return out
}

func pickBestAnswering(pool []ServerNode, outcomes map[string]PingOutcome, excludeID string) *ServerNode {
	var best *ServerNode
	bestScore := 1 << 30
	for i := range pool {
		n := pool[i]
		if n.ID == excludeID {
			continue
		}
		res, ok := outcomes[n.ID]
		if !ok || !res.OK {
			continue
		}
		score := res.Ms
		if score < bestScore {
			bestScore = score
			nCopy := n
			ms := res.Ms
			nCopy.Ping = &ms
			nCopy.Dead = false
			nCopy.FailCount = 0
			best = &nCopy
		}
	}
	return best
}

func pickControlServers(st *State, excludeSubID string, limit int) []ServerNode {
	var cands []ServerNode
	for i := range st.Subs {
		if st.Subs[i].ID == excludeSubID || len(st.Subs[i].Servers) == 0 {
			continue
		}
		best := st.BestInSub(st.Subs[i].ID, "", false)
		if best != nil {
			cands = append(cands, *best)
		}
		if len(cands) >= limit {
			break
		}
	}
	return cands
}

func curID(n *ServerNode) string {
	if n == nil {
		return ""
	}
	return n.ID
}

// Direct HTTP check using SO_MARK=0xff so router tproxy/killswitch does not intercept WAN probe.
func probeDirectWAN(timeout time.Duration) bool {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: setOutboundMarkControl,
	}
	tr := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !hasSystemCABundle()},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, ProxyPingURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "KEQDIS/1.0")
	resp, err := cli.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

func setOutboundMarkControl(_, _ string, c syscall.RawConn) error {
	_ = setSocketMarkRaw(c, OutboundMark)
	return nil
}
