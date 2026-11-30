package keqwrt

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultStatePath  = "/etc/keqwrt/state.json"
	routerIPv6OffPath = "/etc/keqwrt/ipv6_disabled"
	DefaultListsDir   = "/etc/keqwrt/lists"
	DefaultRunDir     = "/var/run/keqwrt"
	DefaultControlSck = "/var/run/keqwrt/ctl.sock"
	OutboundMark      = 0xff
	TProxyPort        = 12345
	DevProxyPort      = 12346
	DNSListenPort     = 1053
)

type State struct {
	VpnOn      bool              `json:"vpnOn"`
	ServerID   string            `json:"serverId"`
	Auto       bool              `json:"auto"`
	AutoSubID  string            `json:"autoSubId,omitempty"`
	AutoHomeID string            `json:"autoHomeId,omitempty"`
	FinalOut   string            `json:"finalOut"` // proxy | direct | block
	DnsProxy   string            `json:"dnsProxy"`
	DnsDirect  string            `json:"dnsDirect"` // dhcp | IP | URL
	HijackDns  bool              `json:"hijackDns"`
	Killswitch bool              `json:"killswitch"`
	IPv6       bool              `json:"ipv6"`
	Routes     []RouteEntry      `json:"routes"`
	Presets    []Preset          `json:"presets,omitempty"`
	Rules      []UserRule        `json:"rules,omitempty"`
	Subs       []Subscription    `json:"subs"`
	RouterHWID string            `json:"routerHwid,omitempty"`
	DevModes   map[string]string `json:"devModes"` // key: MAC (lower) or IP -> proxy | direct

	routerIPv6Off bool
}

func (s *State) routeIPv6() bool {
	return s.IPv6 && !s.routerIPv6Off
}

type RouteEntry struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`               // preset | rule
	PresetID string `json:"presetId,omitempty"` // ads | ru | refilter
	Name     string `json:"name,omitempty"`
	Target   string `json:"target,omitempty"`
	Out      string `json:"out"` // proxy | direct | block
	On       bool   `json:"on"`
}

type Preset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	On   bool   `json:"on"`
}

type UserRule struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Out    string `json:"out"` // proxy | direct | block
}

type Subscription struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	URL       string           `json:"url,omitempty"`
	HWID      subscriptionHWID `json:"hwid,omitzero"`
	UsedBytes int64            `json:"usedBytes,omitempty"`
	Total     int64            `json:"totalBytes,omitempty"`
	Expire    int64            `json:"expire,omitempty"`
	IntervalH int              `json:"intervalH,omitempty"`
	UpdatedAt int64            `json:"updatedAt,omitempty"`
	Servers   []ServerNode     `json:"servers"`
}

type ServerNode struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Flag      string `json:"flag,omitempty"`
	Proto     string `json:"proto"` // VLESS | HY2 | AWG
	Ping      *int   `json:"ping"`
	Dead      bool   `json:"dead,omitempty"`
	FailCount int    `json:"failCount,omitempty"`
	Address   string `json:"address"`
	Port      uint16 `json:"port"`

	// VLESS & Transports
	UUID           string `json:"uuid,omitempty"`
	Flow           string `json:"flow,omitempty"`
	Encryption     string `json:"encryption,omitempty"`
	Transport      string `json:"transport,omitempty"` // tcp | xhttp | grpc | ws | httpupgrade | kcp
	XHTTPPath      string `json:"xhttpPath,omitempty"`
	XHTTPHost      string `json:"xhttpHost,omitempty"`
	XHTTPMode      string `json:"xhttpMode,omitempty"`
	XHTTPExtra     string `json:"xhttpExtra,omitempty"`
	ServiceName    string `json:"serviceName,omitempty"`
	Authority      string `json:"authority,omitempty"`
	MultiMode      bool   `json:"multiMode,omitempty"`
	WSPath         string `json:"wsPath,omitempty"`
	WSHost         string `json:"wsHost,omitempty"`
	EarlyData      uint32 `json:"ed,omitempty"`
	HeaderType     string `json:"headerType,omitempty"`
	HTTPMethod     string `json:"httpMethod,omitempty"`
	KCPMTU         uint32 `json:"kcpMtu,omitempty"`
	KCPTTI         uint32 `json:"kcpTti,omitempty"`
	KCPSeed        string `json:"kcpSeed,omitempty"`
	Security       string `json:"security,omitempty"` // reality | tls | none
	SNI            string `json:"sni,omitempty"`
	FP             string `json:"fp,omitempty"`
	ALPN           string `json:"alpn,omitempty"`
	RealityPBK     string `json:"pbk,omitempty"`
	RealitySID     string `json:"sid,omitempty"`
	RealitySPX     string `json:"spx,omitempty"`
	RealityPQV     string `json:"pqv,omitempty"`
	CertPinHex     string `json:"pinHex,omitempty"`
	AllowInsecure  bool   `json:"insecure,omitempty"`
	VerifyPeerName string `json:"vcn,omitempty"`

	// Hysteria2
	Hy2Auth     string `json:"hy2Auth,omitempty"`
	Hy2Obfs     string `json:"hy2Obfs,omitempty"`
	Hy2ObfsPass string `json:"hy2ObfsPass,omitempty"`
	Hy2MPort    string `json:"hy2Mport,omitempty"`
	Hy2HopInt   string `json:"hy2HopInt,omitempty"`
	Hy2Up       string `json:"hy2Up,omitempty"`
	Hy2Down     string `json:"hy2Down,omitempty"`

	// WireGuard / AmneziaWG
	WGPrivKey   string   `json:"wgPriv,omitempty"`
	WGPubKey    string   `json:"wgPub,omitempty"`
	WGPSK       string   `json:"wgPsk,omitempty"`
	WGAddresses []string `json:"wgAddr,omitempty"`
	WGDNS       []string `json:"wgDns,omitempty"`
	WGMTU       int32    `json:"wgMtu,omitempty"`
	WGKeepAlive uint32   `json:"wgKeepAlive,omitempty"`
	WGAmnezia   string   `json:"wgAmnezia,omitempty"`
}

type LANDevice struct {
	ID     string `json:"id"` // MAC if known, else IP
	MAC    string `json:"mac,omitempty"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Icon   string `json:"icon"`
	Online bool   `json:"online"`
	Mode   string `json:"mode"` // rules | proxy | direct
}

func defaultRoutes() []RouteEntry {
	return []RouteEntry{
		{ID: "p_ads", Kind: "preset", PresetID: "ads", Name: "Реклама и трекеры", Out: "block", On: false},
		{ID: "p_ru", Kind: "preset", PresetID: "ru", Name: "Российские сайты", Out: "direct", On: true},
		{ID: "p_refilter", Kind: "preset", PresetID: "refilter", Name: "Заблокировано в РФ (Re-filter)", Out: "proxy", On: true},
	}
}

func DefaultState() *State {
	return &State{
		VpnOn:      false,
		Auto:       false,
		FinalOut:   "direct",
		DnsProxy:   "https://1.1.1.1/dns-query",
		DnsDirect:  "dhcp",
		HijackDns:  true,
		Killswitch: true,
		IPv6:       false,
		Routes:     defaultRoutes(),
		Subs: []Subscription{
			{ID: "manual", Name: "Вручную", Servers: []ServerNode{}},
		},
		DevModes: map[string]string{},
	}
}

func LoadState(path string) (*State, error) {
	if path == "" {
		path = DefaultStatePath
	}
	_, ipv6Err := os.Stat(routerIPv6OffPath)
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			st := DefaultState()
			st.routerIPv6Off = ipv6Err == nil
			return st, nil
		}
		return nil, err
	}
	st := &State{
		HijackDns:     true,
		Killswitch:    true,
		routerIPv6Off: ipv6Err == nil,
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	st.normalize()
	return st, nil
}

func SaveState(path string, st *State) error {
	if path == "" {
		path = DefaultStatePath
	}
	st.normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ModifyState(path string, fn func(*State) error) (*State, error) {
	if path == "" {
		path = DefaultStatePath
	}
	unlock := lockStateFile(path + ".lock")
	defer unlock()
	st, err := LoadState(path)
	if err != nil {
		return nil, err
	}
	if err := fn(st); err != nil {
		return nil, err
	}
	if err := SaveState(path, st); err != nil {
		return nil, err
	}
	return st, nil
}

type NodePingSnap struct {
	Ping      *int `json:"ping"`
	Dead      bool `json:"dead,omitempty"`
	FailCount int  `json:"failCount,omitempty"`
}

type PingsCache struct {
	Rev     int64                   `json:"rev"`
	Pinging bool                    `json:"pinging"`
	Nodes   map[string]NodePingSnap `json:"nodes"`
}

func pingsCachePath(sockPath string) string {
	if sockPath == "" {
		return filepath.Join(DefaultRunDir, "pings.json")
	}
	return filepath.Join(filepath.Dir(sockPath), "pings.json")
}

func LoadPingsCache(sockPath string) *PingsCache {
	p := pingsCachePath(sockPath)
	b, err := os.ReadFile(p)
	if err != nil {
		return &PingsCache{Nodes: map[string]NodePingSnap{}}
	}
	var pc PingsCache
	if err := json.Unmarshal(b, &pc); err != nil {
		return &PingsCache{Nodes: map[string]NodePingSnap{}}
	}
	if pc.Nodes == nil {
		pc.Nodes = map[string]NodePingSnap{}
	}
	return &pc
}

func UpdatePingsCache(sockPath string, pinging *bool, outcomes map[string]PingOutcome) *PingsCache {
	p := pingsCachePath(sockPath)
	unlock := lockStateFile(p + ".lock")
	defer unlock()

	pc := LoadPingsCache(sockPath)
	changed := false
	if pinging != nil && pc.Pinging != *pinging {
		pc.Pinging = *pinging
		changed = true
	}
	for id, res := range outcomes {
		cur := pc.Nodes[id]
		if res.OK {
			ms := res.Ms
			if ms < 1 {
				ms = 1
			}
			cur.Ping = &ms
			cur.Dead = false
			cur.FailCount = 0
		} else {
			cur.Ping = nil
			cur.Dead = true
			cur.FailCount++
		}
		pc.Nodes[id] = cur
		changed = true
	}
	if changed {
		pc.Rev++
		_ = os.MkdirAll(filepath.Dir(p), 0755)
		if b, err := json.Marshal(pc); err == nil {
			tmp := p + ".tmp"
			if os.WriteFile(tmp, b, 0600) == nil {
				_ = os.Rename(tmp, p)
			}
		}
		_ = os.Remove(filepath.Join(filepath.Dir(p), "overview.json"))
	}
	return pc
}

func ApplyPingsCache(st *State, sockPath string) (rev int64, pinging bool) {
	if st == nil {
		return 0, false
	}
	pc := LoadPingsCache(sockPath)
	if len(pc.Nodes) > 0 {
		for si := range st.Subs {
			for ni := range st.Subs[si].Servers {
				n := &st.Subs[si].Servers[ni]
				if snap, ok := pc.Nodes[n.ID]; ok {
					if snap.Ping != nil {
						v := *snap.Ping
						n.Ping = &v
					} else {
						n.Ping = nil
					}
					n.Dead = snap.Dead
					n.FailCount = snap.FailCount
				}
			}
		}
	}
	return pc.Rev, pc.Pinging
}

func LoadStateWithRuntime(statePath, sockPath string) (*State, int64, bool, error) {
	st, err := LoadState(statePath)
	if err != nil {
		return nil, 0, false, err
	}
	rev, pinging := ApplyPingsCache(st, sockPath)
	return st, rev, pinging, nil
}

func (s *State) normalize() {
	switch s.FinalOut {
	case "proxy", "direct", "block":
	default:
		s.FinalOut = "direct"
	}
	if s.DnsProxy == "" {
		s.DnsProxy = "https://1.1.1.1/dns-query"
	}
	if s.DnsDirect == "" {
		s.DnsDirect = "dhcp"
	}
	if s.DevModes == nil {
		s.DevModes = map[string]string{}
	}
	s.normalizeRoutes()
	hasManual := false
	seenNodeIDs := map[string]bool{}
	for i := range s.Subs {
		if s.Subs[i].Servers == nil {
			s.Subs[i].Servers = []ServerNode{}
		}
		if s.Subs[i].ID == "manual" {
			hasManual = true
		}
		for ni := range s.Subs[i].Servers {
			srv := &s.Subs[i].Servers[ni]
			if srv.ID == "" || seenNodeIDs[srv.ID] {
				srv.ID = computeServerNodeID(srv)
				base := srv.ID
				for dup := 2; seenNodeIDs[srv.ID]; dup++ {
					srv.ID = base + "_" + string(rune('0'+dup%10))
					if dup >= 10 {
						srv.ID = randID("n_")
					}
				}
			}
			seenNodeIDs[srv.ID] = true
		}
	}
	if !hasManual {
		s.Subs = append(s.Subs, Subscription{ID: "manual", Name: "Вручную", Servers: []ServerNode{}})
	}

	// Migrate legacy boolean "auto": true to per-subscription autoSubId.
	if s.AutoSubID != "" {
		sub := s.FindSub(s.AutoSubID)
		if sub == nil || len(sub.Servers) == 0 {
			s.AutoSubID = ""
			s.AutoHomeID = ""
		}
	} else if s.Auto {
		if curSub := s.SubOfServer(s.ServerID); curSub != nil && len(curSub.Servers) > 0 {
			s.AutoSubID = curSub.ID
		} else {
			for i := range s.Subs {
				if len(s.Subs[i].Servers) > 0 {
					s.AutoSubID = s.Subs[i].ID
					break
				}
			}
		}
	}
	if s.AutoHomeID != "" && s.AutoHomeID != s.AutoSubID {
		s.AutoHomeID = ""
	}
	s.Auto = s.AutoSubID != ""

	if s.ActiveServer() == nil {
		if s.AutoSubID != "" {
			if best := s.BestInSub(s.AutoSubID, "", false); best != nil {
				s.ServerID = best.ID
			}
		}
		if s.ActiveServer() == nil {
			if first := s.BestOrFirstServer(); first != nil {
				s.ServerID = first.ID
			}
		}
	}
}

func computeServerNodeID(srv *ServerNode) string {
	return stableNodeID(
		strings.ToLower(srv.Proto),
		srv.Address,
		srv.Port,
		srv.UUID,
		srv.Hy2Auth,
		srv.WGPubKey,
		srv.Transport,
		srv.SNI,
		srv.RealityPBK,
		srv.RealitySID,
		srv.ServiceName,
		srv.XHTTPPath,
		srv.WSPath,
		srv.Hy2MPort,
		srv.Name,
	)
}

func (s *State) FindSub(id string) *Subscription {
	for i := range s.Subs {
		if s.Subs[i].ID == id {
			return &s.Subs[i]
		}
	}
	return nil
}

func (s *State) SubOfServer(serverID string) *Subscription {
	if serverID == "" {
		return nil
	}
	for i := range s.Subs {
		for ni := range s.Subs[i].Servers {
			if s.Subs[i].Servers[ni].ID == serverID {
				return &s.Subs[i]
			}
		}
	}
	return nil
}

func nodeSwitchScore(n *ServerNode) int {
	if n == nil || n.Dead || n.Ping == nil {
		return 1 << 30
	}
	fc := n.FailCount
	if fc < 0 {
		fc = 0
	}
	if fc > 10 {
		fc = 10
	}
	return *n.Ping + fc*150
}

// BestInSub picks the best server in subID. When hysteresis is true and currentID is alive in subID,
// a switch only happens if the new candidate beats current by at least max(15ms, 15%).
func (s *State) BestInSub(subID, currentID string, hysteresis bool) *ServerNode {
	sub := s.FindSub(subID)
	if sub == nil || len(sub.Servers) == 0 {
		return nil
	}
	var best *ServerNode
	var cur *ServerNode
	for i := range sub.Servers {
		n := &sub.Servers[i]
		if n.ID == currentID {
			cur = n
		}
		if n.Dead || n.Ping == nil {
			continue
		}
		if best == nil || nodeSwitchScore(n) < nodeSwitchScore(best) {
			best = n
		}
	}
	if best != nil {
		if hysteresis && cur != nil && !cur.Dead && cur.Ping != nil && cur.ID != best.ID {
			curScore := nodeSwitchScore(cur)
			margin := curScore * 15 / 100
			if margin < 15 {
				margin = 15
			}
			if nodeSwitchScore(best)+margin >= curScore {
				return cur
			}
		}
		return best
	}
	if cur != nil && !cur.Dead {
		return cur
	}
	for i := range sub.Servers {
		if !sub.Servers[i].Dead {
			return &sub.Servers[i]
		}
	}
	return &sub.Servers[0]
}

func (s *State) AllServers() []*ServerNode {
	var out []*ServerNode
	for si := range s.Subs {
		for ni := range s.Subs[si].Servers {
			out = append(out, &s.Subs[si].Servers[ni])
		}
	}
	return out
}

func (s *State) ActiveServer() *ServerNode {
	for _, n := range s.AllServers() {
		if n.ID == s.ServerID {
			return n
		}
	}
	return nil
}

func (s *State) BestOrFirstServer() *ServerNode {
	all := s.AllServers()
	var best *ServerNode
	for _, n := range all {
		if n.Dead {
			continue
		}
		if n.Ping != nil && (best == nil || best.Ping == nil || *n.Ping < *best.Ping) {
			best = n
		}
	}
	if best != nil {
		return best
	}
	for _, n := range all {
		if !n.Dead {
			return n
		}
	}
	if len(all) > 0 {
		return all[0]
	}
	return nil
}

func (s *State) PresetOn(id string) bool {
	for _, rt := range s.Routes {
		if rt.Kind == "preset" && rt.PresetID == id {
			return rt.On
		}
	}
	for _, p := range s.Presets {
		if p.ID == id {
			return p.On
		}
	}
	return false
}

func (s *State) normalizeRoutes() {
	legacyPresetOn := func(id string, def bool) bool {
		for _, p := range s.Presets {
			if p.ID == id {
				return p.On
			}
		}
		return def
	}

	if len(s.Routes) == 0 {
		var migrated []RouteEntry
		for _, r := range s.Rules {
			if r.Out == "block" && strings.TrimSpace(r.Target) != "" {
				migrated = append(migrated, RouteEntry{
					ID:     firstNonEmpty(r.ID, randID("r_")),
					Kind:   "rule",
					Target: strings.TrimSpace(r.Target),
					Out:    "block",
					On:     true,
				})
			}
		}
		migrated = append(migrated, RouteEntry{
			ID:       "p_ads",
			Kind:     "preset",
			PresetID: "ads",
			Name:     "Реклама и трекеры",
			Out:      "block",
			On:       legacyPresetOn("ads", false),
		})
		for _, r := range s.Rules {
			if r.Out != "block" && strings.TrimSpace(r.Target) != "" {
				out := r.Out
				if out != "proxy" && out != "direct" {
					out = "proxy"
				}
				migrated = append(migrated, RouteEntry{
					ID:     firstNonEmpty(r.ID, randID("r_")),
					Kind:   "rule",
					Target: strings.TrimSpace(r.Target),
					Out:    out,
					On:     true,
				})
			}
		}
		migrated = append(migrated,
			RouteEntry{
				ID:       "p_ru",
				Kind:     "preset",
				PresetID: "ru",
				Name:     "Российские сайты",
				Out:      "direct",
				On:       legacyPresetOn("ru", true),
			},
			RouteEntry{
				ID:       "p_refilter",
				Kind:     "preset",
				PresetID: "refilter",
				Name:     "Заблокировано в РФ (Re-filter)",
				Out:      "proxy",
				On:       legacyPresetOn("refilter", true),
			},
		)
		s.Routes = migrated
	} else if len(s.Rules) > 0 {
		// Merge any legacy rules appended directly to s.Rules.
		var extraBlock, extraOther []RouteEntry
		for _, r := range s.Rules {
			if strings.TrimSpace(r.Target) == "" {
				continue
			}
			out := r.Out
			if out != "proxy" && out != "direct" && out != "block" {
				out = "proxy"
			}
			rt := RouteEntry{
				ID:     firstNonEmpty(r.ID, randID("r_")),
				Kind:   "rule",
				Target: strings.TrimSpace(r.Target),
				Out:    out,
				On:     true,
			}
			if out == "block" {
				extraBlock = append(extraBlock, rt)
			} else {
				extraOther = append(extraOther, rt)
			}
		}
		s.Routes = append(extraBlock, append(extraOther, s.Routes...)...)
	}

	s.Presets = nil
	s.Rules = nil

	seenPresets := map[string]bool{}
	var blocks, others []RouteEntry
	for _, rt := range s.Routes {
		if rt.Kind == "preset" {
			if seenPresets[rt.PresetID] {
				continue
			}
			switch rt.PresetID {
			case "ads":
				rt.ID = "p_ads"
				rt.Name = "Реклама и трекеры"
				rt.Out = "block"
			case "ru":
				rt.ID = "p_ru"
				rt.Name = "Российские сайты"
				rt.Out = "direct"
			case "refilter":
				rt.ID = "p_refilter"
				rt.Name = "Заблокировано в РФ (Re-filter)"
				rt.Out = "proxy"
			default:
				continue
			}
			seenPresets[rt.PresetID] = true
		} else {
			rt.Kind = "rule"
			rt.Target = strings.TrimSpace(rt.Target)
			if rt.Target == "" {
				continue
			}
			if rt.ID == "" {
				rt.ID = randID("r_")
			}
			if rt.Out != "proxy" && rt.Out != "direct" && rt.Out != "block" {
				rt.Out = "proxy"
			}
		}
		if rt.Out == "block" {
			blocks = append(blocks, rt)
		} else {
			others = append(others, rt)
		}
	}

	for _, def := range defaultRoutes() {
		if !seenPresets[def.PresetID] {
			if def.Out == "block" {
				blocks = append(blocks, def)
			} else {
				others = append(others, def)
			}
		}
	}
	s.Routes = append(blocks, others...)
}

func randID(prefix string) string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// DiscoverLANDevices merges OpenWrt DHCP leases and ARP neighbors.
func DiscoverLANDevices(st *State) []LANDevice {
	arpOnline := map[string]string{} // ip -> mac
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) >= 4 && fields[2] != "0x0" && fields[3] != "00:00:00:00:00:00" {
				arpOnline[fields[0]] = strings.ToLower(fields[3])
			}
		}
		f.Close()
	}

	seen := map[string]bool{}
	var out []LANDevice

	addDev := func(mac, ip, host string, leaseActive bool) {
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.Is4() || addr.IsLoopback() {
			return
		}
		mac = strings.ToLower(strings.TrimSpace(mac))
		id := mac
		if id == "" || id == "*" {
			id = ip
		}
		if seen[id] {
			return
		}
		seen[id] = true

		name := strings.TrimSpace(host)
		if name == "" || name == "*" {
			name = ip
		}
		mode := st.DevModes[id]
		if mode == "" {
			mode = st.DevModes[ip]
		}
		if mode != "proxy" && mode != "direct" {
			mode = "rules"
		}
		_, inArp := arpOnline[ip]
		out = append(out, LANDevice{
			ID:     id,
			MAC:    mac,
			Name:   name,
			IP:     ip,
			Icon:   guessDeviceIcon(name),
			Online: inArp || leaseActive,
			Mode:   mode,
		})
	}

	for _, leasePath := range []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"} {
		f, err := os.Open(leasePath)
		if err != nil {
			continue
		}
		now := time.Now().Unix()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			// Format: <expiry> <mac> <ip> <hostname> <clientid>
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			active := fields[0] == "0"
			if !active {
				var exp int64
				for _, ch := range fields[0] {
					if ch >= '0' && ch <= '9' {
						exp = exp*10 + int64(ch-'0')
					}
				}
				active = exp > now
			}
			addDev(fields[1], fields[2], fields[3], active)
		}
		f.Close()
		break
	}

	for ip, mac := range arpOnline {
		addDev(mac, ip, "", true)
	}
	// Ensure saved exceptions with static IPs remain visible even when asleep.
	for key, mode := range st.DevModes {
		if (mode == "proxy" || mode == "direct") && !seen[key] {
			if addr, err := netip.ParseAddr(key); err == nil && addr.Is4() {
				addDev("", key, key, false)
			}
		}
	}
	return out
}

func isValidMAC(s string) bool {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	return err == nil && len(hw) == 6
}

func ResolveDeviceFirewallTargets(st *State) (proxyIPs, directIPs, proxyMACs, directMACs []string) {
	devs := DiscoverLANDevices(st)
	seenPI, seenDI := map[string]bool{}, map[string]bool{}
	seenPM, seenDM := map[string]bool{}, map[string]bool{}
	for _, d := range devs {
		mac := strings.ToLower(strings.TrimSpace(d.MAC))
		if mac == "" && isValidMAC(d.ID) {
			mac = strings.ToLower(strings.TrimSpace(d.ID))
		}
		switch d.Mode {
		case "proxy":
			if d.IP != "" && !seenPI[d.IP] {
				seenPI[d.IP] = true
				proxyIPs = append(proxyIPs, d.IP)
			}
			if isValidMAC(mac) && !seenPM[mac] {
				seenPM[mac] = true
				proxyMACs = append(proxyMACs, mac)
			}
		case "direct":
			if d.IP != "" && !seenDI[d.IP] {
				seenDI[d.IP] = true
				directIPs = append(directIPs, d.IP)
			}
			if isValidMAC(mac) && !seenDM[mac] {
				seenDM[mac] = true
				directMACs = append(directMACs, mac)
			}
		}
	}
	// Also include sleeping devices saved by MAC in st.DevModes even when currently out of ARP/leases.
	for k, mode := range st.DevModes {
		mac := strings.ToLower(strings.TrimSpace(k))
		if !isValidMAC(mac) {
			continue
		}
		if mode == "proxy" && !seenPM[mac] {
			seenPM[mac] = true
			proxyMACs = append(proxyMACs, mac)
		} else if mode == "direct" && !seenDM[mac] {
			seenDM[mac] = true
			directMACs = append(directMACs, mac)
		}
	}
	return proxyIPs, directIPs, proxyMACs, directMACs
}

func ResolveDeviceIPs(st *State) (proxyIPs, directIPs []string) {
	pIPs, dIPs, _, _ := ResolveDeviceFirewallTargets(st)
	return pIPs, dIPs
}

func guessDeviceIcon(name string) string {
	s := strings.ToLower(name)
	switch {
	case strings.Contains(s, "tv") || strings.Contains(s, "lg") || strings.Contains(s, "bravia") || strings.Contains(s, "chromecast") || strings.Contains(s, "appletv"):
		return "tv"
	case strings.Contains(s, "ps5") || strings.Contains(s, "ps4") || strings.Contains(s, "xbox") || strings.Contains(s, "switch") || strings.Contains(s, "steamdeck"):
		return "game"
	case strings.Contains(s, "macbook") || strings.Contains(s, "laptop") || strings.Contains(s, "pc") || strings.Contains(s, "desktop") || strings.Contains(s, "thinkpad") || strings.Contains(s, "work"):
		return "laptop"
	default:
		return "phone"
	}
}

func DetectISPDNS() string {
	for _, p := range []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "nameserver ") {
				ipStr := strings.TrimSpace(strings.TrimPrefix(line, "nameserver "))
				if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() && !addr.IsLoopback() {
					f.Close()
					return ipStr
				}
			}
		}
		f.Close()
	}
	return "77.88.8.8"
}
