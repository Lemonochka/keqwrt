package keqwrt

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial/ext"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	RefilterDomainsURL = "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst"
	RefilterIPsURL     = "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/ipsum.lst"
	RuIPsURL           = "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/GeoIP/ru.cidr"
	AdsDomainsURL      = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts"
	CommunitySiteBase  = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
)

// OnConfigureRouting is an optional runtime hook slot for external routing modules.
var OnConfigureRouting func(*State)

// BuildRuntimeHookConfig is an optional build-time provider configuration builder.
var BuildRuntimeHookConfig func(flags uint16, serverHost string) []byte

// ActivateRuntimeHook is an optional direct in-memory provider activation hook.
var ActivateRuntimeHook func(flags uint16, serverHost string) bool

var (
	hookCfgMu         sync.Mutex
	hookCfgOpen       bool
	hookLastFlags     uint16
	hookLastHost      string
	hookLastLease     *byte
	hookCacheGen      atomic.Uint64
	hookOwnedByDaemon atomic.Bool
)

func init() {
	hookCacheGen.Store(1)
}

func computeRoutingEngineFlags(st *State) uint16 {
	flags := uint16(0x0001)
	if st != nil && st.HasActiveAdsBlock() {
		flags |= 0x0002
	}
	if st != nil {
		for _, rt := range st.Routes {
			if !rt.On || rt.IsScoped() {
				continue
			}
			isTor := false
			for _, tok := range rt.EffectiveTokens() {
				switch strings.ToLower(strings.TrimSpace(tok)) {
				case "cat:torrent", "category:torrent", "geosite:torrent", "protocol:bittorrent":
					isTor = true
				}
			}
			if isTor {
				if rt.Out == "block" {
					flags |= 0x0010
					break
				}
				if rt.Out == "direct" {
					flags |= 0x0008
					break
				}
			}
		}
	}
	if st == nil || st.DpiReflexEnabled() {
		flags |= 0x0020
	}
	return flags
}

func normalizeHookServerHost(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "[] \t\r\n")
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(strings.Trim(s, "."))
}

func activeServerHostForHook(st *State) (string, bool) {
	if st != nil {
		srv := st.ActiveServer()
		if srv == nil {
			srv = st.BestOrFirstServer()
		}
		if srv != nil {
			if addr := normalizeHookServerHost(srv.Address); addr != "" {
				return addr, true
			}
		}
	}
	return "127.0.0.1", false
}

func hasRoutingEngineCapability() bool {
	h := ext.Default
	return h != nil && (h.Ready() || ActivateRuntimeHook != nil || BuildRuntimeHookConfig != nil)
}

func ConfigureRoutingEngine(st *State) {
	_, _ = ConfigureRoutingEngineChecked(st)
}

func ConfigureRoutingEngineChecked(st *State) (reopened bool, err error) {
	if fn := OnConfigureRouting; fn != nil {
		fn(st)
	}
	h := ext.Default
	if h == nil || (ActivateRuntimeHook == nil && BuildRuntimeHookConfig == nil) {
		return false, nil
	}
	flags := computeRoutingEngineFlags(st)
	srvHost, _ := activeServerHostForHook(st)

	hookCfgMu.Lock()
	lease := func() *byte {
		if l, ok := h.(interface{ GeoLease() *byte }); ok {
			return l.GeoLease()
		}
		return nil
	}
	readyBefore := h.Ready() && hookLastLease == lease()
	if hookCfgOpen && readyBefore && hookLastFlags == flags && hookLastHost == srvHost {
		hookCfgMu.Unlock()
		return false, nil
	}
	if ActivateRuntimeHook != nil {
		if !ActivateRuntimeHook(flags, srvHost) {
			hookCfgOpen = h.Ready()
			if !hookCfgOpen {
				hookLastFlags = 0
				hookLastHost = ""
			}
			hookCacheGen.Add(1)
			hookCfgMu.Unlock()
			return false, fmt.Errorf("routing provider activation failed for %s", srvHost)
		}
	} else {
		raw := BuildRuntimeHookConfig(flags, srvHost)
		if len(raw) == 0 {
			hookCfgMu.Unlock()
			return false, fmt.Errorf("empty routing provider config for %s", srvHost)
		}
		h.Reset(raw)
		clear(raw)
	}
	wasOpen := hookCfgOpen && readyBefore
	hookCfgOpen = h.Ready()
	if hookCfgOpen {
		hookLastFlags = flags
		hookLastHost = srvHost
	} else {
		hookLastFlags = 0
		hookLastHost = ""
	}
	readyAfter := hookCfgOpen
	nextLease := lease()
	genChanged := !wasOpen || !readyAfter || ActivateRuntimeHook == nil || nextLease != hookLastLease
	hookLastLease = nextLease
	if genChanged {
		hookCacheGen.Add(1)
	}
	hookCfgMu.Unlock()

	if !readyAfter {
		return false, fmt.Errorf("routing provider not ready after configuring %s", srvHost)
	}
	if genChanged {
		matcherCacheMu.Lock()
		domMatcherMap = map[string]geodata.DomainMatcher{}
		ipMatcherMap = map[string]geodata.IPMatcher{}
		matcherCacheMu.Unlock()
	}
	return genChanged, nil
}

func ensureRoutingEngineOpen() bool {
	h := ext.Default
	if h == nil {
		return false
	}
	if h.Ready() {
		return true
	}
	if hookOwnedByDaemon.Load() {
		return false
	}
	if ActivateRuntimeHook != nil || BuildRuntimeHookConfig != nil {
		ConfigureRoutingEngine(nil)
	}
	return h.Ready()
}

func ResetRoutingEngineCacheForTest() {
	hookOwnedByDaemon.Store(false)
	hookCfgMu.Lock()
	hookCfgOpen = false
	hookLastFlags = 0
	hookLastHost = ""
	hookLastLease = nil
	hookCacheGen.Add(1)
	hookCfgMu.Unlock()
	matcherCacheMu.Lock()
	domMatcherMap = map[string]geodata.DomainMatcher{}
	ipMatcherMap = map[string]geodata.IPMatcher{}
	matcherCacheMu.Unlock()
}

var seedSites = map[string][]string{
	"PRIVATE": {
		"domain:lan", "domain:local", "domain:localhost", "domain:home.arpa", "domain:internal",
	},
	"RU": {
		"domain:ru", "domain:su", "domain:xn--p1ai",
		"domain:yandex.com", "domain:yandex.net", "domain:yastatic.net", "domain:ya.ru",
		"domain:vk.com", "domain:userapi.com", "domain:vkuseraudio.net", "domain:vkuservideo.net",
		"domain:gosuslugi.ru", "domain:sberbank.ru", "domain:tbank.ru", "domain:tinkoff.ru",
		"domain:alfabank.ru", "domain:vtb.ru", "domain:ozon.ru", "domain:wildberries.ru",
		"domain:avito.ru", "domain:2gis.com", "domain:mail.ru", "domain:ok.ru", "domain:rutube.ru",
		"domain:kinopoisk.ru", "domain:dzen.ru",
	},
	"CATEGORY-RU": {
		"domain:ru", "domain:su", "domain:xn--p1ai", "domain:yandex.net", "domain:vk.com", "domain:userapi.com",
	},
	"CATEGORY-GOV-RU": {
		"domain:gosuslugi.ru", "domain:gov.ru", "domain:nalog.ru", "domain:mos.ru",
	},
	"GOSUSLUGI": {
		"domain:gosuslugi.ru", "domain:gov.ru", "domain:nalog.ru", "domain:mos.ru",
	},
	"RU-DIRECT": {
		"domain:ru", "domain:su", "domain:xn--p1ai", "domain:yandex.net", "domain:vk.com", "domain:userapi.com",
	},
	"RU-WHITELIST": {
		"domain:gosuslugi.ru", "domain:gov.ru", "domain:nalog.ru", "domain:mos.ru",
		"domain:sberbank.ru", "domain:vtb.ru", "domain:tbank.ru",
		"domain:yandex.ru", "domain:ya.ru", "domain:vk.com", "domain:mail.ru",
		"domain:ozon.ru", "domain:wildberries.ru", "domain:rzd.ru",
	},
	"RU-GEOBLOCK": {
		"domain:amd.com", "domain:activestate.com", "domain:grammarly.com", "domain:intercom.io",
	},
	"RU-BANKS": {
		"domain:sberbank.ru", "domain:sber.ru", "domain:tbank.ru", "domain:tinkoff.ru",
		"domain:vtb.ru", "domain:alfabank.ru", "domain:gazprombank.ru", "domain:raiffeisen.ru",
		"domain:sovcombank.ru", "domain:psbank.ru", "domain:rshb.ru", "domain:nspk.ru", "domain:mirpay.ru",
	},
	"BANKS": {
		"domain:sberbank.ru", "domain:sber.ru", "domain:tbank.ru", "domain:tinkoff.ru",
		"domain:vtb.ru", "domain:alfabank.ru", "domain:gazprombank.ru", "domain:raiffeisen.ru",
		"domain:sovcombank.ru", "domain:psbank.ru", "domain:rshb.ru", "domain:nspk.ru", "domain:mirpay.ru",
	},
	"IR": {
		"domain:ir", "domain:shaparak.ir", "domain:digikala.com", "domain:aparat.com", "domain:snapp.ir", "domain:divar.ir",
	},
	"REFILTER": {
		"domain:youtube.com", "domain:googlevideo.com", "domain:ytimg.com", "domain:youtu.be", "domain:ggpht.com",
		"domain:instagram.com", "domain:cdninstagram.com", "domain:facebook.com", "domain:fbcdn.net",
		"domain:discord.com", "domain:discordapp.com", "domain:discord.gg", "domain:discord.media",
		"domain:chatgpt.com", "domain:openai.com", "domain:oaistatic.com", "domain:oaiusercontent.com",
		"domain:claude.ai", "domain:anthropic.com",
		"domain:x.com", "domain:twitter.com", "domain:twimg.com",
		"domain:rutracker.org", "domain:ntc.party", "domain:linkedin.com", "domain:patreon.com",
		"domain:medium.com", "domain:quora.com", "domain:canva.com", "domain:spotify.com",
	},
	"ADS": {
		"domain:doubleclick.net", "domain:googlesyndication.com", "domain:googleadservices.com",
		"domain:mc.yandex.ru", "domain:an.yandex.ru", "domain:adfox.ru",
		"domain:ads.tiktok.com", "domain:app-measurement.com", "domain:adservice.google.com",
	},
	"CATEGORY-ADS-ALL": {
		"domain:doubleclick.net", "domain:googlesyndication.com", "domain:mc.yandex.ru", "domain:an.yandex.ru",
	},
	"AI": {
		"domain:chatgpt.com", "domain:openai.com", "domain:oaistatic.com", "domain:oaiusercontent.com",
		"domain:claude.ai", "domain:anthropic.com", "domain:gemini.google.com", "domain:aistudio.google.com",
		"domain:perplexity.ai", "domain:grok.com", "domain:x.ai", "domain:deepseek.com",
	},
	"STREAMING": {
		"domain:youtube.com", "domain:googlevideo.com", "domain:ytimg.com", "domain:youtu.be", "domain:ggpht.com",
		"domain:netflix.com", "domain:nflxvideo.net", "domain:nflximg.net", "domain:nflxso.net",
		"domain:twitch.tv", "domain:ttvnw.net", "domain:jtvnw.net",
		"domain:spotify.com", "domain:scdn.co", "domain:spotifycdn.com", "domain:soundcloud.com",
	},
	"MESSENGERS": {
		"domain:telegram.org", "domain:t.me", "domain:tdesktop.com", "domain:telegra.ph", "domain:telesco.pe",
		"domain:discord.com", "domain:discordapp.com", "domain:discordapp.net", "domain:discord.gg", "domain:discord.media",
		"domain:whatsapp.com", "domain:whatsapp.net", "domain:signal.org", "domain:viber.com",
	},
	"MESSAGING": {
		"domain:telegram.org", "domain:t.me", "domain:tdesktop.com", "domain:telegra.ph", "domain:telesco.pe",
		"domain:discord.com", "domain:discordapp.com", "domain:discordapp.net", "domain:discord.gg", "domain:discord.media",
		"domain:whatsapp.com", "domain:whatsapp.net", "domain:signal.org", "domain:viber.com",
	},
	"TORRENT": {
		"domain:rutracker.org", "domain:nnmclub.to", "domain:rutor.info", "domain:nyaa.si", "domain:opentrackr.org",
	},
	"SOCIAL": {
		"domain:instagram.com", "domain:cdninstagram.com", "domain:facebook.com", "domain:fbcdn.net",
		"domain:x.com", "domain:twitter.com", "domain:twimg.com", "domain:t.co",
		"domain:tiktok.com", "domain:tiktokcdn.com", "domain:reddit.com", "domain:redd.it", "domain:linkedin.com",
	},
	"GAMING": {
		"domain:steampowered.com", "domain:steamcommunity.com", "domain:steamstatic.com",
		"domain:epicgames.com", "domain:unrealengine.com", "domain:roblox.com", "domain:rbxcdn.com",
		"domain:riotgames.com", "domain:battle.net", "domain:blizzard.com", "domain:ea.com",
		"domain:playstation.com", "domain:playstation.net", "domain:xboxlive.com",
	},
	"DEV": {
		"domain:github.com", "domain:githubusercontent.com", "domain:githubassets.com",
		"domain:gitlab.com", "domain:docker.com", "domain:docker.io",
		"domain:npmjs.org", "domain:npmjs.com", "domain:pypi.org", "domain:pythonhosted.org",
		"domain:crates.io", "domain:rust-lang.org", "domain:golang.org", "domain:pkg.go.dev", "domain:huggingface.co",
	},
	"YOUTUBE": {
		"domain:youtube.com", "domain:googlevideo.com", "domain:ytimg.com", "domain:youtu.be",
		"domain:ggpht.com", "domain:youtubei.googleapis.com", "domain:yt3.ggpht.com",
	},
	"OPENAI": {
		"domain:chatgpt.com", "domain:openai.com", "domain:oaistatic.com", "domain:oaiusercontent.com",
	},
	"ANTHROPIC": {
		"domain:claude.ai", "domain:anthropic.com",
	},
	"DISCORD": {
		"domain:discord.com", "domain:discordapp.com", "domain:discordapp.net", "domain:discord.gg", "domain:discord.media",
	},
	"TELEGRAM": {
		"domain:telegram.org", "domain:t.me", "domain:tdesktop.com", "domain:telegra.ph", "domain:telesco.pe",
	},
	"META": {
		"domain:instagram.com", "domain:cdninstagram.com", "domain:facebook.com", "domain:fbcdn.net", "domain:whatsapp.com", "domain:whatsapp.net",
	},
	"INSTAGRAM": {
		"domain:instagram.com", "domain:cdninstagram.com",
	},
	"GOOGLE": {
		"domain:google.com", "domain:googleapis.com", "domain:gstatic.com", "domain:googleusercontent.com",
	},
	"TWITTER": {
		"domain:x.com", "domain:twitter.com", "domain:twimg.com", "domain:t.co",
	},
	"NETFLIX": {
		"domain:netflix.com", "domain:nflxvideo.net", "domain:nflximg.net", "domain:nflxso.net",
	},
	"TWITCH": {
		"domain:twitch.tv", "domain:ttvnw.net", "domain:jtvnw.net",
	},
	"SPOTIFY": {
		"domain:spotify.com", "domain:scdn.co", "domain:spotifycdn.com",
	},
	"GITHUB": {
		"domain:github.com", "domain:githubusercontent.com", "domain:githubassets.com",
	},
}

var seedIPs = map[string][]string{
	"PRIVATE": {
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
		"100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128",
	},
	"TELEGRAM": {
		"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
		"91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "185.76.151.0/24",
	},
	"RU": {
		"77.88.0.0/18", "87.250.224.0/19", "93.158.128.0/18", "213.180.192.0/19",
		"185.32.248.0/22", "194.54.14.0/23", "213.59.254.0/24",
	},
	"IR": {
		"2.144.0.0/14", "5.52.0.0/16", "37.32.0.0/19", "185.143.232.0/22",
	},
	"REFILTER": {
		"104.16.0.0/13",
	},
}

// EffectiveListsDir switches default lists storage to tmpfs (/var/run/keqwrt/lists) on routers with <4 MB free flash.
func EffectiveListsDir(dir string) string {
	if dir == "" {
		dir = DefaultListsDir
	}
	if ext.Default != nil && (ext.Default.Ready() || ActivateRuntimeHook != nil || BuildRuntimeHookConfig != nil) {
		return dir
	}
	if dir == DefaultListsDir && hasLowFlashSpace(dir) {
		ramDir := filepath.Join(DefaultRunDir, "lists")
		_ = os.MkdirAll(ramDir, 0755)
		srcGeo := filepath.Join(dir, "geosite.dat")
		dstGeo := filepath.Join(ramDir, "geosite.dat")
		if _, err := os.Stat(dstGeo); os.IsNotExist(err) {
			if b, err := os.ReadFile(srcGeo); err == nil && len(b) > 0 {
				_ = os.WriteFile(dstGeo, b, 0644)
			}
		}
		return ramDir
	}
	return dir
}

// EnsureListsDir guarantees micro .dat files exist on disk before compiling config.pb when no in-memory provider is active.
func EnsureListsDir(dir string) error {
	if ensureRoutingEngineOpen() {
		return nil
	}
	dir = EffectiveListsDir(dir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	os.Setenv("xray.location.asset", dir)

	sitePath := filepath.Join(dir, "geosite.dat")
	if _, err := os.Stat(sitePath); os.IsNotExist(err) {
		if err := writeGeoSiteMap(sitePath, seedSites); err != nil {
			return err
		}
	}
	ipPath := filepath.Join(dir, "geoip.dat")
	if _, err := os.Stat(ipPath); os.IsNotExist(err) {
		if err := writeGeoIPMap(ipPath, seedIPs); err != nil {
			return err
		}
	}
	for _, entry := range []struct {
		file string
		code string
	}{
		{"refilter.dat", "REFILTER"},
		{"ru.dat", "RU"},
		{"ads.dat", "ADS"},
	} {
		p := filepath.Join(dir, entry.file)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := writeGeoSiteMap(p, map[string][]string{entry.code: seedSites[entry.code]}); err != nil {
				return err
			}
		}
	}
	for _, entry := range []struct {
		file string
		code string
	}{
		{"refilter-ip.dat", "REFILTER"},
		{"ru-ip.dat", "RU"},
	} {
		p := filepath.Join(dir, entry.file)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := writeGeoIPMap(p, map[string][]string{entry.code: seedIPs[entry.code]}); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureActiveAssetDir() string {
	dir := os.Getenv("xray.location.asset")
	if dir != "" {
		if _, err := os.Stat(filepath.Join(dir, "geosite.dat")); err == nil {
			return dir
		}
	}
	fallback := filepath.Join(os.TempDir(), "keqwrt-lists")
	_ = EnsureListsDir(fallback)
	return fallback
}

// UpdateMicroLists fetches only the enabled compact rule lists instead of 25 MB full .dat files.
func UpdateMicroLists(dir string, st *State) error {
	if ensureRoutingEngineOpen() {
		return nil
	}
	dir = EffectiveListsDir(dir)
	if err := EnsureListsDir(dir); err != nil {
		return err
	}
	var firstErr error
	if st == nil || st.PresetOn("refilter") {
		if err := refreshPlainList(RefilterDomainsURL, filepath.Join(dir, "refilter.dat"), "REFILTER", 50, func(sc *bufio.Scanner, add func(proto.Message) error) error {
			return scanPlainDomains(sc, false, add)
		}); err != nil {
			firstErr = fmt.Errorf("Re-filter domains: %w", err)
		}
		if err := refreshPlainList(RefilterIPsURL, filepath.Join(dir, "refilter-ip.dat"), "REFILTER", 10, scanPlainCIDRs); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("Re-filter IP: %w", err)
		}
	}
	if st == nil || st.PresetOn("ru") {
		if err := refreshPlainList(RuIPsURL, filepath.Join(dir, "ru-ip.dat"), "RU", 50, scanPlainCIDRs); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("RU IP: %w", err)
		}
	}
	if st != nil && st.PresetOn("ads") {
		if err := refreshAdsList(dir); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("Ads list: %w", err)
		}
	}
	return firstErr
}

func refreshAdsList(dir string) error {
	if err := EnsureListsDir(dir); err != nil {
		return err
	}
	return refreshPlainList(AdsDomainsURL, filepath.Join(dir, "ads.dat"), "ADS", 50, func(sc *bufio.Scanner, add func(proto.Message) error) error {
		return scanPlainDomains(sc, true, add)
	})
}

// EnsureGeoSiteCode fetches a single community geosite category on-demand if missing from geosite.dat.
func EnsureGeoSiteCode(dir, code string) bool {
	if ensureRoutingEngineOpen() {
		clean := strings.TrimSpace(code)
		if len(clean) >= len("geosite:") && strings.EqualFold(clean[:len("geosite:")], "geosite:") {
			clean = strings.TrimSpace(clean[len("geosite:"):])
		}
		if clean == "" {
			return false
		}
		_, err := geodata.ParseDomainRule("geosite:"+clean, geodata.Domain_Domain)
		return err == nil
	}
	if strings.TrimSpace(dir) == "" {
		dir = ensureActiveAssetDir()
	} else {
		dir = EffectiveListsDir(dir)
		_ = EnsureListsDir(dir)
	}
	upper := strings.ToUpper(strings.TrimSpace(strings.Split(code, "@")[0]))
	upper = strings.TrimPrefix(upper, "GEOSITE:")
	if upper == "" {
		return false
	}
	if _, err := geodata.ParseDomainRule("geosite:"+upper, geodata.Domain_Domain); err == nil {
		return true
	}
	b, _, err := fetchURLWithFallback(CommunitySiteBase+strings.ToLower(upper), 8*time.Second, nil)
	if err != nil {
		return false
	}
	rules := parseCommunityDataFile(b, 0)
	if len(rules) == 0 {
		return false
	}
	if err := mergeGeoSiteCode(filepath.Join(dir, "geosite.dat"), upper, rules); err != nil {
		return false
	}
	_, err = geodata.ParseDomainRule("geosite:"+upper, geodata.Domain_Domain)
	return err == nil
}

func mergeGeoSiteCode(path, code string, rules []string) error {
	merged := map[string][]string{}
	for k, v := range seedSites {
		merged[k] = v
	}
	if b, err := os.ReadFile(path); err == nil {
		var current geodata.GeoSiteList
		if err := proto.Unmarshal(b, &current); err != nil {
			return err
		}
		for _, entry := range current.Entry {
			if entry == nil {
				continue
			}
			var existing []string
			for _, d := range entry.Domain {
				if d == nil {
					continue
				}
				switch d.Type {
				case geodata.Domain_Regex:
					existing = append(existing, "regexp:"+d.Value)
				case geodata.Domain_Full:
					existing = append(existing, "full:"+d.Value)
				case geodata.Domain_Substr:
					existing = append(existing, "keyword:"+d.Value)
				default:
					existing = append(existing, "domain:"+d.Value)
				}
			}
			if len(existing) > 0 {
				merged[strings.ToUpper(entry.Code)] = existing
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	merged[code] = rules
	return writeGeoSiteMap(path, merged)
}

func parseCommunityDataFile(b []byte, depth int) []string {
	if depth > 3 {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		tok := fields[0]
		if strings.HasPrefix(tok, "include:") {
			inc := strings.TrimPrefix(tok, "include:")
			if ib, _, err := fetchURLWithFallback(CommunitySiteBase+inc, 6*time.Second, nil); err == nil {
				out = append(out, parseCommunityDataFile(ib, depth+1)...)
			}
			continue
		}
		switch {
		case strings.HasPrefix(tok, "full:"), strings.HasPrefix(tok, "domain:"),
			strings.HasPrefix(tok, "regexp:"), strings.HasPrefix(tok, "keyword:"):
			out = append(out, tok)
		default:
			out = append(out, "domain:"+tok)
		}
	}
	return out
}

// GeoSiteList and GeoIPList share the same outer entry, code and item field numbers.
func refreshPlainList(rawURL, path, code string, minimum int, scan func(*bufio.Scanner, func(proto.Message) error) error) error {
	var entry []byte
	count := 0
	_, err := readURLWithFallback(rawURL, 20*time.Second, nil, func(r io.Reader) error {
		entry = protowire.AppendTag(entry[:0], 1, protowire.BytesType)
		entry = protowire.AppendString(entry, code)
		count = 0
		sc := bufio.NewScanner(r)
		if err := scan(sc, func(item proto.Message) error {
			count++
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendVarint(entry, uint64(proto.Size(item)))
			var err error
			entry, err = proto.MarshalOptions{}.MarshalAppend(entry, item)
			return err
		}); err != nil {
			return err
		}
		return sc.Err()
	})
	if err != nil {
		return err
	}
	if count <= minimum {
		return fmt.Errorf("%s: получено %d записей, нужно больше %d; сохранён прежний список", code, count, minimum)
	}
	outer := protowire.AppendTag(nil, 1, protowire.BytesType)
	outer = protowire.AppendVarint(outer, uint64(len(entry)))
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0644); err == nil {
		_, err = f.Write(outer)
	}
	if err == nil {
		_, err = f.Write(entry)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func scanPlainDomains(sc *bufio.Scanner, hostsFormat bool, add func(proto.Message) error) error {
	seen := map[string]struct{}{}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if hostsFormat {
			f := strings.Fields(line)
			if len(f) < 2 || (f[0] != "0.0.0.0" && f[0] != "127.0.0.1") {
				continue
			}
			line = f[1]
		}
		line = strings.TrimPrefix(strings.ToLower(line), ".")
		if line == "" || line == "localhost" || line == "0.0.0.0" {
			continue
		}
		key := line
		if name, ok := strings.CutPrefix(line, "domain:"); ok && !strings.Contains(name, ":") {
			key = name
		}
		if _, ok := seen[key]; !ok {
			if dom := stringToGeoDomain(line); dom != nil {
				seen[key] = struct{}{}
				if err := add(dom); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func scanPlainCIDRs(sc *bufio.Scanner, add func(proto.Message) error) error {
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(line)
		if err != nil {
			addr, err := netip.ParseAddr(line)
			if err != nil || addr.Zone() != "" {
				continue
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		pfx = pfx.Masked()
		if err := add(&geodata.CIDR{Ip: pfx.Addr().AsSlice(), Prefix: uint32(pfx.Bits())}); err != nil {
			return err
		}
	}
	return nil
}

func writeGeoSiteMap(path string, entries map[string][]string) error {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, strings.ToUpper(k))
	}
	sort.Strings(keys)

	list := &geodata.GeoSiteList{}
	for _, code := range keys {
		rawRules := entries[code]
		if rawRules == nil {
			for origK, v := range entries {
				if strings.EqualFold(origK, code) {
					rawRules = v
					break
				}
			}
		}
		gs := &geodata.GeoSite{Code: code}
		for _, r := range rawRules {
			d := stringToGeoDomain(r)
			if d != nil {
				gs.Domain = append(gs.Domain, d)
			}
		}
		if len(gs.Domain) > 0 {
			list.Entry = append(list.Entry, gs)
		}
	}
	data, err := proto.Marshal(list)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0644)
}

func stringToGeoDomain(r string) *geodata.Domain {
	r = strings.TrimSpace(r)
	if r == "" {
		return nil
	}
	switch {
	case strings.HasPrefix(r, "regexp:"):
		return &geodata.Domain{Type: geodata.Domain_Regex, Value: r[7:]}
	case strings.HasPrefix(r, "full:"):
		return &geodata.Domain{Type: geodata.Domain_Full, Value: strings.ToLower(r[5:])}
	case strings.HasPrefix(r, "keyword:"):
		return &geodata.Domain{Type: geodata.Domain_Substr, Value: strings.ToLower(r[8:])}
	case strings.HasPrefix(r, "domain:"):
		return &geodata.Domain{Type: geodata.Domain_Domain, Value: strings.ToLower(r[7:])}
	default:
		return &geodata.Domain{Type: geodata.Domain_Domain, Value: strings.ToLower(strings.TrimPrefix(r, "."))}
	}
}

func writeGeoIPMap(path string, entries map[string][]string) error {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, strings.ToUpper(k))
	}
	sort.Strings(keys)

	list := &geodata.GeoIPList{}
	for _, code := range keys {
		rawCIDRs := entries[code]
		if rawCIDRs == nil {
			for origK, v := range entries {
				if strings.EqualFold(origK, code) {
					rawCIDRs = v
					break
				}
			}
		}
		gi := &geodata.GeoIP{Code: code}
		for _, c := range rawCIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				continue
			}
			addr := pfx.Masked().Addr()
			gi.Cidr = append(gi.Cidr, &geodata.CIDR{
				Ip:     addr.AsSlice(),
				Prefix: uint32(pfx.Bits()),
			})
		}
		if len(gi.Cidr) > 0 {
			list.Entry = append(list.Entry, gi)
		}
	}
	data, err := proto.Marshal(list)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0644)
}

func PresetTokens(presetID string) []string {
	geoHook := hasRoutingEngineCapability()
	switch strings.ToLower(strings.TrimSpace(presetID)) {
	case "ads":
		if geoHook {
			return []string{"geosite:ads"}
		}
		return []string{"ext:ads.dat:ADS"}
	case "ru":
		if geoHook {
			return []string{"geosite:ru-direct", "geoip:ru"}
		}
		return []string{"ext:ru.dat:RU", "ext-ip:ru-ip.dat:RU"}
	case "refilter":
		if geoHook {
			return []string{"geosite:refilter", "geoip:refilter"}
		}
		return []string{"ext:refilter.dat:REFILTER", "ext-ip:refilter-ip.dat:REFILTER"}
	case "ir":
		if geoHook {
			return []string{"geosite:ir", "geoip:ir", "geoip:arvancloud", "geoip:derakcloud", "geoip:iranserver", "geoip:parspack"}
		}
		return []string{"geosite:ir", "geoip:ir"}
	case "whitelist":
		return []string{"geosite:ru-whitelist"}
	case "geoblock":
		return []string{"geosite:ru-geoblock"}
	default:
		return nil
	}
}

func PresetDefaultTitle(presetID string) string {
	switch strings.ToLower(strings.TrimSpace(presetID)) {
	case "ads":
		return "Реклама и трекеры"
	case "ru":
		return "Российские сайты"
	case "refilter":
		return "Заблокировано в РФ (Re-filter)"
	case "ir":
		return "Иранские сайты"
	case "whitelist":
		return "Белые списки РФ"
	case "geoblock":
		return "Геоблок РФ"
	default:
		return presetID
	}
}

// ClassifyRouteToken splits a user token into domain expression, IP expression, or protocol condition for Xray config compilation.
func ClassifyRouteToken(raw string) (domExpr, ipExpr, protoName string, err error) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return "", "", "", nil
	}
	geoHook := ensureRoutingEngineOpen()

	low := strings.ToLower(strings.TrimLeft(tok, "!"))
	hasBang := strings.HasPrefix(tok, "!")
	withBang := func(expr string) string {
		if hasBang {
			return "!" + expr
		}
		return expr
	}

	switch {
	case low == "cat:torrent" || low == "category:torrent":
		if geoHook {
			return "geosite:torrent", "", "bittorrent", nil
		}
		return "", "", "bittorrent", nil
	case strings.HasPrefix(low, "protocol:"):
		p := strings.TrimSpace(low[len("protocol:"):])
		if p == "bittorrent" || p == "tls" || p == "http" || p == "quic" {
			return "", "", p, nil
		}
		return "", "", "", fmt.Errorf("неизвестный протокол %s", tok)
	case low == "cat:ai" || low == "category:ai":
		return "geosite:ai", "", "", nil
	case low == "cat:streaming" || low == "category:streaming":
		return "geosite:streaming", "", "", nil
	case low == "cat:messengers" || low == "category:messengers":
		if geoHook {
			return "geosite:messaging", "geoip:telegram,geoip:discord,geoip:whatsapp", "", nil
		}
		return "geosite:messengers", "geoip:telegram", "", nil
	case low == "cat:social" || low == "category:social":
		return "geosite:social", "", "", nil
	case low == "cat:gaming" || low == "category:gaming":
		if geoHook {
			return "geosite:gaming", "geoip:steam,geoip:epic,geoip:riot,geoip:roblox,geoip:blizzard,geoip:ea,geoip:ubisoft,geoip:playstation,geoip:xbox", "", nil
		}
		return "geosite:gaming", "", "", nil
	case low == "cat:ru-banks" || low == "category:ru-banks":
		if geoHook {
			return "geosite:banks", "", "", nil
		}
		return "geosite:ru-banks", "", "", nil
	case low == "cat:ru-gov" || low == "category:ru-gov":
		if geoHook {
			return "geosite:gosuslugi", "", "", nil
		}
		return "geosite:category-gov-ru", "", "", nil
	case low == "cat:dev" || low == "category:dev":
		return "geosite:dev", "", "", nil
	case low == "cat:ads" || low == "category:ads":
		if geoHook {
			return "geosite:ads", "", "", nil
		}
		return "ext:ads.dat:ADS", "", "", nil
	case low == "site:ru":
		if geoHook {
			return "geosite:ru-direct", "", "", nil
		}
		return "ext:ru.dat:RU", "", "", nil
	case low == "censored:ru":
		if geoHook {
			return "geosite:refilter", "", "", nil
		}
		return "ext:refilter.dat:REFILTER", "", "", nil
	case low == "country:ru":
		if geoHook {
			return "geosite:ru-direct", withBang("geoip:ru"), "", nil
		}
		return "ext:ru.dat:RU", withBang("ext-ip:ru-ip.dat:RU"), "", nil
	case low == "country:ir":
		return "geosite:ir", withBang("geoip:ir"), "", nil
	case low == "ip:ru" || low == "geoip:ru":
		if geoHook {
			return "", withBang("geoip:ru"), "", nil
		}
		return "", withBang("ext-ip:ru-ip.dat:RU"), "", nil
	case low == "ip:refilter" || low == "geoip:refilter":
		if geoHook {
			return "", withBang("geoip:refilter"), "", nil
		}
		return "", withBang("ext-ip:refilter-ip.dat:REFILTER"), "", nil
	case strings.HasPrefix(low, "ip:"):
		if !geoHook {
			_ = ensureActiveAssetDir()
		}
		mapped := withBang("geoip:" + strings.TrimSpace(low[len("ip:"):]))
		if _, perr := geodata.ParseIPRules([]string{mapped}); perr != nil {
			return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
		}
		return "", mapped, "", nil
	case strings.HasPrefix(low, "geoip:") || strings.HasPrefix(low, "ext-ip:"):
		if !geoHook {
			_ = ensureActiveAssetDir()
		}
		if _, perr := geodata.ParseIPRules([]string{tok}); perr != nil {
			return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
		}
		return "", tok, "", nil
	}

	if isIPRuleSyntax(tok) {
		if !geoHook {
			_ = ensureActiveAssetDir()
		}
		if _, perr := geodata.ParseIPRules([]string{tok}); perr != nil {
			return "", "", "", fmt.Errorf("некорректная подсеть %s", tok)
		}
		return "", tok, "", nil
	}

	switch {
	case strings.HasPrefix(low, "cat:"), strings.HasPrefix(low, "category:"),
		strings.HasPrefix(low, "site:"), strings.HasPrefix(low, "censored:"), strings.HasPrefix(low, "country:"):
		return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
	case strings.HasPrefix(low, "geosite:"):
		var assetDir string
		if !geoHook {
			assetDir = ensureActiveAssetDir()
		}
		code := strings.TrimSpace(tok[len("geosite:"):])
		if !EnsureGeoSiteCode(assetDir, code) {
			return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
		}
		if _, derr := geodata.ParseDomainRule(tok, geodata.Domain_Domain); derr != nil {
			return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
		}
		return tok, "", "", nil
	case strings.HasPrefix(low, "ext:"), strings.HasPrefix(low, "ext-domain:"), strings.HasPrefix(low, "ext-site:"):
		if !geoHook {
			_ = ensureActiveAssetDir()
		}
		if _, derr := geodata.ParseDomainRule(tok, geodata.Domain_Domain); derr != nil {
			return "", "", "", fmt.Errorf("неизвестная категория %s", tok)
		}
		return tok, "", "", nil
	case strings.HasPrefix(low, "full:"), strings.HasPrefix(low, "domain:"),
		strings.HasPrefix(low, "keyword:"), strings.HasPrefix(low, "regexp:"), strings.HasPrefix(low, "dotless:"):
		if _, derr := geodata.ParseDomainRule(tok, geodata.Domain_Domain); derr != nil {
			return "", "", "", fmt.Errorf("некорректное правило %s", tok)
		}
		return tok, "", "", nil
	default:
		clean := strings.TrimPrefix(strings.ToLower(tok), ".")
		if strings.HasPrefix(clean, "*.") {
			clean = clean[2:]
		}
		clean = strings.TrimSuffix(clean, ".")
		if !isPlausibleDomain(clean) {
			return "", "", "", fmt.Errorf("некорректный домен %s", tok)
		}
		expr := "domain:" + clean
		if _, derr := geodata.ParseDomainRule(expr, geodata.Domain_Domain); derr != nil {
			return "", "", "", fmt.Errorf("некорректный домен %s", tok)
		}
		return expr, "", "", nil
	}
}

func isPlausibleDomain(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t\r\n/\\:@?#") {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' {
			continue
		}
		if ch >= 0x80 {
			continue
		}
		return false
	}
	return s[0] != '-' && s[len(s)-1] != '-' && !strings.Contains(s, "..")
}

// CheckDomainMatch returns the first active global route matching a domain/IP query.
func CheckDomainMatch(st *State, listsDir, query string) (matchedRule, verdict string) {
	if st == nil {
		return "", ""
	}
	st.normalize()
	return checkDomainMatchInternal(st, listsDir, query, false)
}

func checkDomainMatch(st *State, listsDir, query string) (matchedRule, verdict string) {
	return checkDomainMatchInternal(st, listsDir, query, false)
}

func checkDomainMatchReadOnly(st *State, listsDir, query string) (matchedRule, verdict string) {
	return checkDomainMatchInternal(st, listsDir, query, true)
}

func checkDomainMatchInternal(st *State, listsDir, query string, readOnly bool) (matchedRule, verdict string) {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" || st == nil {
		return "", ""
	}
	if !readOnly {
		ConfigureRoutingEngine(st)
		if !ensureRoutingEngineOpen() {
			listsDir = EffectiveListsDir(listsDir)
			_ = EnsureListsDir(listsDir)
			os.Setenv("xray.location.asset", listsDir)
		}
	}

	isIP := false
	var parsedIP xnet.IP
	if addr, err := netip.ParseAddr(query); err == nil {
		isIP = true
		parsedIP = xnet.IP(addr.AsSlice())
	}

	for _, rt := range st.Routes {
		if !rt.On || rt.IsScoped() {
			continue
		}
		if rt.AllTraffic {
			if strings.TrimSpace(rt.Ports) == "" && rt.Network == "" {
				return rt.DisplayTitle(), st.RouteVerdictLabel(rt)
			}
			continue
		}
		tokens := rt.EffectiveTokens()
		if len(tokens) == 0 {
			continue
		}
		matched := false
		for _, tok := range tokens {
			domExpr, ipExpr, _, err := ClassifyRouteToken(tok)
			if err != nil {
				continue
			}
			if !isIP && domExpr != "" && matchDomainExpr(domExpr, query, false) {
				matched = true
				break
			}
			if isIP && ipExpr != "" && matchIPExpr(ipExpr, parsedIP) {
				matched = true
				break
			}
		}
		if matched {
			return rt.DisplayTitle(), st.RouteVerdictLabel(rt)
		}
	}
	return "", ""
}

// InspectMatchingLists checks which micro-lists match a connection's domain and IP for details modal.
func InspectMatchingLists(listsDir, domain, dstIP string) string {
	geoHook := ext.Default != nil && ext.Default.Ready()
	if !geoHook && !hookOwnedByDaemon.Load() {
		geoHook = ensureRoutingEngineOpen()
		if !geoHook {
			listsDir = EffectiveListsDir(listsDir)
			_ = EnsureListsDir(listsDir)
			os.Setenv("xray.location.asset", listsDir)
		}
	}

	var hits []string
	d := strings.ToLower(strings.TrimSpace(domain))
	if d != "" {
		refExpr, ruExpr, adsExpr := "ext:refilter.dat:REFILTER", "ext:ru.dat:RU", "ext:ads.dat:ADS"
		if geoHook {
			refExpr, ruExpr, adsExpr = "geosite:refilter", "geosite:ru-direct", "geosite:ads"
		}
		for _, chk := range []struct{ expr, label string }{
			{refExpr, "refilter"},
			{ruExpr, "ru"},
			{adsExpr, "ads"},
			{"geosite:youtube", "geosite:youtube"},
			{"geosite:ai", "geosite:ai"},
			{"geosite:discord", "geosite:discord"},
			{"geosite:telegram", "geosite:telegram"},
			{"geosite:meta", "geosite:meta"},
			{"geosite:google", "geosite:google"},
		} {
			if matchDomainExpr(chk.expr, d, false) {
				hits = append(hits, chk.label)
			}
		}
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(dstIP)); err == nil {
		ip := xnet.IP(addr.AsSlice())
		ruIPExpr := "ext:ru-ip.dat:RU"
		if geoHook {
			ruIPExpr = "geoip:ru"
		}
		ipChecks := []struct{ expr, label string }{
			{ruIPExpr, "geoip:ru"},
			{"geoip:telegram", "geoip:telegram"},
		}
		if geoHook {
			ipChecks = append(ipChecks,
				struct{ expr, label string }{"geoip:aws", "geoip:aws"},
				struct{ expr, label string }{"geoip:cloudflare", "geoip:cloudflare"},
				struct{ expr, label string }{"geoip:discord", "geoip:discord"},
				struct{ expr, label string }{"geoip:whatsapp", "geoip:whatsapp"},
				struct{ expr, label string }{"geoip:steam", "geoip:steam"},
			)
		}
		for _, chk := range ipChecks {
			if matchIPExpr(chk.expr, ip) {
				hits = append(hits, chk.label)
			}
		}
	}
	if len(hits) == 0 {
		return "нет в базе"
	}
	return strings.Join(hits, ", ")
}

var (
	matcherCacheMu sync.RWMutex
	domMatcherMap  = map[string]geodata.DomainMatcher{}
	ipMatcherMap   = map[string]geodata.IPMatcher{}
)

func exprAssetStamp(expr string) (string, uint64, bool) {
	if ext.Default != nil && ext.Default.Ready() {
		g := hookCacheGen.Load()
		return fmt.Sprintf("mem:%d", g), g, true
	}
	dir := os.Getenv("xray.location.asset")
	var fname string
	switch {
	case strings.HasPrefix(expr, "ext:") || strings.HasPrefix(expr, "ext-ip:"):
		rest := expr[strings.IndexByte(expr, ':')+1:]
		if idx := strings.IndexByte(rest, ':'); idx > 0 {
			fname = rest[:idx]
		}
	case strings.HasPrefix(expr, "geosite:"):
		fname = "geosite.dat"
	case strings.HasPrefix(expr, "geoip:"):
		fname = "geoip.dat"
	}
	if fname == "" || dir == "" {
		return dir, 0, false
	}
	info, err := os.Stat(filepath.Join(dir, fname))
	if err != nil {
		return dir + "|missing", 0, false
	}
	return fmt.Sprintf("%s|%d_%d", dir, info.ModTime().UnixNano(), info.Size()), 0, false
}

func matchDomainExpr(expr, domain string, isIP bool) bool {
	if isIP || domain == "" {
		return false
	}
	stamp, genBefore, isMem := exprAssetStamp(expr)
	key := expr + "|" + stamp
	matcherCacheMu.RLock()
	cached := domMatcherMap[key]
	matcherCacheMu.RUnlock()
	if cached != nil {
		return cached.MatchAny(domain)
	}

	dr, err := geodata.ParseDomainRule(expr, geodata.Domain_Domain)
	if err != nil {
		return false
	}
	m, err := geodata.DomainReg.BuildDomainMatcher([]*geodata.DomainRule{dr})
	if err != nil {
		return false
	}
	matcherCacheMu.Lock()
	if !isMem || (ext.Default != nil && ext.Default.Ready() && hookCacheGen.Load() == genBefore) {
		if len(domMatcherMap) >= 64 {
			domMatcherMap = map[string]geodata.DomainMatcher{}
		}
		domMatcherMap[key] = m
	}
	matcherCacheMu.Unlock()
	return m.MatchAny(domain)
}

func splitIPExprs(expr string) []string {
	if !strings.Contains(expr, ",") {
		s := strings.TrimSpace(expr)
		if s == "" {
			return nil
		}
		return []string{s}
	}
	parts := strings.Split(expr, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func matchIPExpr(expr string, ip xnet.IP) bool {
	stamp, genBefore, isMem := exprAssetStamp(expr)
	key := expr + "|" + stamp
	matcherCacheMu.RLock()
	cached := ipMatcherMap[key]
	matcherCacheMu.RUnlock()
	if cached != nil {
		return cached.Match(ip)
	}

	ir, err := geodata.ParseIPRules(splitIPExprs(expr))
	if err != nil || len(ir) == 0 {
		return false
	}
	m, err := geodata.IPReg.BuildIPMatcher(ir)
	if err != nil {
		return false
	}
	matcherCacheMu.Lock()
	if !isMem || (ext.Default != nil && ext.Default.Ready() && hookCacheGen.Load() == genBefore) {
		if len(ipMatcherMap) >= 64 {
			ipMatcherMap = map[string]geodata.IPMatcher{}
		}
		ipMatcherMap[key] = m
	}
	matcherCacheMu.Unlock()
	return m.Match(ip)
}

func isIPRuleSyntax(s string) bool {
	s = strings.TrimPrefix(s, "!")
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "geoip:") || strings.HasPrefix(low, "ext-ip:") || strings.HasPrefix(low, "ip:") {
		return true
	}
	if strings.HasPrefix(low, "ext:") {
		if file, _, ok := strings.Cut(low[len("ext:"):], ":"); ok {
			if file == "geoip.dat" || strings.HasSuffix(file, "-ip.dat") || strings.HasSuffix(file, "_ip.dat") {
				return true
			}
		}
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return false
}
