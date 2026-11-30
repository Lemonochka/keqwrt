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
	"time"

	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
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
	"REFILTER": {
		"104.16.0.0/13",
	},
}

// EffectiveListsDir switches default lists storage to tmpfs (/var/run/keqwrt/lists) on routers with <4 MB free flash.
func EffectiveListsDir(dir string) string {
	if dir == "" {
		dir = DefaultListsDir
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

// EnsureListsDir guarantees micro .dat files exist on disk before compiling config.pb.
func EnsureListsDir(dir string) error {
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

// UpdateMicroLists fetches only the enabled compact rule lists instead of 25 MB full .dat files.
func UpdateMicroLists(dir string, st *State) error {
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
		_ = refreshPlainList(RefilterIPsURL, filepath.Join(dir, "refilter-ip.dat"), "REFILTER", 10, scanPlainCIDRs)
	}
	if st == nil || st.PresetOn("ru") {
		_ = refreshPlainList(RuIPsURL, filepath.Join(dir, "ru-ip.dat"), "RU", 50, scanPlainCIDRs)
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
	dir = EffectiveListsDir(dir)
	os.Setenv("xray.location.asset", dir)
	upper := strings.ToUpper(strings.TrimSpace(strings.Split(code, "@")[0]))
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
	if err != nil || count <= minimum {
		return err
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// CheckDomainMatch returns the first user rule or preset matching a domain/IP query.
func CheckDomainMatch(st *State, listsDir, query string) (matchedRule, verdict string) {
	st.normalize()
	return checkDomainMatch(st, listsDir, query)
}

func checkDomainMatch(st *State, listsDir, query string) (matchedRule, verdict string) {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return "", ""
	}
	listsDir = EffectiveListsDir(listsDir)
	_ = EnsureListsDir(listsDir)
	os.Setenv("xray.location.asset", listsDir)

	isIP := false
	var parsedIP xnet.IP
	if addr, err := netip.ParseAddr(query); err == nil {
		isIP = true
		parsedIP = xnet.IP(addr.AsSlice())
	}

	for _, rt := range st.Routes {
		if !rt.On {
			continue
		}
		if rt.Kind == "preset" {
			switch rt.PresetID {
			case "ads":
				if matchDomainExpr("ext:ads.dat:ADS", query, isIP) {
					return "Реклама и трекеры", "block"
				}
			case "ru":
				if matchDomainExpr("ext:ru.dat:RU", query, isIP) || (isIP && matchIPExpr("ext:ru-ip.dat:RU", parsedIP)) {
					return "Российские сайты", "direct"
				}
			case "refilter":
				if matchDomainExpr("ext:refilter.dat:REFILTER", query, isIP) || (isIP && matchIPExpr("ext:refilter-ip.dat:REFILTER", parsedIP)) {
					return "Заблокировано в РФ (Re-filter)", "proxy"
				}
			}
			continue
		}
		for _, part := range splitRouteTargets(rt.Target) {
			if matchSingleTarget(part, query, isIP, parsedIP, listsDir) {
				return rt.Target, rt.Out
			}
		}
	}
	return "", ""
}

// InspectMatchingLists checks which micro-lists match a connection's domain and IP for details modal.
func InspectMatchingLists(listsDir, domain, dstIP string) string {
	listsDir = EffectiveListsDir(listsDir)
	_ = EnsureListsDir(listsDir)
	os.Setenv("xray.location.asset", listsDir)

	var hits []string
	d := strings.ToLower(strings.TrimSpace(domain))
	if d != "" {
		for _, chk := range []struct{ expr, label string }{
			{"ext:refilter.dat:REFILTER", "refilter"},
			{"ext:ru.dat:RU", "ru"},
			{"ext:ads.dat:ADS", "ads"},
			{"geosite:youtube", "geosite:youtube"},
			{"geosite:openai", "geosite:openai"},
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
		for _, chk := range []struct{ expr, label string }{
			{"ext:ru-ip.dat:RU", "geoip:ru"},
			{"geoip:telegram", "geoip:telegram"},
		} {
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

func matchSingleTarget(target, query string, isIP bool, ip xnet.IP, listsDir string) bool {
	target = strings.TrimSpace(target)
	if isIPRuleSyntax(target) {
		if !isIP {
			return false
		}
		return matchIPExpr(target, ip)
	}
	if isIP {
		return false
	}
	if strings.HasPrefix(target, "geosite:") {
		EnsureGeoSiteCode(listsDir, strings.TrimPrefix(target, "geosite:"))
	}
	expr := target
	if !strings.Contains(expr, ":") {
		expr = "domain:" + strings.TrimPrefix(expr, ".")
	}
	return matchDomainExpr(expr, query, false)
}

var (
	matcherCacheMu sync.RWMutex
	domMatcherMap  = map[string]geodata.DomainMatcher{}
	ipMatcherMap   = map[string]geodata.IPMatcher{}
)

func exprAssetStamp(expr string) string {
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
		return dir
	}
	info, err := os.Stat(filepath.Join(dir, fname))
	if err != nil {
		return dir + "|missing"
	}
	return fmt.Sprintf("%s|%d_%d", dir, info.ModTime().UnixNano(), info.Size())
}

func matchDomainExpr(expr, domain string, isIP bool) bool {
	if isIP || domain == "" {
		return false
	}
	key := expr + "|" + exprAssetStamp(expr)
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
	if len(domMatcherMap) >= 64 {
		domMatcherMap = map[string]geodata.DomainMatcher{}
	}
	domMatcherMap[key] = m
	matcherCacheMu.Unlock()
	return m.MatchAny(domain)
}

func matchIPExpr(expr string, ip xnet.IP) bool {
	key := expr + "|" + exprAssetStamp(expr)
	matcherCacheMu.RLock()
	cached := ipMatcherMap[key]
	matcherCacheMu.RUnlock()
	if cached != nil {
		return cached.Match(ip)
	}

	ir, err := geodata.ParseIPRules([]string{expr})
	if err != nil || len(ir) == 0 {
		return false
	}
	m, err := geodata.IPReg.BuildIPMatcher(ir)
	if err != nil {
		return false
	}
	matcherCacheMu.Lock()
	if len(ipMatcherMap) >= 64 {
		ipMatcherMap = map[string]geodata.IPMatcher{}
	}
	ipMatcherMap[key] = m
	matcherCacheMu.Unlock()
	return m.Match(ip)
}

func isIPRuleSyntax(s string) bool {
	s = strings.TrimPrefix(s, "!")
	if strings.HasPrefix(s, "geoip:") || strings.HasPrefix(s, "ext-ip:") {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return false
}
