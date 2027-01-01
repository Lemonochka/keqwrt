package keqwrt

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const clientUserAgent = "keqwrt/0.2.6 (Xray)"

// A UTF-8 BOM belongs to the text envelope, not the first URI or INI section.
func trimInputText(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
}

func ParseInput(raw string) (subURL string, servers []ServerNode, err error) {
	raw = trimInputText(raw)
	if raw == "" {
		return "", nil, errors.New("пустой ввод")
	}

	// Whole WireGuard / AmneziaWG INI config.
	if strings.Contains(raw, "[Interface]") && strings.Contains(raw, "[Peer]") {
		srv, err := parseWGIni(raw, "")
		if err != nil {
			return "", nil, err
		}
		return "", []ServerNode{srv}, nil
	}

	// Raw Xray JSON config with outbounds (e.g. from keqdroid backups or manual paste).
	if strings.HasPrefix(raw, "{") {
		if jsonSrvs, ok := tryParseXrayJSONConfig(raw); ok && len(jsonSrvs) > 0 {
			return "", dedupeServers(jsonSrvs, nil), nil
		}
	}

	// Single https:// subscription URL.
	lines := splitNonEmptyLines(raw)
	if len(lines) == 1 && (strings.HasPrefix(lines[0], "https://") || strings.HasPrefix(lines[0], "http://")) {
		return lines[0], nil, nil
	}

	// Try base64-encoded block if no URI scheme is visible.
	if !strings.Contains(raw, "://") {
		if dec, ok := tryBase64Decode(raw); ok {
			dec = trimInputText(dec)
			if strings.Contains(dec, "[Interface]") && strings.Contains(dec, "[Peer]") {
				srv, err := parseWGIni(dec, "")
				if err != nil {
					return "", nil, err
				}
				return "", []ServerNode{srv}, nil
			}
			lines = splitNonEmptyLines(dec)
		}
	}

	var firstErr error
	for _, line := range lines {
		srv, perr := ParseServerURI(line)
		if perr != nil {
			if len(lines) == 1 {
				return "", nil, perr
			}
			if firstErr == nil {
				firstErr = perr
			}
			continue
		}
		servers = append(servers, srv)
	}
	servers = dedupeServers(servers, nil)
	if len(servers) == 0 {
		if firstErr != nil {
			return "", nil, firstErr
		}
		return "", nil, errors.New("не найдено поддерживаемых ссылок (VLESS, Hysteria2, AmneziaWG)")
	}
	return "", servers, nil
}

// Preserve raw spaces and secondary '#' inside URI fragments (#🇷🇺 Сервер #1).
func ParseServerURI(line string) (ServerNode, error) {
	line = trimInputText(line)
	head, frag, hasFrag := strings.Cut(line, "#")
	head = strings.TrimSpace(head)

	rawName := ""
	if hasFrag {
		if unesc, err := url.PathUnescape(frag); err == nil {
			rawName = unesc
		} else {
			rawName = frag
		}
	}

	lowHead := strings.ToLower(head)
	if strings.HasPrefix(lowHead, "hy2://") || strings.HasPrefix(lowHead, "hysteria2://") || strings.HasPrefix(lowHead, "hysteria://") {
		return parseHysteria2Raw(head, rawName)
	}
	if strings.HasPrefix(lowHead, "vpn://") {
		return parseVPNURI(head, rawName)
	}

	u, err := url.Parse(head)
	if err != nil {
		return ServerNode{}, fmt.Errorf("некорректная ссылка: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "vless":
		return parseVLESS(u, rawName)
	default:
		return ServerNode{}, fmt.Errorf("неподдерживаемый протокол: %s", scheme)
	}
}

func parseVLESS(u *url.URL, rawName string) (ServerNode, error) {
	uuid := ""
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
		if unesc, err := url.PathUnescape(uuid); err == nil && unesc != "" {
			uuid = unesc
		}
	}
	if uuid == "" {
		return ServerNode{}, errors.New("VLESS: отсутствует UUID")
	}
	host, port, err := splitHostPortDefault(u.Host, 443)
	if err != nil {
		return ServerNode{}, fmt.Errorf("VLESS: %w", err)
	}
	q := u.Query()
	rawNet := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("type"), q.Get("network"), "tcp")))
	netType := rawNet
	switch rawNet {
	case "tcp", "raw", "":
		netType = "tcp"
	case "xhttp", "splithttp":
		netType = "xhttp"
	case "grpc", "gun":
		netType = "grpc"
	case "ws", "websocket":
		netType = "ws"
	case "httpupgrade":
		netType = "httpupgrade"
	case "kcp", "mkcp":
		netType = "kcp"
	default:
		return ServerNode{}, fmt.Errorf("VLESS: транспорт %q не поддерживается", rawNet)
	}

	sec := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("security"), "none")))
	switch sec {
	case "reality", "tls", "none", "":
		if sec == "" {
			sec = "none"
		}
	default:
		return ServerNode{}, fmt.Errorf("VLESS: защита %q не поддерживается", sec)
	}

	if sec == "reality" && netType != "tcp" && netType != "xhttp" && netType != "grpc" {
		return ServerNode{}, fmt.Errorf("VLESS Reality поддерживает транспорты tcp, xhttp и grpc (указан %s)", netType)
	}

	flow := strings.TrimSpace(q.Get("flow"))
	if netType != "tcp" {
		flow = ""
	}

	sni := firstNonEmpty(q.Get("sni"), q.Get("servername"), q.Get("peer"))
	if sni == "" && sec == "tls" {
		sni = firstNonEmpty(q.Get("host"), host)
	}
	fp := firstNonEmpty(q.Get("fp"), "chrome")
	enc := firstNonEmpty(rawQueryParam(u.RawQuery, "encryption"), q.Get("encryption"), "none")
	pinRaw := firstNonEmpty(
		rawQueryParam(u.RawQuery, "pcs"),
		rawQueryParam(u.RawQuery, "pinnedPeerCertSha256"),
		rawQueryParam(u.RawQuery, "pinSHA256"),
		rawQueryParam(u.RawQuery, "pinsha256"),
		rawQueryParam(u.RawQuery, "pin"),
	)
	allowInsecure := isTruthyParam(firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure")))
	vcn := firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName"))

	name, flag := cleanNameAndFlag(rawName, host)
	srv := ServerNode{
		Name:           name,
		Flag:           flag,
		Proto:          "VLESS",
		Address:        host,
		Port:           port,
		UUID:           uuid,
		Flow:           flow,
		Encryption:     enc,
		Transport:      netType,
		Security:       sec,
		SNI:            sni,
		FP:             fp,
		ALPN:           q.Get("alpn"),
		RealityPBK:     firstNonEmpty(rawQueryParam(u.RawQuery, "pbk"), q.Get("pbk")),
		RealitySID:     q.Get("sid"),
		RealitySPX:     q.Get("spx"),
		RealityPQV:     firstNonEmpty(rawQueryParam(u.RawQuery, "pqv"), rawQueryParam(u.RawQuery, "mldsa65Verify"), q.Get("pqv")),
		CertPinHex:     normalizeCertPin(pinRaw),
		AllowInsecure:  allowInsecure,
		VerifyPeerName: vcn,
	}

	switch netType {
	case "tcp":
		if strings.EqualFold(q.Get("headerType"), "http") {
			srv.HeaderType = "http"
			srv.XHTTPPath = q.Get("path")
			srv.XHTTPHost = q.Get("host")
			srv.HTTPMethod = q.Get("method")
		}
	case "xhttp":
		srv.XHTTPPath = firstNonEmpty(q.Get("path"), "/")
		srv.XHTTPHost = firstNonEmpty(q.Get("host"), sni)
		srv.XHTTPMode = firstNonEmpty(q.Get("mode"), "auto")
		srv.XHTTPExtra = normalizeXHTTPExtra(q.Get("extra"), firstNonEmpty(q.Get("xPaddingBytes"), q.Get("x_padding_bytes")))
	case "grpc":
		srv.ServiceName = firstNonEmpty(q.Get("serviceName"), strings.TrimPrefix(q.Get("path"), "/"))
		srv.Authority = q.Get("authority")
		srv.MultiMode = strings.EqualFold(q.Get("mode"), "multi")
	case "ws", "httpupgrade":
		cleanPath, ed := extractEarlyData(firstNonEmpty(q.Get("path"), "/"), q.Get("ed"))
		srv.WSPath = cleanPath
		srv.WSHost = firstNonEmpty(q.Get("host"), sni)
		srv.EarlyData = ed
	case "kcp":
		if mtu := intInRange(q.Get("mtu"), 21, 65535); mtu > 0 {
			srv.KCPMTU = uint32(mtu)
		}
		if tti := intInRange(q.Get("tti"), 10, 1000); tti > 0 {
			srv.KCPTTI = uint32(tti)
		}
		srv.KCPSeed = firstNonEmpty(q.Get("seed"), q.Get("path"))
		ht := strings.ToLower(strings.TrimSpace(q.Get("headerType")))
		if ht == "wechat-video" {
			ht = "wechat"
		}
		if ht != "" && ht != "none" {
			srv.HeaderType = ht
		}
	}

	if sec == "reality" && srv.RealityPBK == "" {
		return ServerNode{}, errors.New("VLESS Reality: отсутствует pbk (public key)")
	}
	srv.ID = computeServerNodeID(&srv)
	return srv, nil
}

func parseHysteria2Raw(head, rawName string) (ServerNode, error) {
	normalized, addrPorts := splitHysteriaPorts(head)
	u, err := url.Parse(normalized)
	if err != nil {
		return ServerNode{}, fmt.Errorf("Hysteria2: некорректная ссылка: %w", err)
	}
	q := u.Query()
	if strings.EqualFold(u.Scheme, "hysteria") && isHysteriaV1Query(q) {
		return ServerNode{}, errors.New("Hysteria v1 не поддерживается (используйте ссылку hy2:// или hysteria2://)")
	}

	auth := ""
	if u.User != nil {
		rawUser := u.User.String()
		if unesc, err := url.PathUnescape(rawUser); err == nil && unesc != "" {
			auth = unesc
		} else {
			auth = rawUser
		}
	}
	auth = strings.TrimSpace(firstNonEmpty(auth, q.Get("auth"), q.Get("password")))
	if auth == "" {
		return ServerNode{}, errors.New("Hysteria2: отсутствует пароль (auth)")
	}

	host, port, err := splitHostPortDefault(u.Host, 443)
	if err != nil {
		return ServerNode{}, fmt.Errorf("Hysteria2: %w", err)
	}

	sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), q.Get("host"), host)
	pinRaw := firstNonEmpty(
		rawQueryParam(u.RawQuery, "pinSHA256"),
		rawQueryParam(u.RawQuery, "pinsha256"),
		rawQueryParam(u.RawQuery, "pin"),
		rawQueryParam(u.RawQuery, "pcs"),
		rawQueryParam(u.RawQuery, "pinnedPeerCertSha256"),
	)
	allowInsecure := isTruthyParam(firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure")))
	vcn := firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName"))
	obfsPass := firstNonEmpty(q.Get("obfs-password"), q.Get("obfs_password"), q.Get("obfspassword"))
	mport := firstNonEmpty(q.Get("mport"), q.Get("ports"), addrPorts)
	hopInt := firstNonEmpty(q.Get("hop-interval"), q.Get("hop_interval"), q.Get("hopinterval"))
	up := firstNonEmpty(q.Get("up"), q.Get("upmbps"))
	down := firstNonEmpty(q.Get("down"), q.Get("downmbps"))

	name, flag := cleanNameAndFlag(rawName, host)
	srv := ServerNode{
		Name:           name,
		Flag:           flag,
		Proto:          "HY2",
		Address:        host,
		Port:           port,
		Security:       "tls",
		SNI:            sni,
		ALPN:           firstNonEmpty(q.Get("alpn"), "h3"),
		CertPinHex:     normalizeCertPin(pinRaw),
		AllowInsecure:  allowInsecure,
		VerifyPeerName: vcn,
		Hy2Auth:        auth,
		Hy2Obfs:        strings.ToLower(strings.TrimSpace(q.Get("obfs"))),
		Hy2ObfsPass:    obfsPass,
		Hy2MPort:       mport,
		Hy2HopInt:      hopInt,
		Hy2Up:          up,
		Hy2Down:        down,
	}
	srv.ID = computeServerNodeID(&srv)
	return srv, nil
}

// Split Hysteria2 port ranges/lists out of authority (e.g. hy2://pass@1.2.3.4:20000-50000/?sni=...).
func splitHysteriaPorts(line string) (normalized string, ports string) {
	idx := strings.Index(line, "://")
	if idx < 0 {
		return line, ""
	}
	schemeHead := line[:idx+3]
	rest := line[idx+3:]

	authority := rest
	tail := ""
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		authority = rest[:cut]
		tail = rest[cut:]
	}
	userInfo := ""
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		userInfo = authority[:at+1]
		authority = authority[at+1:]
	}
	if strings.Contains(authority, "]") {
		// Bracketed IPv6: check if there's a port range after "]:"
		rb := strings.LastIndexByte(authority, ']')
		if rb+1 >= len(authority) || authority[rb+1] != ':' {
			return line, ""
		}
		hostPart := authority[:rb+1]
		portSpec := authority[rb+2:]
		if !strings.ContainsAny(portSpec, ",-") {
			return line, ""
		}
		first := portSpec
		if sep := strings.IndexAny(portSpec, ",-"); sep >= 0 {
			first = portSpec[:sep]
		}
		if first == "" {
			return line, ""
		}
		return schemeHead + userInfo + hostPart + ":" + first + tail, portSpec
	}

	colon := strings.LastIndexByte(authority, ':')
	if colon < 0 {
		return line, ""
	}
	hostPart := authority[:colon]
	portSpec := authority[colon+1:]
	if !strings.ContainsAny(portSpec, ",-") {
		return line, ""
	}
	first := portSpec
	if sep := strings.IndexAny(portSpec, ",-"); sep >= 0 {
		first = portSpec[:sep]
	}
	if first == "" {
		return line, ""
	}
	return schemeHead + userInfo + hostPart + ":" + first + tail, portSpec
}

func isHysteriaV1Query(q url.Values) bool {
	if strings.TrimSpace(q.Get("version")) == "1" {
		return true
	}
	for _, k := range []string{"obfsParam", "protocol", "auth_str"} {
		if strings.TrimSpace(q.Get(k)) != "" {
			return true
		}
	}
	return false
}

// Read query value using percent-unescaping instead of form-decoding so '+' in base64 pins stays '+'.
func rawQueryParam(rawQuery, key string) string {
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if uk, err := url.PathUnescape(k); err == nil {
			k = uk
		}
		if !strings.EqualFold(strings.TrimSpace(k), key) {
			continue
		}
		if uv, err := url.PathUnescape(v); err == nil {
			v = uv
		}
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func extractEarlyData(rawPath, edParam string) (string, uint32) {
	var ed uint32
	if n, err := strconv.ParseUint(strings.TrimSpace(edParam), 10, 32); err == nil && n > 0 {
		ed = uint32(n)
	}
	basePath, queryPart, hasQ := strings.Cut(rawPath, "?")
	if basePath == "" {
		basePath = "/"
	} else if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	if !hasQ || queryPart == "" {
		return basePath, ed
	}
	var kept []string
	for _, kv := range strings.Split(queryPart, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "ed") {
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32); err == nil && n > 0 && ed == 0 {
				ed = uint32(n)
			}
			continue
		}
		if kv != "" {
			kept = append(kept, kv)
		}
	}
	if len(kept) > 0 {
		return basePath + "?" + strings.Join(kept, "&"), ed
	}
	return basePath, ed
}

func normalizeXHTTPExtra(rawExtra, xPad string) string {
	m := map[string]interface{}{}
	if s := strings.TrimSpace(rawExtra); s != "" {
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(s), &parsed); err == nil && parsed != nil {
			m = parsed
		}
	}
	if xp := strings.TrimSpace(xPad); xp != "" {
		if _, exists := m["xPaddingBytes"]; !exists {
			m["xPaddingBytes"] = xp
		}
	}
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

func intInRange(raw string, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < minVal || n > maxVal {
		return 0
	}
	return n
}

func parseVPNURI(head, rawName string) (ServerNode, error) {
	payload := strings.TrimSpace(head[len("vpn://"):])
	if strings.Contains(payload, "%") {
		if unesc, err := url.PathUnescape(payload); err == nil {
			payload = strings.TrimSpace(unesc)
		}
	}
	dec, ok := tryBase64Decode(payload)
	if !ok {
		return ServerNode{}, errors.New("vpn://: некорректный base64")
	}
	dec = trimInputText(dec)
	if !strings.Contains(dec, "[Interface]") || !strings.Contains(dec, "[Peer]") {
		return ServerNode{}, errors.New("vpn://: внутри ожидается конфиг WireGuard/AmneziaWG ([Interface] и [Peer])")
	}
	return parseWGIni(dec, rawName)
}

var awgAllowedKeys = map[string]string{
	"jc":                     "jc",
	"jmin":                   "jmin",
	"jmax":                   "jmax",
	"s1":                     "s1",
	"s2":                     "s2",
	"s3":                     "s3",
	"s4":                     "s4",
	"h1":                     "h1",
	"h2":                     "h2",
	"h3":                     "h3",
	"h4":                     "h4",
	"i1":                     "i1",
	"i2":                     "i2",
	"i3":                     "i3",
	"i4":                     "i4",
	"i5":                     "i5",
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

func formatAWGValue(uapiKey, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	switch uapiKey {
	case "header_protection_key":
		hexKey, err := wgKeyToHex(v)
		if err != nil {
			return "", fmt.Errorf("AmneziaWG HeaderProtectionKey: %w", err)
		}
		return hexKey, nil
	case "content_padding_addition", "rekey_after_time", "rekey_timeout",
		"reject_after_time", "keepalive_timeout", "max_handshake_attempts":
		a, b, hasDash := strings.Cut(v, "-")
		lo, err := strconv.ParseUint(strings.TrimSpace(a), 10, 32)
		if err != nil {
			return "", fmt.Errorf("AmneziaWG %s: некорректный диапазон %q", uapiKey, v)
		}
		hi := lo
		if hasDash {
			hi, err = strconv.ParseUint(strings.TrimSpace(b), 10, 32)
			if err != nil || hi < lo {
				return "", fmt.Errorf("AmneziaWG %s: некорректный диапазон %q", uapiKey, v)
			}
			return fmt.Sprintf("%d-%d", lo, hi), nil
		}
		return fmt.Sprintf("%d", lo), nil
	case "random_trailers", "disable_cookies":
		switch strings.ToLower(v) {
		case "1", "t", "true", "yes", "on":
			return "true", nil
		case "0", "f", "false", "no", "off":
			return "false", nil
		default:
			return "", fmt.Errorf("AmneziaWG %s: ожидается true/false или on/off (получено %q)", uapiKey, v)
		}
	default:
		return v, nil
	}
}

func parseWGIni(raw, fallbackName string) (ServerNode, error) {
	section := ""
	seenPeer := false
	var privKey, pubKey, psk, endpoint, commentName string
	var addrs, dnsList []string
	var mtu int32 = 1420
	var keepAlive uint32
	awgMap := map[string]string{}

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if commentName == "" {
				c := strings.TrimSpace(strings.TrimLeft(trimmed, "#;"))
				if len(c) > 0 && len(c) < 48 && !strings.Contains(c, "=") {
					commentName = c
				}
			}
			continue
		}
		// wg(8) discards everything after '#', including on section lines.
		trimmed, _, _ = strings.Cut(trimmed, "#")
		trimmed = strings.TrimSpace(trimmed)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if section == "peer" {
				if seenPeer {
					return ServerNode{}, errors.New("AmneziaWG/WireGuard: поддерживается только один [Peer] в конфиге")
				}
				seenPeer = true
			}
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				privKey = v
			case "address":
				for _, p := range strings.Split(v, ",") {
					if p = strings.TrimSpace(p); p != "" {
						addrs = append(addrs, p)
					}
				}
			case "dns":
				for _, p := range strings.Split(v, ",") {
					p = strings.TrimSpace(p)
					if net.ParseIP(p) != nil {
						dnsList = append(dnsList, p)
					}
				}
			case "mtu":
				if n, err := strconv.Atoi(v); err == nil && n >= 576 && n <= 9000 {
					mtu = int32(n)
				}
			default:
				normKey := strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", "")
				if uapiKey, ok := awgAllowedKeys[normKey]; ok && v != "" {
					fmtVal, ferr := formatAWGValue(uapiKey, v)
					if ferr != nil {
						return ServerNode{}, ferr
					}
					awgMap[uapiKey] = fmtVal
				}
			}
		case "peer":
			switch k {
			case "publickey":
				pubKey = v
			case "presharedkey":
				psk = v
			case "endpoint":
				endpoint = v
			case "persistentkeepalive":
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					keepAlive = uint32(n)
				}
			}
		}
	}

	if privKey == "" || pubKey == "" || endpoint == "" {
		return ServerNode{}, errors.New("AmneziaWG/WireGuard: нужны PrivateKey, PublicKey и Endpoint")
	}
	host, port, err := splitHostPortDefault(endpoint, 51820)
	if err != nil {
		return ServerNode{}, fmt.Errorf("AmneziaWG Endpoint: %w", err)
	}
	if len(addrs) == 0 {
		addrs = []string{"10.66.66.2/32"}
	}

	var awgBuilder strings.Builder
	if len(awgMap) > 0 {
		keys := make([]string, 0, len(awgMap))
		for k := range awgMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			awgBuilder.WriteString(k + "=" + awgMap[k] + "\n")
		}
	}

	titleSrc := firstNonEmpty(fallbackName, commentName)
	name, flag := cleanNameAndFlag(titleSrc, host)
	srv := ServerNode{
		Name:        name,
		Flag:        flag,
		Proto:       "AWG",
		Address:     host,
		Port:        port,
		WGPrivKey:   privKey,
		WGPubKey:    pubKey,
		WGPSK:       psk,
		WGAddresses: addrs,
		WGDNS:       dnsList,
		WGMTU:       mtu,
		WGKeepAlive: keepAlive,
		WGAmnezia:   awgBuilder.String(),
	}
	srv.ID = computeServerNodeID(&srv)
	return srv, nil
}

func fetchSubscription(subURL, existingID, statePath, sockPath string, identity subscriptionHWID) (Subscription, error) {
	hwid, err := identity.resolve(statePath)
	if err != nil {
		return Subscription{}, err
	}
	body, hdr, err := fetchURLWithFallback(subURL, 12*time.Second, &subscriptionFetch{
		hwid: hwid, model: identity.Model, sockPath: sockPath,
	})
	if err != nil {
		return Subscription{}, err
	}
	_, servers, err := ParseInput(string(body))
	if err != nil {
		return Subscription{}, err
	}
	if len(servers) == 0 {
		return Subscription{}, errors.New("The subscription returned no servers.")
	}

	id := existingID
	if id == "" {
		id = randID("sub_")
	}
	name := decodeProfileTitle(hdr.Get("Profile-Title"))
	if name == "" {
		if u, err := url.Parse(subURL); err == nil && u.Hostname() != "" {
			name = u.Hostname()
		} else {
			name = "Подписка"
		}
	}
	used, total, exp := parseUserinfo(hdr.Get("Subscription-Userinfo"))
	intervalH := 12
	if iv, err := strconv.Atoi(strings.TrimSpace(hdr.Get("Profile-Update-Interval"))); err == nil && iv > 0 && iv <= 720 {
		intervalH = iv
	}
	return Subscription{
		ID:        id,
		Name:      name,
		URL:       subURL,
		HWID:      identity,
		UsedBytes: used,
		Total:     total,
		Expire:    exp,
		IntervalH: intervalH,
		UpdatedAt: time.Now().Unix(),
		Servers:   servers,
	}, nil
}

// sameServerKey hashes all connection parameters of a node except its display name/flag so identical servers under different channel tags collapse cleanly.
func sameServerKey(srv *ServerNode) string {
	if srv == nil {
		return ""
	}
	return stableNodeID(
		strings.ToLower(srv.Proto),
		strings.ToLower(strings.TrimSpace(srv.Address)),
		srv.Port,
		srv.UUID,
		srv.Flow,
		srv.Encryption,
		srv.Transport,
		srv.XHTTPPath,
		srv.XHTTPHost,
		srv.XHTTPMode,
		srv.XHTTPExtra,
		srv.ServiceName,
		srv.Authority,
		srv.MultiMode,
		srv.WSPath,
		srv.WSHost,
		srv.EarlyData,
		srv.HeaderType,
		srv.HTTPMethod,
		srv.KCPMTU,
		srv.KCPTTI,
		srv.KCPSeed,
		srv.Security,
		strings.ToLower(strings.TrimSpace(srv.SNI)),
		srv.FP,
		srv.ALPN,
		srv.RealityPBK,
		srv.RealitySID,
		srv.RealitySPX,
		srv.RealityPQV,
		srv.CertPinHex,
		srv.AllowInsecure,
		srv.VerifyPeerName,
		srv.Hy2Auth,
		srv.Hy2Obfs,
		srv.Hy2ObfsPass,
		srv.Hy2MPort,
		srv.Hy2HopInt,
		srv.Hy2Up,
		srv.Hy2Down,
		srv.WGPrivKey,
		srv.WGPubKey,
		srv.WGPSK,
		strings.Join(srv.WGAddresses, ","),
		strings.Join(srv.WGDNS, ","),
		srv.WGMTU,
		srv.WGKeepAlive,
		srv.WGAmnezia,
	)
}

func dedupeServers(servers []ServerNode, preferredIDs map[string]bool) []ServerNode {
	if len(servers) == 0 {
		return nil
	}
	idxByKey := make(map[string]int, len(servers))
	out := make([]ServerNode, 0, len(servers))
	for _, srv := range servers {
		if srv.ID == "" {
			srv.ID = computeServerNodeID(&srv)
		}
		key := sameServerKey(&srv)
		if prevIdx, dup := idxByKey[key]; dup {
			if len(preferredIDs) > 0 && preferredIDs[srv.ID] && !preferredIDs[out[prevIdx].ID] {
				out[prevIdx] = srv
			}
			continue
		}
		idxByKey[key] = len(out)
		out = append(out, srv)
	}
	seenID := make(map[string]bool, len(out))
	for i := range out {
		base := out[i].ID
		for dup := 2; seenID[out[i].ID]; dup++ {
			out[i].ID = fmt.Sprintf("%s_%d", base, dup)
		}
		seenID[out[i].ID] = true
	}
	return out
}

func preferredServerIDSet(st *State) map[string]bool {
	m := pinnedServerIDs(st)
	if st != nil && st.ServerID != "" {
		m[st.ServerID] = true
	}
	return m
}

func pinnedServerIDs(st *State) map[string]bool {
	m := map[string]bool{}
	if st == nil {
		return m
	}
	for _, rt := range st.Routes {
		if rt.Out == "server" && rt.ServerID != "" {
			m[rt.ServerID] = true
		}
	}
	for _, rawMode := range st.DevModes {
		if mode, sid := parseDevModeValue(rawMode); mode == "server" && sid != "" {
			m[sid] = true
		}
	}
	return m
}

func uniqueServerNames(nodes []ServerNode) map[string]int {
	names := make(map[string]int, len(nodes))
	for i := range nodes {
		name := strings.TrimSpace(nodes[i].Name)
		if name == "" {
			continue
		}
		if _, exists := names[name]; exists {
			names[name] = -1
		} else {
			names[name] = i
		}
	}
	return names
}

func keepSubscriptionIDs(st *State, prev Subscription, next *Subscription) {
	used := make(map[string]bool)
	if st != nil {
		for _, sub := range st.Subs {
			if sub.ID != next.ID {
				for i := range sub.Servers {
					used[sub.Servers[i].ID] = true
				}
				for id := range sub.Missing {
					used[id] = true
				}
			}
		}
	}
	pinned := pinnedServerIDs(st)
	byKey := make(map[string]string, len(prev.Servers))
	pending := make(map[string]missingServer)
	for id, pin := range prev.Missing {
		if pinned[id] {
			pending[id] = pin
			byKey[pin.Key] = id
		}
	}
	var oldNames map[string]int
	for i := range prev.Servers {
		n := &prev.Servers[i]
		key := sameServerKey(n)
		byKey[key] = n.ID
		if pinned[n.ID] {
			if oldNames == nil {
				oldNames = uniqueServerNames(prev.Servers)
			}
			name := strings.TrimSpace(n.Name)
			pending[n.ID] = missingServer{Name: name, Key: key, ExactOnly: name == "" || oldNames[name] < 0}
		}
	}

	// Reserve exact matches before trying names. Never take another pin or the active selection.
	matched := make([]bool, len(next.Servers))
	if len(byKey) > 0 {
		for i := range next.Servers {
			n := &next.Servers[i]
			if id := byKey[sameServerKey(n)]; id != "" && !used[id] {
				n.ID, used[id], matched[i] = id, true, true
				delete(pending, id)
			}
		}
	}
	if len(pending) > 0 {
		names := uniqueServerNames(next.Servers)
		counts := map[string]int{}
		for _, pin := range pending {
			counts[pin.Name]++
		}
		for id, pin := range pending {
			used[id] = true
			i, ok := names[pin.Name]
			if pin.ExactOnly || counts[pin.Name] != 1 || !ok || i < 0 {
				continue
			}
			n := &next.Servers[i]
			if matched[i] && (pinned[n.ID] || n.ID == st.ServerID) {
				continue
			}
			n.ID, matched[i] = id, true
			delete(pending, id)
		}
		next.Missing = pending
	}
	for i := range next.Servers {
		if matched[i] {
			continue
		}
		n := &next.Servers[i]
		if used[n.ID] {
			base := computeServerNodeID(n)
			n.ID = base
			for dup := 2; used[n.ID]; dup++ {
				n.ID = fmt.Sprintf("%s_%d", base, dup)
			}
		}
		used[n.ID] = true
	}
}

// A changed Host, TLS pin, etc. must update the running proxy even if the
// selected ID stays the same. Cosmetic name changes alone need no switch.
func activeConnectionKey(st *State) string {
	return st.ServerID + "|" + sameServerKey(st.ActiveServer())
}

func mergeRefreshedSubscription(prev, next Subscription, st *State) Subscription {
	if prev.CustomName && strings.TrimSpace(prev.Name) != "" {
		next.Name = prev.Name
		next.CustomName = true
	}
	if prev.AutoUpdate != "" {
		next.AutoUpdate = prev.AutoUpdate
	}
	// fetchSubscription already deduplicates entries through ParseInput.
	keepSubscriptionIDs(st, prev, &next)
	return next
}

func tryParseXrayJSONConfig(raw string) ([]ServerNode, bool) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return nil, false
	}
	rawOuts, ok := doc["outbounds"].([]interface{})
	if !ok || len(rawOuts) == 0 {
		return nil, false
	}
	topRemark := ""
	for _, rk := range []string{"remarks", "remark", "name"} {
		if s, ok := doc[rk].(string); ok && strings.TrimSpace(s) != "" {
			topRemark = strings.TrimSpace(s)
			break
		}
	}
	var out []ServerNode
	for _, item := range rawOuts {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := ob["protocol"].(string)
		switch strings.ToLower(strings.TrimSpace(proto)) {
		case "vless":
			if srv, ok := parseXrayJSONVLESS(ob, topRemark); ok {
				out = append(out, srv)
			}
		}
	}
	return out, len(out) > 0
}

func parseXrayJSONVLESS(ob map[string]interface{}, fallbackName string) (ServerNode, bool) {
	settings, _ := ob["settings"].(map[string]interface{})
	if settings == nil {
		return ServerNode{}, false
	}
	var vn map[string]interface{}
	if vnextList, ok := settings["vnext"].([]interface{}); ok && len(vnextList) > 0 {
		vn, _ = vnextList[0].(map[string]interface{})
	} else {
		vn = settings
	}
	addr, _ := vn["address"].(string)
	addr = strings.TrimSpace(addr)
	var port uint16 = 443
	if p, ok := vn["port"].(float64); ok && p > 0 && p <= 65535 {
		port = uint16(p)
	}
	// Current Xray JSON puts the VLESS account directly in settings.
	// Older exports nest it under vnext[0].users[0].
	user := vn
	if users, ok := vn["users"].([]interface{}); ok && len(users) > 0 {
		user, _ = users[0].(map[string]interface{})
	}
	uuid, _ := user["id"].(string)
	uuid = strings.TrimSpace(uuid)
	if addr == "" || uuid == "" {
		return ServerNode{}, false
	}
	flow, _ := user["flow"].(string)
	enc, _ := user["encryption"].(string)
	if enc == "" {
		enc = "none"
	}
	stream, _ := ob["streamSettings"].(map[string]interface{})
	netType := "tcp"
	sec := "none"
	if stream != nil {
		if n, _ := stream["network"].(string); n != "" {
			switch strings.ToLower(strings.TrimSpace(n)) {
			case "tcp", "raw":
				netType = "tcp"
			case "xhttp", "splithttp":
				netType = "xhttp"
			case "grpc", "gun":
				netType = "grpc"
			case "ws", "websocket":
				netType = "ws"
			case "httpupgrade":
				netType = "httpupgrade"
			case "kcp", "mkcp":
				netType = "kcp"
			default:
				return ServerNode{}, false
			}
		}
		if s, _ := stream["security"].(string); s != "" {
			sec = strings.ToLower(strings.TrimSpace(s))
		}
	}
	name, flag := cleanNameAndFlag(fallbackName, addr)
	srv := ServerNode{
		Name:       name,
		Flag:       flag,
		Proto:      "VLESS",
		Address:    addr,
		Port:       port,
		UUID:       uuid,
		Flow:       flow,
		Encryption: enc,
		Transport:  netType,
		Security:   sec,
	}
	if stream != nil {
		switch sec {
		case "reality":
			if rs, _ := stream["realitySettings"].(map[string]interface{}); rs != nil {
				srv.SNI, _ = rs["serverName"].(string)
				srv.FP, _ = rs["fingerprint"].(string)
				srv.RealityPBK, _ = rs["password"].(string)
				if srv.RealityPBK == "" {
					srv.RealityPBK, _ = rs["publicKey"].(string)
				}
				srv.RealitySID, _ = rs["shortId"].(string)
				srv.RealitySPX, _ = rs["spiderX"].(string)
				srv.RealityPQV, _ = rs["mldsa65Verify"].(string)
			}
			if srv.RealityPBK == "" {
				return ServerNode{}, false
			}
		case "tls":
			if ts, _ := stream["tlsSettings"].(map[string]interface{}); ts != nil {
				srv.SNI, _ = ts["serverName"].(string)
				srv.FP, _ = ts["fingerprint"].(string)
				srv.AllowInsecure, _ = ts["allowInsecure"].(bool)
				srv.VerifyPeerName, _ = ts["verifyPeerCertByName"].(string)
				if rawPin, present := ts["pinnedPeerCertSha256"]; present {
					pin, ok := rawPin.(string)
					srv.CertPinHex = normalizeCertPin(pin)
					if !ok || (pin != "" && srv.CertPinHex == "") {
						// ServerNode supports one pin; never drop a supplied pin silently.
						return ServerNode{}, false
					}
				}
				if alpn, ok := ts["alpn"].([]interface{}); ok {
					var parts []string
					for _, a := range alpn {
						if s, ok := a.(string); ok && s != "" {
							parts = append(parts, s)
						}
					}
					srv.ALPN = strings.Join(parts, ",")
				}
			}
		}
		switch netType {
		case "xhttp":
			xs, _ := stream["xhttpSettings"].(map[string]interface{})
			if xs == nil {
				xs, _ = stream["splithttpSettings"].(map[string]interface{})
			}
			if xs != nil {
				srv.XHTTPPath, _ = xs["path"].(string)
				srv.XHTTPHost, _ = xs["host"].(string)
				srv.XHTTPMode, _ = xs["mode"].(string)
			}
		case "grpc":
			if gs, _ := stream["grpcSettings"].(map[string]interface{}); gs != nil {
				srv.ServiceName, _ = gs["serviceName"].(string)
				srv.Authority, _ = gs["authority"].(string)
				srv.MultiMode, _ = gs["multiMode"].(bool)
			}
		case "ws":
			if ws, _ := stream["wsSettings"].(map[string]interface{}); ws != nil {
				path, _ := ws["path"].(string)
				srv.WSPath, srv.EarlyData = extractEarlyData(path, "")
				srv.WSHost, _ = ws["host"].(string)
				if srv.WSHost == "" {
					headers, _ := ws["headers"].(map[string]interface{})
					for k, v := range headers {
						if strings.EqualFold(k, "host") {
							srv.WSHost, _ = v.(string)
							break
						}
					}
				}
			}
		case "httpupgrade":
			if hu, _ := stream["httpupgradeSettings"].(map[string]interface{}); hu != nil {
				path, _ := hu["path"].(string)
				srv.WSPath, srv.EarlyData = extractEarlyData(path, "")
				srv.WSHost, _ = hu["host"].(string)
			}
		}
	}
	if srv.FP == "" {
		srv.FP = "chrome"
	}
	srv.ID = computeServerNodeID(&srv)
	return srv, true
}

const maxFetchBytes = 4 << 20

var errFetchTooLarge = errors.New("размер ответа превышает 4 МиБ")

type subscriptionFetch struct {
	hwid     string
	model    string
	sockPath string
}

func fetchURLWithFallback(rawURL string, timeout time.Duration, subscription *subscriptionFetch) ([]byte, http.Header, error) {
	var body []byte
	header, err := readURLWithFallback(rawURL, timeout, subscription, func(r io.Reader) error {
		var err error
		body, err = io.ReadAll(r)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return body, header, nil
}

func readURLWithFallback(rawURL string, timeout time.Duration, subscription *subscriptionFetch, read func(io.Reader) error) (http.Header, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", clientUserAgent)
	if subscription != nil {
		setSubscriptionHeaders(req, subscription.hwid, subscription.model)
		client.CheckRedirect = checkFetchRedirect
	}
	readResponse := func(resp *http.Response) (http.Header, error) {
		defer resp.Body.Close()
		if subscription != nil {
			if err := subscriptionHWIDError(resp.Header); err != nil {
				return resp.Header, err
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		// At precisely the cap a plain LimitReader disguises truncation as
		// success. Consume one sentinel byte and fail before replacing state.
		limited := &io.LimitedReader{R: resp.Body, N: maxFetchBytes + 1}
		readErr := read(limited)
		if limited.N == 0 {
			return nil, errFetchTooLarge
		}
		return resp.Header, readErr
	}
	resp, err := client.Do(req)
	if err == nil {
		header, readErr := readResponse(resp)
		if readErr == nil || readErr == errHWIDRequired || readErr == errHWIDLimit || readErr == errFetchTooLarge {
			return header, readErr
		}
		err = readErr
	}

	// Direct failed (likely ISP block): retry via running xray-lite control socket.
	if resp, perr := fetchViaDaemonTunnel(rawURL, subscription); perr == nil {
		header, readErr := readResponse(resp)
		if readErr == nil || readErr == errHWIDRequired || readErr == errHWIDLimit || readErr == errFetchTooLarge {
			return header, readErr
		}
	}
	return nil, err
}

func decodeProfileTitle(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(v), "base64:") {
		if dec, ok := tryBase64Decode(strings.TrimSpace(v[7:])); ok {
			return strings.TrimSpace(dec)
		}
	}
	return v
}

func parseUserinfo(h string) (used, total, expire int64) {
	var up, down int64
	for _, part := range strings.Split(h, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			up = n
		case "download":
			down = n
		case "total":
			total = n
		case "expire":
			expire = n
		}
	}
	return up + down, total, expire
}

func tryBase64Decode(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return "", false
	}
	var b []byte
	var err error
	if strings.ContainsAny(clean, "-_") {
		b, err = base64.RawURLEncoding.DecodeString(clean)
	} else {
		b, err = base64.RawStdEncoding.DecodeString(clean)
	}
	if err != nil || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func splitNonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func splitHostPortDefault(hostport string, defPort uint16) (string, uint16, error) {
	if host, portStr, err := net.SplitHostPort(hostport); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", 0, errors.New("пустой адрес сервера")
		}
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p == 0 {
			return "", 0, errors.New("некорректный порт")
		}
		return strings.Trim(host, "[]"), uint16(p), nil
	}
	h := strings.Trim(hostport, "[]")
	if h == "" {
		return "", 0, errors.New("пустой адрес сервера")
	}
	return h, defPort, nil
}

// Extract regional-indicator emoji (🇫🇮 -> FI) and clean up display title.
func cleanNameAndFlag(rawName, fallbackHost string) (name, flag string) {
	runes := []rune(strings.TrimSpace(rawName))
	var kept []rune
	for i := 0; i < len(runes); i++ {
		if i+1 < len(runes) && isRegionalIndicator(runes[i]) && isRegionalIndicator(runes[i+1]) {
			if flag == "" {
				flag = string([]rune{'A' + (runes[i] - 0x1F1E6), 'A' + (runes[i+1] - 0x1F1E6)})
			}
			i++
			continue
		}
		kept = append(kept, runes[i])
	}
	name = strings.TrimSpace(string(kept))
	if flag == "" {
		flag = guessCountryFlag(name + " " + fallbackHost)
	}
	if name == "" {
		name = fallbackHost
	}
	return name, flag
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

var countryHints = []struct {
	code string
	keys []string
}{
	{"FI", []string{"финлян", "finland", "helsinki", ".fi"}},
	{"DE", []string{"герман", "франкфурт", "germany", "frankfurt", "falkenstein", ".de"}},
	{"NL", []string{"нидерланд", "голланд", "амстердам", "netherlands", "amsterdam", ".nl"}},
	{"SE", []string{"швеци", "стокгольм", "sweden", "stockholm", ".se"}},
	{"PL", []string{"польш", "варшав", "poland", "warsaw", ".pl"}},
	{"EE", []string{"эстон", "таллин", "estonia", "tallinn"}},
	{"LV", []string{"латви", "рига", "latvia", "riga"}},
	{"LT", []string{"литв", "вильнюс", "lithuania", "vilnius"}},
	{"GB", []string{"великобрит", "англи", "лондон", "uk", "london", "britain"}},
	{"FR", []string{"франци", "париж", "france", "paris"}},
	{"US", []string{"сша", "америк", "чикаго", "феникс", "майами", "usa", "united states", "new york", "miami", "chicago", "phoenix"}},
	{"TR", []string{"турци", "стамбул", "turkey", "istanbul"}},
	{"KZ", []string{"казах", "алмат", "kazakhstan", "almaty"}},
	{"AT", []string{"австри", "вена", "austria", "vienna"}},
	{"CH", []string{"швейцар", "цюрих", "switzerland", "zurich"}},
	{"RU", []string{"росси", "москв", "спб", "дача", "russia", "moscow"}},
}

func guessCountryFlag(s string) string {
	low := strings.ToLower(s)
	for _, h := range countryHints {
		for _, k := range h.keys {
			if strings.Contains(low, k) {
				return h.code
			}
		}
	}
	return ""
}

func normalizeCertPin(pin string) string {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return ""
	}
	low := strings.ToLower(pin)
	if strings.HasPrefix(low, "sha256/") || strings.HasPrefix(low, "sha256:") {
		// Strip the prefix on the original: base64 is case-sensitive.
		pin = pin[len("sha256/"):]
	}
	cleanHex := strings.ReplaceAll(strings.ToLower(pin), ":", "")
	if len(cleanHex) == 64 {
		if _, err := hex.DecodeString(cleanHex); err == nil {
			return cleanHex
		}
	}
	if b, ok := decodeKeyBytes(pin); ok && len(b) == 32 {
		return hex.EncodeToString(b)
	}
	return ""
}

func decodeKeyBytes(s string) ([]byte, bool) {
	s = strings.TrimSpace(strings.TrimRight(s, "="))
	if s == "" {
		return nil, false
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

func stableNodeID(parts ...interface{}) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%v|", p)
	}
	return "n_" + hex.EncodeToString(h.Sum(nil))[:10]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
