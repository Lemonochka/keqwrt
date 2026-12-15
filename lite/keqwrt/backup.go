package keqwrt

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Override hook for unit tests verifying keyId=1 release-encrypted backups.
var testReleaseBackupKey []byte

const (
	keqbKeyDev     = 0
	keqbKeyRelease = 1
	keqbVer1       = 1
	keqbVer2       = 2
	keqbHeaderV1   = 4 + 1 + 1 + 16
	keqbHeaderV2   = keqbHeaderV1 + 4
	keqbNonceLen   = 12
	keqbTagLen     = 16
	maxBackupPlain = 32 << 20
)

var keqbMagic = [4]byte{0x4B, 0x45, 0x51, 0x42}
var keqbHKDFInfo = []byte("keqdroid backup v1")

type RouterBackupEnvelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	ExportedAt string `json:"exportedAt"`
	State      *State `json:"state"`
}

type BackupSummary struct {
	Format       string `json:"format"` // keqwrt | keqdroid
	Encrypted    bool   `json:"encrypted,omitempty"`
	ExportedAt   string `json:"exportedAt,omitempty"`
	SubsCount    int    `json:"subsCount"`
	ServersCount int    `json:"serversCount"`
	RoutesCount  int    `json:"routesCount"`
	DevicesCount int    `json:"devicesCount"`
	SkippedCount int    `json:"skippedCount,omitempty"`
}

func ExportRouterBackup(st *State) ([]byte, error) {
	if st == nil {
		return nil, errors.New("пустое состояние")
	}
	cp := *st
	cp.normalize()
	env := RouterBackupEnvelope{
		Format:     "keqwrt_backup",
		Version:    2,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		State:      &cp,
	}
	return json.MarshalIndent(env, "", "  ")
}

func DecodeBackupInput(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("файл резервной копии пуст")
	}
	if strings.HasPrefix(trimmed, "{") {
		return []byte(trimmed), nil
	}
	if idx := strings.Index(trimmed, ";base64,"); idx >= 0 {
		trimmed = trimmed[idx+len(";base64,"):]
	}
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, trimmed)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "=")); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(clean, "=")); err == nil {
		return b, nil
	}
	return nil, errors.New("не удалось прочитать файл резервной копии")
}

func isSealedKeqdroid(b []byte) bool {
	return len(b) >= keqbHeaderV1+keqbNonceLen+keqbTagLen &&
		b[0] == keqbMagic[0] && b[1] == keqbMagic[1] && b[2] == keqbMagic[2] && b[3] == keqbMagic[3]
}

func backupKeyForID(keyID byte) ([]byte, error) {
	switch keyID {
	case keqbKeyDev:
		sum := sha256.Sum256([]byte("keqdroid public backup key 1"))
		return sum[:], nil
	case keqbKeyRelease:
		if len(testReleaseBackupKey) == 32 {
			return testReleaseBackupKey, nil
		}
		return nil, errors.New("эта копия зашифрована релизным ключом keqdroid, которого нет в данной сборке роутера")
	default:
		return nil, fmt.Errorf("неизвестный ключ резервной копии (%d)", keyID)
	}
}

func hkdfSHA256Key32(ikm, salt, info []byte) []byte {
	extractMac := hmac.New(sha256.New, salt)
	extractMac.Write(ikm)
	prk := extractMac.Sum(nil)

	expandMac := hmac.New(sha256.New, prk)
	expandMac.Write(info)
	expandMac.Write([]byte{0x01})
	return expandMac.Sum(nil)[:32]
}

func openSealedKeqdroidBackup(sealed []byte) ([]byte, error) {
	if !isSealedKeqdroid(sealed) {
		return nil, errors.New("некорректный формат копии keqdroid")
	}
	ver := sealed[4]
	var header, box []byte
	switch ver {
	case keqbVer1:
		header = sealed[:keqbHeaderV1]
		box = sealed[keqbHeaderV1:]
	case keqbVer2:
		if len(sealed) < keqbHeaderV2+keqbNonceLen+keqbTagLen {
			return nil, errors.New("файл копии keqdroid повреждён или обрезан")
		}
		boxLen := int(binary.BigEndian.Uint32(sealed[22:26]))
		if boxLen < keqbNonceLen+keqbTagLen || boxLen > len(sealed)-keqbHeaderV2 {
			return nil, errors.New("файл копии keqdroid повреждён или обрезан")
		}
		header = sealed[:keqbHeaderV2]
		box = sealed[keqbHeaderV2 : keqbHeaderV2+boxLen]
	default:
		return nil, fmt.Errorf("версия копии keqdroid (%d) не поддерживается", ver)
	}

	masterKey, err := backupKeyForID(sealed[5])
	if err != nil {
		return nil, err
	}
	fileKey := hkdfSHA256Key32(masterKey, header[6:22], keqbHKDFInfo)
	defer clear(fileKey)
	block, err := aes.NewCipher(fileKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := box[:keqbNonceLen]
	cipherAndTag := box[keqbNonceLen:]
	compressed, err := gcm.Open(nil, nonce, cipherAndTag, header)
	if err != nil {
		return nil, errors.New("файл копии повреждён или зашифрован другим ключом")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, errors.New("не удалось распаковать копию keqdroid")
	}
	defer gz.Close()

	plain, err := io.ReadAll(io.LimitReader(gz, maxBackupPlain+1))
	if err != nil {
		return nil, errors.New("ошибка чтения распакованной копии keqdroid")
	}
	if len(plain) > maxBackupPlain {
		return nil, errors.New("файл резервной копии слишком велик для памяти роутера")
	}
	return plain, nil
}

func trimLeadingJSONObject(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	if i >= len(b) || b[i] != '{' {
		return b
	}
	depth := 0
	inStr := false
	esc := false
	for ; i < len(b); i++ {
		ch := b[i]
		if inStr {
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return b[:i+1]
			}
		}
	}
	return b
}

type parsedBackup struct {
	summary      BackupSummary
	routerState  *State
	importedSubs []Subscription
	manualSrvs   []ServerNode
	routes       []RouteEntry
	finalOut     string
	activeSrvID  string
	autoSubID    string
}

func parseAnyBackup(rawBytes []byte, statePath, sockPath string, fetchMissingSubs bool) (*parsedBackup, error) {
	encrypted := isSealedKeqdroid(rawBytes)
	jsonBytes := rawBytes
	if encrypted {
		var err error
		jsonBytes, err = openSealedKeqdroidBackup(rawBytes)
		if err != nil {
			return nil, err
		}
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(jsonBytes, &probe); err != nil {
		trimmed := trimLeadingJSONObject(jsonBytes)
		if err2 := json.Unmarshal(trimmed, &probe); err2 != nil {
			return nil, errors.New("файл не является резервной копией keqwrt или keqdroid")
		}
		jsonBytes = trimmed
	}

	var formatStr string
	if rawFmt, ok := probe["format"]; ok {
		_ = json.Unmarshal(rawFmt, &formatStr)
	}

	switch formatStr {
	case "keqdis_backup":
		return parseKeqdroidBackupJSON(jsonBytes, encrypted, statePath, sockPath, fetchMissingSubs)
	case "keqwrt_backup":
		var env RouterBackupEnvelope
		if err := json.Unmarshal(jsonBytes, &env); err != nil || env.State == nil {
			return nil, errors.New("повреждённая резервная копия keqwrt")
		}
		return summarizeRouterStateBackup(env.State, env.ExportedAt), nil
	default:
		// Direct keqwrt state.json file.
		if _, hasSubs := probe["subs"]; hasSubs {
			var st State
			if err := json.Unmarshal(jsonBytes, &st); err != nil {
				return nil, errors.New("повреждённый файл состояния keqwrt")
			}
			return summarizeRouterStateBackup(&st, ""), nil
		}
		return nil, errors.New("неизвестный формат резервной копии")
	}
}

func summarizeRouterStateBackup(st *State, exportedAt string) *parsedBackup {
	st.normalize()
	urlSubs := 0
	totalSrvs := 0
	for _, sub := range st.Subs {
		if sub.ID != "manual" && sub.URL != "" {
			urlSubs++
		}
		totalSrvs += len(sub.Servers)
	}
	return &parsedBackup{
		summary: BackupSummary{
			Format:       "keqwrt",
			ExportedAt:   exportedAt,
			SubsCount:    urlSubs,
			ServersCount: totalSrvs,
			RoutesCount:  len(st.Routes),
			DevicesCount: len(st.CustomDevs) + len(st.DevModes),
		},
		routerState: st,
	}
}

type keqdroidBackupDoc struct {
	Version    int             `json:"version"`
	ExportedAt string          `json:"exportedAt"`
	Data       keqdroidPayload `json:"data"`
}

type keqdroidPayload struct {
	Subscriptions []keqdroidSub    `json:"subscriptions"`
	Servers       keqdroidServers  `json:"servers"`
	Routes        []keqdroidRoute  `json:"routes"`
	AppSettings   keqdroidSettings `json:"appSettings"`
}

type keqdroidSub struct {
	ID                  string                `json:"id"`
	Name                string                `json:"name"`
	URL                 string                `json:"url"`
	LastUpdatedAt       string                `json:"lastUpdatedAt"`
	UsedBytes           *int64                `json:"usedBytes"`
	TotalBytes          *int64                `json:"totalBytes"`
	ExpiresAt           string                `json:"expiresAt"`
	AutoUpdate          *bool                 `json:"autoUpdate"`
	UpdateIntervalHours int                   `json:"updateIntervalHours"`
	NameIsAuto          *bool                 `json:"nameIsAuto"`
	AutoSelect          bool                  `json:"autoSelect"`
	FetchIdentity       keqdroidFetchIdentity `json:"fetchIdentity"`
}

type keqdroidFetchIdentity struct {
	Enabled     bool   `json:"enabled"`
	HWID        string `json:"hwid"`
	DeviceModel string `json:"deviceModel"`
}

type keqdroidServers struct {
	ActiveServerID string               `json:"activeServerId"`
	Items          []keqdroidServerItem `json:"items"`
}

type keqdroidServerItem struct {
	ID             string `json:"id"`
	Config         string `json:"config"`
	Type           string `json:"type"`
	SubscriptionID string `json:"subscriptionId"`
	CustomName     string `json:"customName"`
}

type keqdroidRoute struct {
	ID       string   `json:"id"`
	Enabled  *bool    `json:"enabled"`
	Apps     []string `json:"apps"`
	Content  string   `json:"content"` // allTraffic | sites | preset
	Sites    string   `json:"sites"`
	Preset   string   `json:"preset"`
	Target   string   `json:"target"` // vpn | server | direct | block
	Server   string   `json:"server"`
	Network  string   `json:"network"` // any | tcp | udp
	Ports    string   `json:"ports"`
}

type keqdroidSettings struct {
	DirectRules   string `json:"directRules"`
	ProxyRules    string `json:"proxyRules"`
	BlockedRules  string `json:"blockedRules"`
	FinalOutbound string `json:"finalOutbound"`
}

func parseKeqdroidBackupJSON(jsonBytes []byte, encrypted bool, statePath, sockPath string, fetchMissingSubs bool) (*parsedBackup, error) {
	var doc keqdroidBackupDoc
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return nil, errors.New("повреждённая копия keqdroid")
	}

	pb := &parsedBackup{
		summary: BackupSummary{
			Format:     "keqdroid",
			Encrypted:  encrypted,
			ExportedAt: doc.ExportedAt,
		},
	}

	subIdxByKeqID := map[string]int{}
	for _, ks := range doc.Data.Subscriptions {
		u := strings.TrimSpace(ks.URL)
		if u == "" {
			continue
		}
		autoUpd := ""
		if ks.AutoUpdate != nil && !*ks.AutoUpdate {
			autoUpd = "off"
		}
		customName := true
		if ks.NameIsAuto != nil && *ks.NameIsAuto {
			customName = false
		}
		var expUnix, updUnix int64
		if ks.ExpiresAt != "" {
			if t, err := time.Parse(time.RFC3339, ks.ExpiresAt); err == nil {
				expUnix = t.Unix()
			}
		}
		if ks.LastUpdatedAt != "" {
			if t, err := time.Parse(time.RFC3339, ks.LastUpdatedAt); err == nil {
				updUnix = t.Unix()
			}
		}
		var used, total int64
		if ks.UsedBytes != nil {
			used = *ks.UsedBytes
		}
		if ks.TotalBytes != nil {
			total = *ks.TotalBytes
		}
		iv := ks.UpdateIntervalHours
		if iv <= 0 {
			iv = 12
		}
		var hwid subscriptionHWID
		if ks.FetchIdentity.Enabled {
			hv := strings.TrimSpace(ks.FetchIdentity.HWID)
			dm := strings.TrimSpace(ks.FetchIdentity.DeviceModel)
			if hv != "" {
				hwid = subscriptionHWID{Mode: "custom", Value: hv, Model: dm}
			} else if dm != "" {
				hwid = subscriptionHWID{Model: dm}
			}
		}
		subID := "sub_" + stableNodeID("ksub", ks.ID, u)
		sub := Subscription{
			ID:         subID,
			Name:       firstNonEmpty(strings.TrimSpace(ks.Name), "Подписка"),
			CustomName: customName,
			AutoUpdate: autoUpd,
			URL:        u,
			HWID:       hwid,
			UsedBytes:  used,
			Total:      total,
			Expire:     expUnix,
			IntervalH:  iv,
			UpdatedAt:  updUnix,
			Servers:    []ServerNode{},
		}
		if ks.AutoSelect && pb.autoSubID == "" {
			pb.autoSubID = subID
		}
		subIdxByKeqID[ks.ID] = len(pb.importedSubs)
		pb.importedSubs = append(pb.importedSubs, sub)
	}

	// Resolve references only after folding aliases within a subscription
	// and reserving node IDs across the entire import, including manual.
	type nodeKey struct {
		group int
		key   string
	}
	retained := make(map[nodeKey]string)
	usedIDs := make(map[string]bool)
	addNode := func(group int, node ServerNode) string {
		key := nodeKey{group, sameServerKey(&node)}
		if id := retained[key]; id != "" {
			return id
		}
		if node.ID == "" {
			node.ID = computeServerNodeID(&node)
		}
		base := node.ID
		for n := 2; usedIDs[node.ID]; n++ {
			node.ID = fmt.Sprintf("%s_%d", base, n)
		}
		retained[key], usedIDs[node.ID] = node.ID, true
		if group < 0 {
			pb.manualSrvs = append(pb.manualSrvs, node)
		} else {
			sub := &pb.importedSubs[group]
			sub.Servers = append(sub.Servers, node)
		}
		return node.ID
	}
	srvIDMap := map[string]string{} // keqdroid ServerItem.id -> keqwrt ServerNode.ID
	skipped := 0
	for _, item := range doc.Data.Servers.Items {
		_, parsedNodes, err := ParseInput(item.Config)
		if err != nil || len(parsedNodes) == 0 {
			skipped++
			continue
		}
		node := parsedNodes[0]
		if cn := strings.TrimSpace(item.CustomName); cn != "" {
			name, flag := cleanNameAndFlag(cn, node.Address)
			node.Name = name
			if flag != "" {
				node.Flag = flag
			}
			node.ID = computeServerNodeID(&node)
		}
		group := -1
		if item.Type == "subscription" && item.SubscriptionID != "" {
			if idx, ok := subIdxByKeqID[item.SubscriptionID]; ok {
				group = idx
			}
		}
		id := addNode(group, node)
		if item.ID != "" {
			srvIDMap[item.ID] = id
			if item.ID == doc.Data.Servers.ActiveServerID {
				pb.activeSrvID = id
			}
		}
	}

	totalServers := 0
	for i := range pb.importedSubs {
		if len(pb.importedSubs[i].Servers) == 0 && fetchMissingSubs && pb.importedSubs[i].URL != "" {
			if fetched, err := fetchSubscription(pb.importedSubs[i].URL, pb.importedSubs[i].ID, statePath, sockPath, pb.importedSubs[i].HWID); err == nil {
				refreshed := mergeRefreshedSubscription(pb.importedSubs[i], fetched, nil)
				pb.importedSubs[i] = refreshed
				pb.importedSubs[i].Servers = nil
				for _, node := range refreshed.Servers {
					addNode(i, node)
				}
			}
		}
		totalServers += len(pb.importedSubs[i].Servers)
	}
	totalServers += len(pb.manualSrvs)

	mapOut := func(target, keqSrv string) (string, string) {
		switch strings.ToLower(strings.TrimSpace(target)) {
		case "direct":
			return "direct", ""
		case "block":
			return "block", ""
		case "server":
			if mapped := srvIDMap[strings.TrimSpace(keqSrv)]; mapped != "" {
				return "server", mapped
			}
			return "proxy", ""
		default:
			return "proxy", ""
		}
	}

	if len(doc.Data.Routes) > 0 {
		for _, kr := range doc.Data.Routes {
			if len(kr.Apps) > 0 {
				skipped++
				continue
			}
			on := true
			if kr.Enabled != nil {
				on = *kr.Enabled
			}
			out, mappedSrv := mapOut(kr.Target, kr.Server)
			netStr := normalizeRouteNetwork(kr.Network)
			ports := normalizePortSpec(kr.Ports)

			switch kr.Content {
			case "preset":
				pid := strings.ToLower(strings.TrimSpace(kr.Preset))
				if len(PresetTokens(pid)) == 0 {
					skipped++
					continue
				}
				pb.routes = append(pb.routes, RouteEntry{
					ID:       "p_" + pid,
					Kind:     "preset",
					PresetID: pid,
					Name:     PresetDefaultTitle(pid),
					Network:  netStr,
					Ports:    ports,
					Out:      out,
					ServerID: mappedSrv,
					On:       on,
				})
			case "allTraffic":
				if ports == "" && netStr == "" {
					skipped++
					continue
				}
				pb.routes = append(pb.routes, RouteEntry{
					ID:         randID("r_"),
					Kind:       "rule",
					AllTraffic: true,
					Network:    netStr,
					Ports:      ports,
					Out:        out,
					ServerID:   mappedSrv,
					On:         on,
				})
			default:
				var validParts []string
				for _, tok := range splitRouteTargets(kr.Sites) {
					if _, _, _, err := ClassifyRouteToken(tok); err == nil {
						validParts = append(validParts, tok)
					}
				}
				if len(validParts) == 0 {
					skipped++
					continue
				}
				cleanTarget := strings.Join(validParts, ", ")
				pb.routes = append(pb.routes, RouteEntry{
					ID:       randID("r_"),
					Kind:     "rule",
					Name:     suggestRouteTitle(validParts),
					Target:   cleanTarget,
					Network:  netStr,
					Ports:    ports,
					Out:      out,
					ServerID: mappedSrv,
					On:       on,
				})
			}
		}
	} else {
		// Legacy keqdroid directRules / proxyRules / blockedRules fallback.
		appendLegacy := func(rawRules, out string) {
			for _, tok := range splitRouteTargets(rawRules) {
				if _, _, _, err := ClassifyRouteToken(tok); err == nil {
					pb.routes = append(pb.routes, RouteEntry{
						ID:     randID("r_"),
						Kind:   "rule",
						Name:   suggestRouteTitle([]string{tok}),
						Target: tok,
						Out:    out,
						On:     true,
					})
				}
			}
		}
		appendLegacy(doc.Data.AppSettings.BlockedRules, "block")
		appendLegacy(doc.Data.AppSettings.ProxyRules, "proxy")
		appendLegacy(doc.Data.AppSettings.DirectRules, "direct")
	}

	switch strings.ToLower(strings.TrimSpace(doc.Data.AppSettings.FinalOutbound)) {
	case "proxy", "vpn":
		pb.finalOut = "proxy"
	case "direct":
		pb.finalOut = "direct"
	case "block":
		pb.finalOut = "block"
	}

	pb.summary.SubsCount = len(pb.importedSubs)
	pb.summary.ServersCount = totalServers
	pb.summary.RoutesCount = len(pb.routes)
	pb.summary.SkippedCount = skipped
	return pb, nil
}

func suggestRouteTitle(tokens []string) string {
	if len(tokens) != 1 {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(tokens[0])) {
	case "cat:ai", "category:ai":
		return "ИИ-сервисы"
	case "cat:streaming", "category:streaming":
		return "Видео и музыка"
	case "cat:messengers", "category:messengers":
		return "Мессенджеры"
	case "cat:social", "category:social":
		return "Соцсети"
	case "cat:gaming", "category:gaming":
		return "Игры и лаунчеры"
	case "cat:ru-banks", "category:ru-banks":
		return "Банки и оплата"
	case "cat:ru-gov", "category:ru-gov":
		return "Госуслуги"
	case "cat:torrent", "category:torrent", "protocol:bittorrent":
		return "Торренты"
	case "cat:dev", "category:dev":
		return "Разработка и облака"
	case "cat:ads", "category:ads":
		return "Реклама и трекеры"
	default:
		return ""
	}
}

func InspectBackupPayload(rawBytes []byte, statePath, sockPath string) (*BackupSummary, error) {
	pb, err := parseAnyBackup(rawBytes, statePath, sockPath, false)
	if err != nil {
		return nil, err
	}
	return &pb.summary, nil
}

func ApplyBackupImport(st *State, rawBytes []byte, mode, statePath, sockPath string) (*BackupSummary, error) {
	if st == nil {
		return nil, errors.New("пустое состояние")
	}
	pb, err := parseAnyBackup(rawBytes, statePath, sockPath, true)
	if err != nil {
		return nil, err
	}
	replace := strings.EqualFold(strings.TrimSpace(mode), "replace")

	if pb.routerState != nil {
		src := pb.routerState
		if replace {
			prevVpnOn := st.VpnOn
			prevRouterHWID := st.RouterHWID
			prevIPv6Off := st.routerIPv6Off
			*st = *src
			st.VpnOn = prevVpnOn && len(src.AllServers()) > 0
			if st.RouterHWID == "" {
				st.RouterHWID = prevRouterHWID
			}
			st.routerIPv6Off = prevIPv6Off
			st.normalize()
			return &pb.summary, nil
		}
		aliases, _ := mergeSubsAndServers(st, filterURLSubs(src.Subs), findManualServers(src.Subs))
		remapBackupTargets(aliases, src.Routes, src.DevModes)
		mergeRoutes(st, src.Routes)
		mergeCustomDevs(st, src.CustomDevs, src.DevModes)
		st.normalize()
		return &pb.summary, nil
	}

	// keqdroid backup import
	if replace {
		st.Subs = []Subscription{}
		for _, sub := range pb.importedSubs {
			if len(sub.Servers) > 0 || sub.URL != "" {
				st.Subs = append(st.Subs, sub)
			}
		}
		st.Subs = append(st.Subs, Subscription{
			ID:      "manual",
			Name:    "Вручную",
			Servers: pb.manualSrvs,
		})
		if len(pb.routes) > 0 {
			st.Routes = pb.routes
		}
		if pb.finalOut != "" {
			st.FinalOut = pb.finalOut
		}
		if pb.activeSrvID != "" {
			st.ServerID = pb.activeSrvID
		}
		if pb.autoSubID != "" {
			st.AutoSubID = pb.autoSubID
		}
		if len(st.AllServers()) == 0 {
			st.VpnOn = false
		}
		st.normalize()
		return &pb.summary, nil
	}

	hadServers := len(st.AllServers()) > 0
	aliases, subAliases := mergeSubsAndServers(st, pb.importedSubs, pb.manualSrvs)
	remapBackupTargets(aliases, pb.routes, nil)
	mergeRoutes(st, pb.routes)
	if !hadServers && pb.activeSrvID != "" {
		st.ServerID = firstNonEmpty(aliases[pb.activeSrvID], pb.activeSrvID)
	}
	if st.AutoSubID == "" && pb.autoSubID != "" {
		st.AutoSubID = subAliases[pb.autoSubID]
	}
	st.normalize()
	return &pb.summary, nil
}

func filterURLSubs(subs []Subscription) []Subscription {
	var out []Subscription
	for _, s := range subs {
		if s.ID != "manual" {
			out = append(out, s)
		}
	}
	return out
}

func findManualServers(subs []Subscription) []ServerNode {
	for _, s := range subs {
		if s.ID == "manual" {
			return s.Servers
		}
	}
	return nil
}

// Incoming names can differ from local ones even for identical connections.
// Bind references in the imported state to the retained IDs before merging rules.
func remapBackupTargets(aliases map[string]string, routes []RouteEntry, modes map[string]string) {
	for i := range routes {
		if id := aliases[routes[i].ServerID]; id != "" {
			routes[i].ServerID = id
		}
	}
	for key, raw := range modes {
		if mode, id := parseDevModeValue(raw); mode == "server" && aliases[id] != "" {
			modes[key] = "server:" + aliases[id]
		}
	}
}

func mergeSubsAndServers(st *State, incomingSubs []Subscription, incomingManual []ServerNode) (map[string]string, map[string]string) {
	subAliases := map[string]string{}
	aliases := map[string]string{}
	// A new subscription is inserted before manual. Reserve IDs globally first
	// so normalize cannot rename local nodes and silently repoint active pins.
	used := map[string]bool{}
	for _, sub := range st.Subs {
		for i := range sub.Servers {
			used[sub.Servers[i].ID] = true
		}
	}
	merge := func(current, incoming []ServerNode) []ServerNode {
		byKey := make(map[string]string, len(current))
		for i := range current {
			byKey[sameServerKey(&current[i])] = current[i].ID
		}
		for _, node := range incoming {
			key, originalID := sameServerKey(&node), node.ID
			id := byKey[key]
			if id == "" {
				base := originalID
				if base == "" {
					base = computeServerNodeID(&node)
				}
				id = base
				for n := 2; used[id]; n++ {
					id = fmt.Sprintf("%s_%d", base, n)
				}
				node.ID, byKey[key], used[id] = id, id, true
				current = append(current, node)
			}
			if originalID != "" && originalID != id {
				aliases[originalID] = id
			}
		}
		return current
	}
	byURL := map[string]int{}
	manualIdx := -1
	for i := range st.Subs {
		if st.Subs[i].ID == "manual" {
			manualIdx = i
			continue
		}
		if u := strings.TrimSpace(st.Subs[i].URL); u != "" {
			byURL[u] = i
		}
	}
	if manualIdx < 0 {
		st.Subs = append(st.Subs, Subscription{ID: "manual", Name: "Вручную", Servers: []ServerNode{}})
		manualIdx = len(st.Subs) - 1
	}

	for _, sub := range incomingSubs {
		u := strings.TrimSpace(sub.URL)
		if u != "" {
			if idx, exists := byURL[u]; exists {
				subAliases[sub.ID] = st.Subs[idx].ID
				if len(sub.Servers) > 0 {
					st.Subs[idx].Servers = merge(st.Subs[idx].Servers, sub.Servers)
				}
				if !st.Subs[idx].CustomName && sub.CustomName && sub.Name != "" {
					st.Subs[idx].Name = sub.Name
					st.Subs[idx].CustomName = true
				}
				continue
			}
		}
		// Insert before "manual". A matching ID alone is not a URL match.
		originalID := sub.ID
		for sub.ID == "" || st.FindSub(sub.ID) != nil {
			sub.ID = randID("sub_")
		}
		subAliases[originalID] = sub.ID
		sub.Servers = merge(nil, sub.Servers)
		st.Subs = append(st.Subs[:manualIdx], append([]Subscription{sub}, st.Subs[manualIdx:]...)...)
		byURL[u] = manualIdx
		manualIdx++
	}

	if len(incomingManual) > 0 {
		st.Subs[manualIdx].Servers = merge(st.Subs[manualIdx].Servers, incomingManual)
	}
	return aliases, subAliases
}

func routeDedupKey(rt RouteEntry) string {
	if rt.Kind == "preset" {
		return "preset|" + strings.ToLower(strings.TrimSpace(rt.PresetID))
	}
	return strings.Join([]string{
		"rule",
		strings.Join(rt.Devices, ","),
		fmt.Sprintf("%v", rt.AllTraffic),
		strings.ToLower(strings.TrimSpace(rt.Target)),
		rt.Network,
		rt.Ports,
		rt.Out,
		rt.ServerID,
	}, "|")
}

func mergeRoutes(st *State, incoming []RouteEntry) {
	if len(incoming) == 0 {
		return
	}
	presetIdx := map[string]int{}
	seenKey := map[string]bool{}
	seenID := map[string]bool{}
	for i, rt := range st.Routes {
		seenID[rt.ID] = true
		if rt.Kind == "preset" {
			presetIdx[strings.ToLower(strings.TrimSpace(rt.PresetID))] = i
		}
		seenKey[routeDedupKey(rt)] = true
	}
	var addBlocks, addOthers []RouteEntry
	for _, rt := range incoming {
		if rt.Kind == "preset" {
			pid := strings.ToLower(strings.TrimSpace(rt.PresetID))
			if idx, exists := presetIdx[pid]; exists {
				// The incoming action and its scope must stay together.
				st.Routes[idx] = rt
				continue
			}
		}
		k := routeDedupKey(rt)
		if seenKey[k] {
			continue
		}
		seenKey[k] = true
		// Different edits of the same original rule can share an ID. Keep
		// both rules independently editable without changing the local ID.
		for rt.ID == "" || seenID[rt.ID] {
			rt.ID = randID("r_")
		}
		seenID[rt.ID] = true
		if rt.Out == "block" {
			addBlocks = append(addBlocks, rt)
		} else {
			addOthers = append(addOthers, rt)
		}
	}
	if len(addBlocks) == 0 && len(addOthers) == 0 {
		return
	}
	split := 0
	for split < len(st.Routes) && st.Routes[split].Out == "block" {
		split++
	}
	var merged []RouteEntry
	merged = append(merged, addBlocks...)
	merged = append(merged, st.Routes[:split]...)
	merged = append(merged, addOthers...)
	merged = append(merged, st.Routes[split:]...)
	st.Routes = merged
}

func mergeCustomDevs(st *State, devs []CustomDevice, modes map[string]string) {
	seen := map[string]bool{}
	for _, cd := range st.CustomDevs {
		seen[strings.ToLower(cd.ID)] = true
	}
	for _, cd := range devs {
		id := strings.ToLower(strings.TrimSpace(cd.ID))
		if id != "" && !seen[id] {
			seen[id] = true
			st.CustomDevs = append(st.CustomDevs, cd)
		}
	}
	if st.DevModes == nil {
		st.DevModes = map[string]string{}
	}
	for k, v := range modes {
		if _, exists := st.DevModes[k]; !exists {
			st.DevModes[k] = v
		}
	}
}
