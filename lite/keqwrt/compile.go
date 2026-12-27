package keqwrt

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	appdispatcher "github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	applog "github.com/xtls/xray-core/app/log"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	approuter "github.com/xtls/xray-core/app/router"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/geodata"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	fdns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	proxyhy "github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	mkcpaes "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	mkcpheader "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	mkcporig "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/original"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
	transgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	httpheader "github.com/xtls/xray-core/transport/internet/headers/http"
	transhu "github.com/xtls/xray-core/transport/internet/httpupgrade"
	transhy "github.com/xtls/xray-core/transport/internet/hysteria"
	transkcp "github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	transtcp "github.com/xtls/xray-core/transport/internet/tcp"
	transtls "github.com/xtls/xray-core/transport/internet/tls"
	transws "github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/protobuf/proto"
)

type CompileOptions struct {
	ListsDir         string
	SockPath         string
	UseRedirect      bool // fallback when kmod-nft-tproxy is unavailable
	PreserveSelected bool
	SkipHookConfig   bool
}

func CompileConfigFile(st *State, outPath string, opt CompileOptions) error {
	target := st
	if opt.PreserveSelected && st != nil {
		cp := *st
		target = &cp
	}
	cfg, err := BuildCoreConfig(target, opt)
	if err != nil {
		return err
	}
	b, err := proto.Marshal(cfg)
	if err != nil {
		return err
	}
	return writeFileAtomic(outPath, b, 0600)
}

func BuildCoreConfig(st *State, opt CompileOptions) (*core.Config, error) {
	st.normalize()
	if err := validateProxyDNS(st.DnsProxy); err != nil {
		return nil, err
	}
	if opt.SockPath != "" {
		ApplyPingsCache(st, opt.SockPath)
	}

	srv := st.ActiveServer()
	if srv == nil || (!opt.PreserveSelected && srv.Dead) {
		if st.AutoSubID != "" && st.AutoHomeID == "" {
			if best := st.BestInSub(st.AutoSubID, st.ServerID, true); best != nil {
				srv = best
				st.ServerID = best.ID
			}
		}
		if srv == nil || (!opt.PreserveSelected && srv.Dead) {
			if best := st.BestOrFirstServer(); best != nil {
				srv = best
				st.ServerID = best.ID
			}
		}
	}
	if srv == nil {
		return nil, errors.New("нет ни одного сервера: добавьте подписку или ссылку")
	}

	if !opt.SkipHookConfig {
		if _, err := ConfigureRoutingEngineChecked(st); err != nil {
			return nil, err
		}
	}
	listsDir := EffectiveListsDir(opt.ListsDir)
	if err := EnsureListsDir(listsDir); err != nil {
		return nil, err
	}
	os.Setenv("xray.location.asset", listsDir)

	proxyOut, err := buildServerOutboundWithStrategy("proxy", srv, st.routeIPv6())
	if err != nil {
		return nil, err
	}
	directOut := buildDirectOutbound("direct", st.routeIPv6())
	blockOut := buildBlockOutbound("block")

	var extraOuts []*core.OutboundHandlerConfig
	validExtraTags := map[string]bool{}
	for _, extraSrv := range collectExtraOutboundServers(st) {
		tag := "srv_" + extraSrv.ID
		outCfg, berr := buildServerOutboundWithStrategy(tag, extraSrv, st.routeIPv6())
		if berr != nil {
			return nil, fmt.Errorf("extra outbound %s: %w", tag, berr)
		}
		extraOuts = append(extraOuts, outCfg)
		validExtraTags[tag] = true
	}

	dnsApp, blockDomainRules := buildDNSAndRoutingInputs(st, srv, listsDir)
	dnsOut := buildDNSOutbound("dns-out", blockDomainRules, st.DnsDirect, dnsApp)
	routerApp := buildRouterConfigWithExtras(st, srv, listsDir, validExtraTags)

	tproxyMode := internet.SocketConfig_TProxy
	tproxyNets := []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}
	if opt.UseRedirect {
		tproxyMode = internet.SocketConfig_Redirect
		tproxyNets = []xnet.Network{xnet.Network_TCP}
	}

	inbounds := []*core.InboundHandlerConfig{
		buildDokodemoInbound("in-tproxy", TProxyPort, tproxyNets, tproxyMode, true),
		buildDokodemoInbound("in-dev-proxy", DevProxyPort, tproxyNets, tproxyMode, true),
		buildDNSInbound("in-dns", DNSListenPort, false),
	}
	if !st.routerIPv6Off {
		inbounds = append(inbounds, buildDNSInbound("in-dns6", DNSListenPort, true))
	}

	return &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{
				ErrorLogType:  applog.LogType_Console,
				ErrorLogLevel: clog.Severity_Warning,
				AccessLogType: applog.LogType_None,
			}),
			serial.ToTypedMessage(&appdispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&apppolicy.Config{
				System: &apppolicy.SystemPolicy{
					Stats: &apppolicy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
			serial.ToTypedMessage(&appstats.Config{}),
			serial.ToTypedMessage(dnsApp),
			serial.ToTypedMessage(routerApp),
		},
		Inbound:  inbounds,
		Outbound: append([]*core.OutboundHandlerConfig{proxyOut, directOut, blockOut, dnsOut}, extraOuts...),
	}, nil
}

func collectExtraOutboundServers(st *State) []*ServerNode {
	if st == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []*ServerNode
	addID := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		if srv := st.FindServer(id); srv != nil {
			seen[id] = true
			out = append(out, srv)
		}
	}
	for _, rt := range st.Routes {
		if rt.On && rt.Out == "server" && rt.ServerID != "" {
			addID(rt.ServerID)
		}
	}
	for _, rawMode := range st.DevModes {
		mode, sid := parseDevModeValue(rawMode)
		if mode == "server" && sid != "" {
			addID(sid)
		}
	}
	return out
}

func buildDokodemoInbound(tag string, port uint16, nets []xnet.Network, mode internet.SocketConfig_TProxyMode, sniff bool) *core.InboundHandlerConfig {
	rc := &proxyman.ReceiverConfig{
		PortList:                   &xnet.PortList{Range: []*xnet.PortRange{{From: uint32(port), To: uint32(port)}}},
		Listen:                     xnet.NewIPOrDomain(xnet.AnyIP),
		ReceiveOriginalDestination: true,
		StreamSettings: &internet.StreamConfig{
			SocketSettings: &internet.SocketConfig{
				Tproxy:                     mode,
				ReceiveOriginalDestAddress: mode == internet.SocketConfig_TProxy,
			},
		},
	}
	if sniff {
		rc.SniffingSettings = &proxyman.SniffingConfig{
			Enabled:             true,
			DestinationOverride: []string{"http", "tls", "quic"},
		}
	}
	return &core.InboundHandlerConfig{
		Tag:              tag,
		ReceiverSettings: serial.ToTypedMessage(rc),
		ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
			AllowedNetworks: nets,
			FollowRedirect:  true,
		}),
	}
}

func buildDNSInbound(tag string, port uint16, ipv6 bool) *core.InboundHandlerConfig {
	listen := xnet.AnyIP
	if ipv6 {
		listen = xnet.AnyIPv6
	}
	rc := &proxyman.ReceiverConfig{
		PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: uint32(port), To: uint32(port)}}},
		Listen:   xnet.NewIPOrDomain(listen),
	}
	if ipv6 {
		rc.StreamSettings = &internet.StreamConfig{SocketSettings: &internet.SocketConfig{V6Only: true}}
	}
	return &core.InboundHandlerConfig{
		Tag:              tag,
		ReceiverSettings: serial.ToTypedMessage(rc),
		ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
			AllowedNetworks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
			FollowRedirect:  true,
			RewriteAddress:  xnet.NewIPOrDomain(xnet.IPAddress([]byte{1, 1, 1, 1})),
			RewritePort:     53,
		}),
	}
}

func serverDomainStrategy(ipv6 bool) internet.DomainStrategy {
	if ipv6 {
		return internet.DomainStrategy_USE_IP
	}
	return internet.DomainStrategy_USE_IP4
}

func buildDirectOutbound(tag string, ipv6 bool) *core.OutboundHandlerConfig {
	ds := serverDomainStrategy(ipv6)
	return &core.OutboundHandlerConfig{
		Tag: tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			StreamSettings: &internet.StreamConfig{
				SocketSettings: &internet.SocketConfig{Mark: OutboundMark},
			},
		}),
		ProxySettings: serial.ToTypedMessage(&freedom.Config{DomainStrategy: ds}),
	}
}

func buildBlockOutbound(tag string) *core.OutboundHandlerConfig {
	lvl := clog.Severity_Unknown
	return &core.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{}),
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{
				{
					Action:   freedom.RuleAction_Block,
					Delay:    &freedom.Range{Min: 0, Max: 0},
					LogLevel: &lvl,
				},
			},
		}),
	}
}

func hasLocalRouterDNS() bool {
	if _, err := os.Stat("/etc/openwrt_release"); err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:53", 30*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func buildLocalLANRules() []*geodata.DomainRule {
	var out []*geodata.DomainRule
	for _, expr := range []string{
		"domain:lan",
		"domain:local",
		"domain:home.arpa",
		"domain:internal",
		"domain:localhost",
		"domain:in-addr.arpa",
		"domain:ip6.arpa",
		"regexp:^[^.]+$",
	} {
		if dr, err := geodata.ParseDomainRule(expr, geodata.Domain_Domain); err == nil && dr != nil {
			out = append(out, dr)
		}
	}
	return out
}

func buildDNSOutbound(tag string, blockDomains []*geodata.DomainRule, rawDirectDNS string, plan *appdns.Config) *core.OutboundHandlerConfig {
	var rules []*proxydns.DNSRuleConfig
	// dns-out умеет пересылать напрямую только обычный UDP, зашифрованный адрес молча подменять сторонним UDP нельзя
	rewriteIP := []byte{127, 0, 0, 1}
	ep := resolveDirectDNSEndpoint(rawDirectDNS)
	ip := ep.GetAddress().GetIp()
	canForward := len(ip) != 0
	if hasLocalRouterDNS() {
		canForward = canForward || strings.EqualFold(ep.GetAddress().GetDomain(), "localhost")
		if lanRules := buildLocalLANRules(); len(lanRules) > 0 {
			rules = append(rules, &proxydns.DNSRuleConfig{
				Action: proxydns.RuleAction_Direct,
				Domain: lanRules,
			})
		}
	} else if canForward {
		rewriteIP = ip
	}
	if len(blockDomains) > 0 {
		rules = append(rules, &proxydns.DNSRuleConfig{
			Action: proxydns.RuleAction_Return,
			Domain: blockDomains,
			RCode:  3, // NXDOMAIN
		})
	}
	// перехват обслуживает A и AAAA, на SVCB (64) и HTTPS (65) отдаём пустой ответ, остальные типы для прокси-зон закрываем REFUSED
	rules = append(rules,
		&proxydns.DNSRuleConfig{Action: proxydns.RuleAction_Hijack, QType: []int32{1, 28}},
		&proxydns.DNSRuleConfig{Action: proxydns.RuleAction_Return, QType: []int32{64, 65}},
	)
	for _, ns := range plan.NameServer {
		rule := &proxydns.DNSRuleConfig{
			Domain: ns.Domain,
			Action: proxydns.RuleAction_Return,
			RCode:  5,
		}
		if ns.Tag == "dns-direct" && canForward {
			rule.Action = proxydns.RuleAction_Direct
			rule.RCode = 0
		}
		rules = append(rules, rule)
	}
	return &core.OutboundHandlerConfig{
		Tag: tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			StreamSettings: &internet.StreamConfig{
				SocketSettings: &internet.SocketConfig{Mark: OutboundMark},
			},
		}),
		ProxySettings: serial.ToTypedMessage(&proxydns.Config{
			Rule: rules,
			RewriteServer: &xnet.Endpoint{
				Network: xnet.Network_UDP,
				Address: xnet.NewIPOrDomain(xnet.IPAddress(rewriteIP)),
				Port:    53,
			},
		}),
	}
}

func computeRoutingPlanSignature(st *State, srv *ServerNode) string {
	if st == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "flags=%04x;v6=%t;v6off=%t;final=%s;dp=%s;dd=%s;hj=%t;",
		computeRoutingEngineFlags(st), st.routeIPv6(), st.routerIPv6Off,
		st.FinalOut, strings.TrimSpace(st.DnsProxy), strings.TrimSpace(st.DnsDirect), st.HijackDns)

	addrs := collectServerAddresses(st, srv)
	normAddrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if n := normalizeHookServerHost(a); n != "" {
			normAddrs = append(normAddrs, n)
		}
	}
	sort.Strings(normAddrs)
	sb.WriteString("addrs=")
	sb.WriteString(strings.Join(normAddrs, ","))
	sb.WriteByte(';')

	sb.WriteString("extras=")
	for _, ex := range collectExtraOutboundServers(st) {
		fmt.Fprintf(&sb, "%s:%s:%t,", ex.ID, sameServerKey(ex), ex.NamesFallback)
	}
	sb.WriteByte(';')

	sb.WriteString("devs=")
	for _, dev := range DiscoverLANDevices(st) {
		if dev.Mode == "server" && dev.ServerID != "" && dev.IP != "" {
			fmt.Fprintf(&sb, "%s->%s(%s),", dev.IP, dev.ServerID, dev.Name)
		}
	}
	sb.WriteByte(';')

	sb.WriteString("routes=")
	for _, r := range st.Routes {
		var devIPs []string
		if len(r.Devices) > 0 {
			devIPs = ResolveDeviceTargetIPs(st, r.Devices)
		}
		fmt.Fprintf(&sb, "[%s|%s|%s|%s|%s|%s|%s|%t|%t|%s|%s|%s]",
			r.ID, r.Kind, r.PresetID, r.Name, r.Target, r.Out, r.ServerID,
			r.On, r.AllTraffic, r.Network, strings.TrimSpace(r.Ports), strings.Join(devIPs, ","))
	}
	return sb.String()
}

// HotReloadRoutingAndDNS updates DNS rules, ad-blocking DNS outbound, secondary server outbounds, and router rules in-place without restarting Xray.
func HotReloadRoutingAndDNS(inst *core.Instance, st *State, listsDir string) error {
	return HotReloadRoutingAndDNSWithSock(inst, st, listsDir, "")
}

func HotReloadRoutingAndDNSWithSock(inst *core.Instance, st *State, listsDir, sockPath string) error {
	return hotReloadRoutingAndDNSInternal(inst, st, listsDir, sockPath, false)
}

func hotReloadRoutingAndDNSInternal(inst *core.Instance, st *State, listsDir, sockPath string, skipHook bool) error {
	if inst == nil || st == nil {
		return errors.New("hot-reload: nil instance or state")
	}
	st.normalize()
	if err := validateProxyDNS(st.DnsProxy); err != nil {
		return err
	}
	if sockPath != "" {
		ApplyPingsCache(st, sockPath)
	}
	if !skipHook {
		if _, err := ConfigureRoutingEngineChecked(st); err != nil {
			return err
		}
	}
	listsDir = EffectiveListsDir(listsDir)
	if err := EnsureListsDir(listsDir); err != nil {
		return err
	}
	os.Setenv("xray.location.asset", listsDir)

	srv := st.ActiveServer()
	if srv == nil {
		srv = st.BestOrFirstServer()
	}

	ohm, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	createHandler := func(cfg *core.OutboundHandlerConfig) (outbound.Handler, error) {
		raw, err := core.CreateObject(inst, cfg)
		if err != nil {
			return nil, err
		}
		h, ok := raw.(outbound.Handler)
		if !ok || h == nil {
			return nil, errors.New("hot-reload: invalid outbound handler object")
		}
		return h, nil
	}

	validExtraTags := map[string]bool{}
	extraHandlers := map[string]outbound.Handler{}
	closeExtraHandlers := func() {
		for _, eh := range extraHandlers {
			_ = eh.Close()
		}
	}
	for _, extraSrv := range collectExtraOutboundServers(st) {
		tag := "srv_" + extraSrv.ID
		outCfg, berr := buildServerOutboundWithStrategy(tag, extraSrv, st.routeIPv6())
		if berr != nil {
			closeExtraHandlers()
			return fmt.Errorf("hot-reload: build %s: %w", tag, berr)
		}
		if ohm != nil {
			h, herr := createHandler(outCfg)
			if herr != nil {
				closeExtraHandlers()
				return fmt.Errorf("hot-reload: create %s: %w", tag, herr)
			}
			extraHandlers[tag] = h
		}
		validExtraTags[tag] = true
	}

	dnsApp, blockDomainRules := buildDNSAndRoutingInputs(st, srv, listsDir)
	dnsOutCfg := buildDNSOutbound("dns-out", blockDomainRules, st.DnsDirect, dnsApp)
	directCfg := buildDirectOutbound("direct", st.routeIPv6())
	routerCfg := buildRouterConfigWithExtras(st, srv, listsDir, validExtraTags)

	var dnsOutHandler, directHandler outbound.Handler
	if ohm != nil {
		var err error
		dnsOutHandler, err = createHandler(dnsOutCfg)
		if err != nil {
			closeExtraHandlers()
			return fmt.Errorf("hot-reload: build dns-out: %w", err)
		}
		directHandler, err = createHandler(directCfg)
		if err != nil {
			_ = dnsOutHandler.Close()
			closeExtraHandlers()
			return fmt.Errorf("hot-reload: build direct: %w", err)
		}
	}

	ctx := context.Background()
	var retired []outbound.Handler
	type rollbackEntry struct {
		tag string
		old outbound.Handler
		cur outbound.Handler
	}
	var swapped []rollbackEntry
	rollbackSwapped := func() {
		if ohm == nil {
			return
		}
		for i := len(swapped) - 1; i >= 0; i-- {
			sw := swapped[i]
			_ = ohm.RemoveHandler(ctx, sw.tag)
			if sw.cur != nil {
				_ = sw.cur.Close()
			}
			if sw.old != nil {
				_ = ohm.AddHandler(ctx, sw.old)
			}
		}
	}

	if ohm != nil {
		installPrepared := func(tag string, h outbound.Handler) error {
			old := ohm.GetHandler(tag)
			_ = ohm.RemoveHandler(ctx, tag)
			if err := ohm.AddHandler(ctx, h); err != nil {
				_ = ohm.RemoveHandler(ctx, tag)
				_ = h.Close()
				if old != nil {
					_ = ohm.AddHandler(ctx, old)
				}
				return err
			}
			swapped = append(swapped, rollbackEntry{tag: tag, old: old, cur: h})
			if old != nil {
				retired = append(retired, old)
			}
			return nil
		}

		if err := installPrepared("dns-out", dnsOutHandler); err != nil {
			_ = directHandler.Close()
			closeExtraHandlers()
			return fmt.Errorf("hot-reload: replace dns-out: %w", err)
		}
		if err := installPrepared("direct", directHandler); err != nil {
			closeExtraHandlers()
			rollbackSwapped()
			return fmt.Errorf("hot-reload: replace direct: %w", err)
		}
		for tag, eh := range extraHandlers {
			if err := installPrepared(tag, eh); err != nil {
				for remTag, remH := range extraHandlers {
					if remTag != tag {
						already := false
						for _, sw := range swapped {
							if sw.tag == remTag {
								already = true
								break
							}
						}
						if !already {
							_ = remH.Close()
						}
					}
				}
				rollbackSwapped()
				return fmt.Errorf("hot-reload: replace %s: %w", tag, err)
			}
		}
	}

	if rt, ok := inst.GetFeature(routing.RouterType()).(*approuter.Router); ok && rt != nil {
		if err := rt.ReloadRules(routerCfg, false); err != nil {
			rollbackSwapped()
			return err
		}
	}

	if dc, ok := inst.GetFeature(fdns.ClientType()).(*appdns.DNS); ok && dc != nil {
		if err := dc.Reload(dnsApp); err != nil {
			rollbackSwapped()
			return err
		}
	}

	if ohm != nil {
		for _, h := range ohm.ListHandlers(ctx) {
			if h == nil {
				continue
			}
			t := h.Tag()
			if strings.HasPrefix(t, "srv_") && !validExtraTags[t] {
				_ = ohm.RemoveHandler(ctx, t)
				retired = append(retired, h)
			}
		}
	}
	for _, old := range retired {
		h := old
		go func() { _ = h.Close() }()
	}
	return nil
}

func buildProxySenderSettings(stream *internet.StreamConfig, srv *ServerNode, ipv6 bool) *serial.TypedMessage {
	sc := &proxyman.SenderConfig{StreamSettings: stream}
	if srv != nil && srv.NamesFallback {
		sc.TargetStrategy = serverDomainStrategy(ipv6)
	}
	return serial.ToTypedMessage(sc)
}

func buildServerOutbound(tag string, srv *ServerNode) (*core.OutboundHandlerConfig, error) {
	return buildServerOutboundWithStrategy(tag, srv, false)
}

func buildServerOutboundWithStrategy(tag string, srv *ServerNode, ipv6 bool) (*core.OutboundHandlerConfig, error) {
	switch strings.ToUpper(srv.Proto) {
	case "VLESS":
		return buildVLESSOutbound(tag, srv, ipv6)
	case "HY2", "HYSTERIA2":
		return buildHy2Outbound(tag, srv, ipv6)
	case "AWG", "WIREGUARD":
		return buildAWGOutbound(tag, srv, ipv6)
	default:
		return nil, fmt.Errorf("неизвестный протокол сервера: %s", srv.Proto)
	}
}

// parseVLESSEncryption splits Xray's mlkem768x25519plus string into vless.Account fields.
func parseVLESSEncryption(raw string) (enc string, xorMode, seconds uint32, padding string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") {
		return "none", 0, 0, "", nil
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return "", 0, 0, "", fmt.Errorf("VLESS: неподдерживаемое шифрование %q", raw)
	}
	switch parts[1] {
	case "native":
		xorMode = 0
	case "xorpub":
		xorMode = 1
	case "random":
		xorMode = 2
	default:
		return "", 0, 0, "", fmt.Errorf("VLESS: неизвестный режим шифрования %q", parts[1])
	}
	switch parts[2] {
	case "1rtt":
		seconds = 0
	case "0rtt":
		seconds = 1
	default:
		return "", 0, 0, "", fmt.Errorf("VLESS: неизвестный режим RTT %q", parts[2])
	}
	var padParts, keyParts []string
	for _, r := range parts[3:] {
		if len(keyParts) == 0 && len(r) < 20 {
			if r == "" {
				return "", 0, 0, "", errors.New("VLESS: пустой сегмент в encryption")
			}
			padParts = append(padParts, r)
			continue
		}
		b, derr := base64.RawURLEncoding.DecodeString(r)
		if derr != nil || (len(b) != 32 && len(b) != 1184) {
			return "", 0, 0, "", errors.New("VLESS: некорректный ключ шифрования")
		}
		keyParts = append(keyParts, r)
	}
	if len(keyParts) == 0 {
		return "", 0, 0, "", errors.New("VLESS: отсутствует ключ шифрования")
	}
	return strings.Join(keyParts, "."), xorMode, seconds, strings.Join(padParts, "."), nil
}

func buildVLESSOutbound(tag string, srv *ServerNode, ipv6 bool) (*core.OutboundHandlerConfig, error) {
	sockOpt := &internet.SocketConfig{
		Mark:           OutboundMark,
		DomainStrategy: serverDomainStrategy(ipv6),
	}
	stream := &internet.StreamConfig{
		ProtocolName:   "tcp",
		SocketSettings: sockOpt,
	}

	netType := strings.ToLower(strings.TrimSpace(srv.Transport))
	switch netType {
	case "", "tcp", "raw":
		netType = "tcp"
		stream.ProtocolName = "tcp"
		if strings.EqualFold(srv.HeaderType, "http") {
			req := &httpheader.RequestConfig{
				Uri: []string{firstNonEmpty(srv.XHTTPPath, "/")},
				Header: []*httpheader.Header{
					{Name: "Host", Value: []string{firstNonEmpty(srv.XHTTPHost, srv.Address)}},
					{Name: "User-Agent", Value: []string{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}},
					{Name: "Accept-Encoding", Value: []string{"gzip, deflate"}},
					{Name: "Connection", Value: []string{"keep-alive"}},
					{Name: "Pragma", Value: []string{"no-cache"}},
				},
			}
			if srv.HTTPMethod != "" {
				req.Method = &httpheader.Method{Value: srv.HTTPMethod}
			}
			stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
				ProtocolName: "tcp",
				Settings: serial.ToTypedMessage(&transtcp.Config{
					HeaderSettings: serial.ToTypedMessage(&httpheader.Config{
						Request:  req,
						Response: &httpheader.ResponseConfig{},
					}),
				}),
			})
		}

	case "xhttp", "splithttp":
		netType = "xhttp"
		stream.ProtocolName = "splithttp"
		shCfg := &splithttp.Config{
			Host: firstNonEmpty(srv.XHTTPHost, srv.SNI),
			Path: firstNonEmpty(srv.XHTTPPath, "/"),
			Mode: firstNonEmpty(srv.XHTTPMode, "auto"),
			Xmux: defaultXHTTPXmux(),
		}
		applyXHTTPExtra(shCfg, srv.XHTTPExtra)
		stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
			ProtocolName: "splithttp",
			Settings:     serial.ToTypedMessage(shCfg),
		})

	case "grpc":
		stream.ProtocolName = "grpc"
		stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
			ProtocolName: "grpc",
			Settings: serial.ToTypedMessage(&transgrpc.Config{
				ServiceName: srv.ServiceName,
				MultiMode:   srv.MultiMode,
				Authority:   srv.Authority,
			}),
		})

	case "ws", "websocket":
		netType = "ws"
		stream.ProtocolName = "websocket"
		stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
			ProtocolName: "websocket",
			Settings: serial.ToTypedMessage(&transws.Config{
				Path: firstNonEmpty(srv.WSPath, "/"),
				Host: firstNonEmpty(srv.WSHost, srv.SNI),
				Ed:   srv.EarlyData,
			}),
		})

	case "httpupgrade":
		stream.ProtocolName = "httpupgrade"
		stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
			ProtocolName: "httpupgrade",
			Settings: serial.ToTypedMessage(&transhu.Config{
				Path: firstNonEmpty(srv.WSPath, "/"),
				Host: firstNonEmpty(srv.WSHost, srv.SNI),
				Ed:   srv.EarlyData,
			}),
		})

	case "kcp", "mkcp":
		netType = "kcp"
		stream.ProtocolName = "mkcp"
		stream.TransportSettings = append(stream.TransportSettings, &internet.TransportConfig{
			ProtocolName: "mkcp",
			Settings: serial.ToTypedMessage(&transkcp.Config{
				Mtu: srv.KCPMTU,
				Tti: srv.KCPTTI,
			}),
		})
		masks, err := buildLegacyKCPMasks(srv.HeaderType, srv.KCPSeed)
		if err != nil {
			return nil, err
		}
		stream.Udpmasks = append(stream.Udpmasks, masks...)

	default:
		return nil, fmt.Errorf("VLESS: неизвестный транспорт %s", srv.Transport)
	}

	switch srv.Security {
	case "reality":
		pub, ok := decodeKeyBytes(srv.RealityPBK)
		if !ok || len(pub) != 32 {
			return nil, errors.New("VLESS Reality: некорректный pbk (ожидается 32 байта)")
		}
		sid, err := decodeRealityShortID(srv.RealitySID)
		if err != nil {
			return nil, err
		}
		spiderX, spiderY := parseRealitySpider(srv.RealitySPX)
		rc := &reality.Config{
			Fingerprint: realityFingerprint(srv.FP),
			ServerName:  srv.SNI,
			PublicKey:   pub,
			ShortId:     sid,
			SpiderX:     spiderX,
			SpiderY:     spiderY,
		}
		if srv.RealityPQV != "" {
			if pqv, ok := decodeKeyBytes(srv.RealityPQV); ok && len(pqv) == 1952 {
				rc.Mldsa65Verify = pqv
			}
		}
		tm := serial.ToTypedMessage(rc)
		stream.SecurityType = tm.Type
		stream.SecuritySettings = []*serial.TypedMessage{tm}

	case "tls":
		tc, err := buildTLSProto(srv, netType)
		if err != nil {
			return nil, err
		}
		tm := serial.ToTypedMessage(tc)
		stream.SecurityType = tm.Type
		stream.SecuritySettings = []*serial.TypedMessage{tm}
	}

	enc, xorMode, encSeconds, encPadding, err := parseVLESSEncryption(srv.Encryption)
	if err != nil {
		return nil, err
	}
	flow := srv.Flow
	if netType != "tcp" {
		flow = ""
	}
	acc := &vless.Account{
		Id:         srv.UUID,
		Flow:       flow,
		Encryption: enc,
		XorMode:    xorMode,
		Seconds:    encSeconds,
		Padding:    encPadding,
	}
	outCfg := &vlessout.Config{
		Vnext: &protocol.ServerEndpoint{
			Address: xnet.NewIPOrDomain(xnet.ParseAddress(srv.Address)),
			Port:    uint32(srv.Port),
			User:    &protocol.User{Account: serial.ToTypedMessage(acc)},
		},
	}
	return &core.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: buildProxySenderSettings(stream, srv, ipv6),
		ProxySettings:  serial.ToTypedMessage(outCfg),
	}, nil
}

func buildHy2Outbound(tag string, srv *ServerNode, ipv6 bool) (*core.OutboundHandlerConfig, error) {
	tc, err := buildTLSProto(srv, "hysteria")
	if err != nil {
		return nil, err
	}
	tc.Fingerprint = ""
	if len(tc.NextProtocol) == 0 {
		tc.NextProtocol = []string{"h3"}
	}
	tmTLS := serial.ToTypedMessage(tc)

	stream := &internet.StreamConfig{
		ProtocolName:     "hysteria",
		SecurityType:     tmTLS.Type,
		SecuritySettings: []*serial.TypedMessage{tmTLS},
		TransportSettings: []*internet.TransportConfig{
			{
				ProtocolName: "hysteria",
				Settings: serial.ToTypedMessage(&transhy.Config{
					Auth:           srv.Hy2Auth,
					UdpIdleTimeout: 60,
				}),
			},
		},
		SocketSettings: &internet.SocketConfig{
			Mark:           OutboundMark,
			DomainStrategy: serverDomainStrategy(ipv6),
		},
	}

	upBps := parseBandwidthBps(srv.Hy2Up)
	downBps := parseBandwidthBps(srv.Hy2Down)
	if upBps > 0 || downBps > 0 {
		stream.QuicParams = &internet.QuicParams{
			BbrProfile: "standard",
			BrutalUp:   upBps,
			BrutalDown: downBps,
		}
	}

	// Order matters: NewFinalMask reverses Udpmasks so udphop (last here) sits on the wire as index 0.
	if srv.Hy2Obfs == "salamander" && srv.Hy2ObfsPass != "" {
		stream.Udpmasks = append(stream.Udpmasks, serial.ToTypedMessage(&salamander.Config{
			Password: srv.Hy2ObfsPass,
		}))
	}
	if ports := parsePortHopList(srv.Hy2MPort); len(ports) > 0 {
		intMin, intMax := parseHopInterval(srv.Hy2HopInt)
		stream.Udpmasks = append(stream.Udpmasks, serial.ToTypedMessage(&udphop.Config{
			Local:       true,
			Remote:      true,
			IntervalMin: intMin,
			IntervalMax: intMax,
			RemotePorts: ports,
		}))
	}

	outCfg := &proxyhy.ClientConfig{
		Server: &protocol.ServerEndpoint{
			Address: xnet.NewIPOrDomain(xnet.ParseAddress(srv.Address)),
			Port:    uint32(srv.Port),
		},
	}
	return &core.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: buildProxySenderSettings(stream, srv, ipv6),
		ProxySettings:  serial.ToTypedMessage(outCfg),
	}, nil
}

func buildAWGOutbound(tag string, srv *ServerNode, ipv6 bool) (*core.OutboundHandlerConfig, error) {
	privHex, err := wgKeyToHex(srv.WGPrivKey)
	if err != nil {
		return nil, fmt.Errorf("AWG PrivateKey: %w", err)
	}
	pubHex, err := wgKeyToHex(srv.WGPubKey)
	if err != nil {
		return nil, fmt.Errorf("AWG PublicKey: %w", err)
	}
	var pskHex string
	if srv.WGPSK != "" {
		pskHex, err = wgKeyToHex(srv.WGPSK)
		if err != nil {
			return nil, fmt.Errorf("AWG PresharedKey: %w", err)
		}
	}
	mtu := srv.WGMTU
	if mtu <= 0 {
		mtu = 1420
	}
	var ka string
	if srv.WGKeepAlive > 0 {
		ka = strconv.FormatUint(uint64(srv.WGKeepAlive), 10)
	}
	addrs := srv.WGAddresses
	if len(addrs) == 0 {
		addrs = []string{"10.66.66.2/32"}
	}
	ep := net.JoinHostPort(srv.Address, strconv.Itoa(int(srv.Port)))

	dev := &wireguard.DeviceConfig{
		SecretKey:   privHex,
		Endpoint:    addrs,
		Mtu:         mtu,
		IsClient:    true,
		NoKernelTun: true,
		DNS:         srv.WGDNS,
		Amnezia:     srv.WGAmnezia,
		Peers: []*wireguard.PeerConfig{
			{
				PublicKey:    pubHex,
				PreSharedKey: pskHex,
				Endpoint:     ep,
				KeepAlive:    ka,
				AllowedIps:   []string{"0.0.0.0/0", "::/0"},
			},
		},
	}
	stream := &internet.StreamConfig{
		ProtocolName: "tcp",
		SocketSettings: &internet.SocketConfig{
			Mark:           OutboundMark,
			DomainStrategy: serverDomainStrategy(ipv6),
		},
	}
	return &core.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: buildProxySenderSettings(stream, srv, ipv6),
		ProxySettings:  serial.ToTypedMessage(dev),
	}, nil
}

func buildTLSProto(srv *ServerNode, netType string) (*transtls.Config, error) {
	tc := &transtls.Config{
		ServerName:  firstNonEmpty(srv.SNI, srv.Address),
		Fingerprint: srv.FP,
	}
	if srv.ALPN != "" {
		for _, a := range strings.Split(srv.ALPN, ",") {
			if a = strings.TrimSpace(a); a != "" {
				tc.NextProtocol = append(tc.NextProtocol, a)
			}
		}
	}
	// WebSocket and HTTPUpgrade break if h2 is negotiated via shared "h2,http/1.1" ALPN.
	if (netType == "ws" || netType == "httpupgrade") &&
		len(tc.NextProtocol) == 2 && tc.NextProtocol[0] == "h2" && tc.NextProtocol[1] == "http/1.1" {
		tc.NextProtocol = []string{"http/1.1"}
	}
	if srv.CertPinHex != "" {
		b, err := hex.DecodeString(srv.CertPinHex)
		if err != nil || len(b) != 32 {
			return nil, errors.New("TLS: некорректный SHA256 отпечаток сертификата")
		}
		tc.PinnedPeerCertSha256 = [][]byte{b}
	}
	if srv.AllowInsecure {
		tc.VerifyPeerCertByName = []string{"*"}
	} else if srv.VerifyPeerName != "" {
		for _, v := range strings.Split(srv.VerifyPeerName, ",") {
			if v = strings.TrimSpace(v); v != "" {
				tc.VerifyPeerCertByName = append(tc.VerifyPeerCertByName, v)
			}
		}
	}
	return tc, nil
}

func buildLegacyKCPMasks(headerType, seed string) ([]*serial.TypedMessage, error) {
	h := strings.ToLower(strings.TrimSpace(headerType))
	if h == "wechat-video" {
		h = "wechat"
	}
	s := strings.TrimSpace(seed)
	if (h == "" || h == "none") && s == "" {
		return nil, nil
	}
	var out []*serial.TypedMessage
	if s != "" {
		out = append(out, serial.ToTypedMessage(&mkcpaes.Config{Password: s}))
	} else {
		out = append(out, serial.ToTypedMessage(&mkcporig.Config{}))
	}
	if h != "" && h != "none" {
		switch h {
		case "dns":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 0, Domain: "www.baidu.com"}))
		case "dtls":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 1}))
		case "srtp":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 2}))
		case "utp":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 3}))
		case "wechat":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 4}))
		case "wireguard":
			out = append(out, serial.ToTypedMessage(&mkcpheader.Config{ID: 5}))
		default:
			return nil, fmt.Errorf("mKCP: неизвестный headerType %q", headerType)
		}
	}
	return out, nil
}

func defaultXHTTPXmux() *splithttp.XmuxConfig {
	return &splithttp.XmuxConfig{
		MaxConnections:   &splithttp.RangeConfig{From: 4, To: 4},
		HMaxRequestTimes: &splithttp.RangeConfig{From: 600, To: 900},
		HMaxReusableSecs: &splithttp.RangeConfig{From: 1800, To: 3000},
	}
}

func applyXHTTPExtra(cfg *splithttp.Config, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m == nil {
		return
	}
	if r := parseSplitHTTPRange(m["xPaddingBytes"]); r != nil {
		cfg.XPaddingBytes = r
	}
	if b, ok := m["noGRPCHeader"].(bool); ok {
		cfg.NoGRPCHeader = b
	}
	if b, ok := m["noSSEHeader"].(bool); ok {
		cfg.NoSSEHeader = b
	}
	if r := parseSplitHTTPRange(m["scMaxEachPostBytes"]); r != nil {
		cfg.ScMaxEachPostBytes = r
	}
	if r := parseSplitHTTPRange(m["scMinPostsIntervalMs"]); r != nil {
		cfg.ScMinPostsIntervalMs = r
	}
	if f, ok := m["scMaxBufferedPosts"].(float64); ok && f > 0 {
		cfg.ScMaxBufferedPosts = int64(f)
	}
	if xm, ok := m["xmux"].(map[string]interface{}); ok && len(xm) > 0 {
		_, hasConc := xm["maxConcurrency"]
		_, hasConn := xm["maxConnections"]
		_, hasHReq := xm["hMaxRequestTimes"]
		_, hasHSec := xm["hMaxReusableSecs"]
		xc := &splithttp.XmuxConfig{
			MaxConcurrency:   parseSplitHTTPRange(xm["maxConcurrency"]),
			MaxConnections:   parseSplitHTTPRange(xm["maxConnections"]),
			CMaxReuseTimes:   parseSplitHTTPRange(xm["cMaxReuseTimes"]),
			HMaxRequestTimes: parseSplitHTTPRange(xm["hMaxRequestTimes"]),
			HMaxReusableSecs: parseSplitHTTPRange(xm["hMaxReusableSecs"]),
		}
		if f, ok := xm["hKeepAlivePeriod"].(float64); ok && f > 0 {
			xc.HKeepAlivePeriod = int64(f)
		}
		// maxConnections и maxConcurrency в xray взаимоисключающие
		if xc.MaxConcurrency != nil && xc.MaxConcurrency.To > 0 {
			xc.MaxConnections = nil
		} else if !hasConc && !hasConn {
			xc.MaxConnections = &splithttp.RangeConfig{From: 4, To: 4}
		}
		if !hasHReq {
			xc.HMaxRequestTimes = &splithttp.RangeConfig{From: 600, To: 900}
		}
		if !hasHSec {
			xc.HMaxReusableSecs = &splithttp.RangeConfig{From: 1800, To: 3000}
		}
		cfg.Xmux = xc
	}
}

func parseSplitHTTPRange(v interface{}) *splithttp.RangeConfig {
	switch x := v.(type) {
	case float64:
		n := int32(x)
		if n <= 0 {
			return nil
		}
		return &splithttp.RangeConfig{From: n, To: n}
	case string:
		a, b, ok := strings.Cut(strings.TrimSpace(x), "-")
		from, err1 := strconv.Atoi(strings.TrimSpace(a))
		if err1 != nil || from < 0 {
			return nil
		}
		to := from
		if ok {
			if t, err2 := strconv.Atoi(strings.TrimSpace(b)); err2 == nil && t >= from {
				to = t
			}
		}
		return &splithttp.RangeConfig{From: int32(from), To: int32(to)}
	case map[string]interface{}:
		f1, ok1 := x["from"].(float64)
		f2, ok2 := x["to"].(float64)
		if ok1 && ok2 && int32(f2) >= int32(f1) {
			return &splithttp.RangeConfig{From: int32(f1), To: int32(f2)}
		}
	}
	return nil
}

func parseBandwidthBps(raw string) uint64 {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0
	}
	var numPart, unitPart string
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= '0' && ch <= '9') || ch == '.' {
			numPart += string(ch)
		} else if ch != ' ' && ch != '_' {
			unitPart = strings.TrimSpace(s[i:])
			break
		}
	}
	val, err := strconv.ParseFloat(numPart, 64)
	if err != nil || val <= 0 {
		return 0
	}
	var mult float64 = 1000 * 1000 / 8 // bare number = mbps (bits/s -> bytes/s)
	switch unitPart {
	case "", "m", "mbps":
		mult = 1000 * 1000 / 8
	case "g", "gbps":
		mult = 1000 * 1000 * 1000 / 8
	case "k", "kbps":
		mult = 1000 / 8
	case "b", "bps":
		mult = 1.0 / 8
	case "mb", "mib":
		mult = 1024 * 1024
	case "gb", "gib":
		mult = 1024 * 1024 * 1024
	case "kb", "kib":
		mult = 1024
	}
	bps := uint64(val * mult)
	if bps > 0 && bps < 65536 {
		bps = 65536
	}
	return bps
}

func parseHopInterval(raw string) (int64, int64) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 30, 30
	}
	a, b, hasDash := strings.Cut(s, "-")
	from, err := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
	if err != nil || from <= 0 {
		return 30, 30
	}
	if from < 5 {
		from = 5
	}
	to := from
	if hasDash {
		if t, err2 := strconv.ParseInt(strings.TrimSpace(b), 10, 64); err2 == nil && t > 0 {
			if t < 5 {
				t = 5
			}
			if t >= from {
				to = t
			}
		}
	}
	return from, to
}

func collectServerAddresses(st *State, active *ServerNode) []string {
	seen := map[string]bool{}
	var out []string
	add := func(addr string) {
		addr = strings.TrimSuffix(strings.TrimSpace(addr), ".")
		if addr == "" {
			return
		}
		key := normalizeHookServerHost(addr)
		if key != "" && !seen[key] {
			seen[key] = true
			out = append(out, addr)
		}
	}
	if active != nil {
		add(active.Address)
	}
	for _, n := range st.AllServers() {
		add(n.Address)
	}
	return out
}

func routeDomainRules(rt RouteEntry, _ string) []*geodata.DomainRule {
	if !rt.On || rt.AllTraffic || rt.IsScoped() {
		return nil
	}
	var out []*geodata.DomainRule
	for _, tok := range rt.EffectiveTokens() {
		domExpr, _, _, err := ClassifyRouteToken(tok)
		if err != nil || domExpr == "" {
			continue
		}
		if dr, derr := geodata.ParseDomainRule(domExpr, geodata.Domain_Domain); derr == nil && dr != nil {
			out = append(out, dr)
		}
	}
	return out
}

func splitRouteTargets(raw string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	}) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var builtinDoHBootstrapIPs = map[string][]string{
	"cloudflare-dns.com":        {"1.1.1.1", "1.0.0.1"},
	"one.one.one.one":           {"1.1.1.1", "1.0.0.1"},
	"dns.google":                {"8.8.8.8", "8.8.4.4"},
	"dns.quad9.net":             {"9.9.9.9", "149.112.112.112"},
	"dns.adguard-dns.com":       {"94.140.14.14", "94.140.15.15"},
	"common.dot.dns.yandex.net": {"77.88.8.8", "77.88.8.1"},
}

func buildDNSStaticHosts() []*appdns.Config_HostMapping {
	var out []*appdns.Config_HostMapping
	for _, host := range []string{
		"cloudflare-dns.com",
		"one.one.one.one",
		"dns.google",
		"dns.quad9.net",
		"dns.adguard-dns.com",
		"common.dot.dns.yandex.net",
	} {
		dr, err := geodata.ParseDomainRule("full:"+host, geodata.Domain_Full)
		if err != nil || dr == nil {
			continue
		}
		var ipBytes [][]byte
		for _, ipStr := range builtinDoHBootstrapIPs[host] {
			if ip4 := net.ParseIP(ipStr).To4(); ip4 != nil {
				ipBytes = append(ipBytes, []byte(ip4))
			}
		}
		out = append(out, &appdns.Config_HostMapping{
			Domain: dr,
			Ip:     ipBytes,
		})
	}
	return out
}

func extractCustomDoHHostname(raw string) string {
	v := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(v), "https://") && !strings.HasPrefix(strings.ToLower(v), "h2c://") {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	if _, ok := builtinDoHBootstrapIPs[h]; ok {
		return ""
	}
	return h
}

const (
	defaultDNSTimeoutMs       = 2500
	defaultDNSServeExpiredTTL = 3600
)

func buildDNSAndRoutingInputs(st *State, srv *ServerNode, listsDir string) (*appdns.Config, []*geodata.DomainRule) {
	var serverDirectDomains, blockDomains []*geodata.DomainRule
	seenDirectHost := map[string]bool{}
	addDirectHost := func(host string) {
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" || net.ParseIP(host) != nil || seenDirectHost[host] {
			return
		}
		seenDirectHost[host] = true
		if dr, err := geodata.ParseDomainRule("full:"+host, geodata.Domain_Full); err == nil {
			serverDirectDomains = append(serverDirectDomains, dr)
		}
	}

	// All configured proxy server hostnames (and custom DoH hostnames) resolve directly so hot-swapping or TargetStrategy never loops DNS.
	for _, addr := range collectServerAddresses(st, srv) {
		addDirectHost(addr)
	}
	if customDoH := extractCustomDoHHostname(st.DnsProxy); customDoH != "" {
		addDirectHost(customDoH)
	}

	type dnsGroup struct {
		out     string // direct | proxy
		domains []*geodata.DomainRule
	}
	var groups []dnsGroup

	final := st.FinalOut
	for _, rt := range st.Routes {
		if !rt.On {
			continue
		}
		switch rt.Out {
		case "proxy", "server", "direct", "block":
		default:
			continue // same as buildRouterConfigWithExtras
		}
		// первый безусловный маршрут на весь трафик перекрывает все доменные правила ниже
		if rt.AllTraffic && !rt.IsScoped() {
			final = rt.Out
			break
		}
		drs := routeDomainRules(rt, listsDir)
		if len(drs) == 0 {
			continue
		}
		if rt.Out == "block" {
			blockDomains = append(blockDomains, drs...)
			continue
		}
		side := "direct"
		if rt.Out == "proxy" || rt.Out == "server" {
			side = "proxy"
		}
		if len(groups) > 0 && groups[len(groups)-1].out == side {
			groups[len(groups)-1].domains = append(groups[len(groups)-1].domains, drs...)
		} else {
			groups = append(groups, dnsGroup{out: side, domains: drs})
		}
	}

	directNSAddr := resolveDirectDNSEndpoint(st.DnsDirect)
	proxyNSAddr := resolveProxyDNSEndpoint(st.DnsProxy)

	qs := appdns.QueryStrategy_USE_IP4
	if st.routeIPv6() {
		qs = appdns.QueryStrategy_USE_IP
	}

	var servers []*appdns.NameServer
	var pid uint32 = 1

	// Xray собирает все совпавшие резолверы по порядку: FinalQuery закрывает группу и не пускает AAAA NODATA в мёртвый прокси
	if len(serverDirectDomains) > 0 {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-srv-direct",
			Address:       directNSAddr,
			Domain:        serverDirectDomains,
			SkipFallback:  true,
			FinalQuery:    true,
			QueryStrategy: qs,
			Tag:           "dns-direct",
			TimeoutMs:     defaultDNSTimeoutMs,
			PolicyID:      pid,
		})
		pid++
	}
	for i, g := range groups {
		nsAddr := directNSAddr
		nsTag := "dns-direct"
		if g.out == "proxy" {
			nsAddr = proxyNSAddr
			nsTag = "dns-proxy"
		}
		servers = append(servers, &appdns.NameServer{
			Id:            fmt.Sprintf("ns-r%d-%s", i, g.out),
			Address:       nsAddr,
			Domain:        g.domains,
			SkipFallback:  true,
			FinalQuery:    true,
			QueryStrategy: qs,
			Tag:           nsTag,
			TimeoutMs:     defaultDNSTimeoutMs,
			PolicyID:      pid,
		})
		pid++
	}

	if final != "direct" {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-default",
			Address:       proxyNSAddr,
			QueryStrategy: qs,
			Tag:           "dns-proxy",
			TimeoutMs:     defaultDNSTimeoutMs,
			PolicyID:      pid,
		})
	} else {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-default",
			Address:       directNSAddr,
			QueryStrategy: qs,
			Tag:           "dns-direct",
			TimeoutMs:     defaultDNSTimeoutMs,
			PolicyID:      pid,
		})
	}

	return &appdns.Config{
		Tag:             "dns-internal",
		QueryStrategy:   qs,
		ServeStale:      true,
		ServeExpiredTTL: defaultDNSServeExpiredTTL,
		StaticHosts:     buildDNSStaticHosts(),
		NameServer:      servers,
	}, blockDomains
}

func resolveDirectDNSEndpoint(raw string) *xnet.Endpoint {
	v := strings.TrimSpace(raw)
	switch {
	case v == "" || strings.EqualFold(v, "dhcp") || strings.Contains(strings.ToLower(v), "провайдер"):
		v = DetectISPDNS()
	case strings.Contains(v, " "):
		v = strings.Fields(v)[0]
	}
	if ip := net.ParseIP(v); ip != nil {
		return &xnet.Endpoint{
			Network: xnet.Network_UDP,
			Address: xnet.NewIPOrDomain(xnet.IPAddress(ip)),
			Port:    53,
		}
	}
	return &xnet.Endpoint{
		Network: xnet.Network_UDP,
		Address: xnet.NewIPOrDomain(xnet.DomainAddress(v)),
		Port:    53,
	}
}

// localhost и +local в Xray идут мимо диспетчера и игнорируют тег dns-proxy
func validateProxyDNS(raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" || net.ParseIP(v) != nil {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return errors.New("dnsProxy: некорректный адрес DNS")
	}
	if strings.EqualFold(u.String(), "localhost") || strings.HasSuffix(strings.ToLower(u.Scheme), "+local") {
		return errors.New("dnsProxy: localhost и +local обходят прокси; укажите IP или DNS без +local")
	}
	return nil
}

func resolveProxyDNSEndpoint(raw string) *xnet.Endpoint {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = "https://1.1.1.1/dns-query"
	}
	if ip := net.ParseIP(v); ip != nil {
		// Use TCP DNS over tunnel when user enters a bare IP like 1.1.1.1 (works over raw VLESS without UDP).
		v = "tcp://" + net.JoinHostPort(ip.String(), "53")
	}
	return &xnet.Endpoint{
		Network: xnet.Network_UDP,
		Address: xnet.NewIPOrDomain(xnet.DomainAddress(v)),
		Port:    53,
	}
}

func buildRouterConfig(st *State, srv *ServerNode, listsDir string) *approuter.Config {
	valid := map[string]bool{}
	for _, extra := range collectExtraOutboundServers(st) {
		valid["srv_"+extra.ID] = true
	}
	return buildRouterConfigWithExtras(st, srv, listsDir, valid)
}

func buildRouterConfigWithExtras(st *State, srv *ServerNode, _ string, validExtraTags map[string]bool) *approuter.Config {
	var rules []*approuter.RoutingRule

	rules = append(rules,
		&approuter.RoutingRule{
			InboundTag: []string{"in-dns", "in-dns6"},
			TargetTag:  &approuter.RoutingRule_Tag{Tag: "dns-out"},
		},
		&approuter.RoutingRule{
			InboundTag: []string{"dns-direct"},
			TargetTag:  &approuter.RoutingRule_Tag{Tag: "direct"},
		},
		&approuter.RoutingRule{
			InboundTag: []string{"dns-proxy"},
			TargetTag:  &approuter.RoutingRule_Tag{Tag: "proxy"},
		},
	)

	// Proxy server addresses always go direct first to prevent routing loops (including hot-swaps).
	var srvIPStrings []string
	var srvDomains []*geodata.DomainRule
	for _, addr := range collectServerAddresses(st, srv) {
		if ip := net.ParseIP(addr); ip != nil {
			srvIPStrings = append(srvIPStrings, ip.String())
		} else if dr, err := geodata.ParseDomainRule("full:"+strings.ToLower(addr), geodata.Domain_Full); err == nil {
			srvDomains = append(srvDomains, dr)
		}
	}
	if len(srvIPStrings) > 0 {
		if ipRules, err := geodata.ParseIPRules(srvIPStrings); err == nil && len(ipRules) > 0 {
			rules = append(rules, &approuter.RoutingRule{
				RuleTag:   "Сервер прокси",
				Ip:        ipRules,
				TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
			})
		}
	}
	if len(srvDomains) > 0 {
		rules = append(rules, &approuter.RoutingRule{
			RuleTag:   "Сервер прокси",
			Domain:    srvDomains,
			TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
		})
	}

	rules = append(rules,
		&approuter.RoutingRule{
			InboundTag: []string{"in-dev-proxy"},
			RuleTag:    "Устройство → Прокси",
			TargetTag:  &approuter.RoutingRule_Tag{Tag: "proxy"},
		},
	)

	if privIP, err := geodata.ParseIPRules([]string{"geoip:private"}); err == nil {
		rules = append(rules, &approuter.RoutingRule{
			RuleTag:   "Локальная сеть",
			Ip:        privIP,
			TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
		})
	}

	resolveServerOut := func(serverID string) string {
		tag := "srv_" + strings.TrimSpace(serverID)
		if validExtraTags[tag] {
			return tag
		}
		return "proxy"
	}

	// Per-device dedicated server bindings from the Devices tab.
	for _, dev := range DiscoverLANDevices(st) {
		if dev.Mode != "server" || dev.ServerID == "" || dev.IP == "" {
			continue
		}
		srcRules, err := geodata.ParseIPRules([]string{dev.IP})
		if err != nil || len(srcRules) == 0 {
			continue
		}
		srvLabel := "Прокси"
		if targetSrv := st.FindServer(dev.ServerID); targetSrv != nil && targetSrv.Name != "" {
			srvLabel = targetSrv.Name
		}
		rules = append(rules, &approuter.RoutingRule{
			RuleTag:   fmt.Sprintf("%s → %s", dev.Name, srvLabel),
			SourceIp:  srcRules,
			Networks:  []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
			TargetTag: &approuter.RoutingRule_Tag{Tag: resolveServerOut(dev.ServerID)},
		})
	}

	// Ordered routes in exact visual top-to-bottom priority (Block section first, then Routes).
	for i, rt := range st.Routes {
		if !rt.On {
			continue
		}
		var outTag string
		switch rt.Out {
		case "proxy", "direct", "block":
			outTag = rt.Out
		case "server":
			outTag = resolveServerOut(rt.ServerID)
		default:
			continue
		}

		var srcRules []*geodata.IPRule
		if len(rt.Devices) > 0 {
			devIPs := ResolveDeviceTargetIPs(st, rt.Devices)
			if len(devIPs) == 0 {
				continue
			}
			parsedSrc, err := geodata.ParseIPRules(devIPs)
			if err != nil || len(parsedSrc) == 0 {
				continue
			}
			srcRules = parsedSrc
		}

		var portList *xnet.PortList
		if strings.TrimSpace(rt.Ports) != "" {
			portList = parseRoutePortList(rt.Ports)
			if portList == nil {
				continue
			}
		}

		var nets []xnet.Network
		switch rt.Network {
		case "tcp":
			nets = []xnet.Network{xnet.Network_TCP}
		case "udp":
			nets = []xnet.Network{xnet.Network_UDP}
		}

		rTag := rt.DisplayTitle()
		if rt.Kind != "preset" {
			rTag = fmt.Sprintf("u%d:%s", i, rt.DisplayTitle())
		}

		if rt.AllTraffic {
			allNets := nets
			if len(allNets) == 0 && len(srcRules) == 0 && portList == nil {
				allNets = []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}
			}
			rules = append(rules, &approuter.RoutingRule{
				RuleTag:   rTag,
				SourceIp:  srcRules,
				PortList:  portList,
				Networks:  allNets,
				TargetTag: &approuter.RoutingRule_Tag{Tag: outTag},
			})
			continue
		}

		var doms []*geodata.DomainRule
		var ipStrs []string
		var protos []string
		seenProto := map[string]bool{}
		for _, tok := range rt.EffectiveTokens() {
			domExpr, ipExpr, protoName, err := ClassifyRouteToken(tok)
			if err != nil {
				continue
			}
			if domExpr != "" {
				if dr, derr := geodata.ParseDomainRule(domExpr, geodata.Domain_Domain); derr == nil && dr != nil {
					doms = append(doms, dr)
				}
			}
			if ipExpr != "" {
				ipStrs = append(ipStrs, splitIPExprs(ipExpr)...)
			}
			if protoName != "" && !seenProto[protoName] {
				seenProto[protoName] = true
				protos = append(protos, protoName)
			}
		}

		if len(doms) > 0 {
			rules = append(rules, &approuter.RoutingRule{
				RuleTag:   rTag,
				Domain:    doms,
				SourceIp:  srcRules,
				PortList:  portList,
				Networks:  nets,
				TargetTag: &approuter.RoutingRule_Tag{Tag: outTag},
			})
		}
		if len(ipStrs) > 0 {
			if ipRules, err := geodata.ParseIPRules(ipStrs); err == nil && len(ipRules) > 0 {
				rules = append(rules, &approuter.RoutingRule{
					RuleTag:   rTag,
					Ip:        ipRules,
					SourceIp:  srcRules,
					PortList:  portList,
					Networks:  nets,
					TargetTag: &approuter.RoutingRule_Tag{Tag: outTag},
				})
			}
		}
		if len(protos) > 0 {
			rules = append(rules, &approuter.RoutingRule{
				RuleTag:   rTag,
				Protocol:  protos,
				SourceIp:  srcRules,
				PortList:  portList,
				Networks:  nets,
				TargetTag: &approuter.RoutingRule_Tag{Tag: outTag},
			})
		}
	}

	rules = append(rules, &approuter.RoutingRule{
		RuleTag:   "final",
		Networks:  []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
		TargetTag: &approuter.RoutingRule_Tag{Tag: st.FinalOut},
	})

	// Xray rejects duplicate non-empty tags when one logical rule needs separate IP, domain, and protocol branches.
	seenTags := make(map[string]int)
	for _, rule := range rules {
		if rule.RuleTag == "" {
			continue
		}
		base := rule.RuleTag
		for seenTags[rule.RuleTag] != 0 {
			seenTags[base]++
			rule.RuleTag = fmt.Sprintf("%s #%d", base, seenTags[base])
		}
		// Reserve generated names too: another preset may itself end in " #2".
		seenTags[rule.RuleTag] = 1
	}

	return &approuter.Config{
		DomainStrategy: approuter.Config_IpOnDemand,
		Rule:           rules,
	}
}

func parseRoutePortList(spec string) *xnet.PortList {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	var ranges []*xnet.PortRange
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == ' '
	}) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			p1, e1 := strconv.Atoi(strings.TrimSpace(a))
			p2, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 == nil && e2 == nil && p1 > 0 && p2 >= p1 && p2 <= 65535 {
				ranges = append(ranges, &xnet.PortRange{From: uint32(p1), To: uint32(p2)})
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil && p > 0 && p <= 65535 {
			ranges = append(ranges, &xnet.PortRange{From: uint32(p), To: uint32(p)})
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	return &xnet.PortList{Range: ranges}
}

func safeDomainRule(expr, listsDir string) *geodata.DomainRule {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	if strings.HasPrefix(expr, "geosite:") {
		EnsureGeoSiteCode(listsDir, strings.TrimPrefix(expr, "geosite:"))
	} else if !strings.Contains(expr, ":") {
		expr = "domain:" + strings.TrimPrefix(expr, ".")
	}
	dr, err := geodata.ParseDomainRule(expr, geodata.Domain_Domain)
	if err != nil {
		return nil
	}
	return dr
}

func decodeRealityShortID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) > 16 {
		return nil, errors.New("Reality shortId длиннее 16 hex-символов")
	}
	if len(s)%2 == 1 {
		s += "0"
	}
	out := make([]byte, 8)
	if s == "" {
		return out, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("Reality shortId должен быть в hex")
	}
	copy(out, b)
	return out, nil
}

// reality.UClient panics on hellogolang and PSK presets: their hello is not built before the handshake.
func realityFingerprint(raw string) string {
	fp := strings.ToLower(firstNonEmpty(raw, "chrome"))
	if fp == "hellogolang" || strings.Contains(fp, "_psk") {
		return "chrome"
	}
	return fp
}

// parseRealitySpider normalizes SpiderX and always returns a 10-element SpiderY slice
// required by reality.UClient when a server falls back to a real certificate.
func parseRealitySpider(raw string) (string, []int64) {
	spiderY := make([]int64, 10)
	spx := strings.TrimSpace(raw)
	if spx == "" {
		return "/", spiderY
	}
	if spx[0] != '/' {
		spx = "/" + spx
	}
	u, err := url.Parse(spx)
	if err != nil || u == nil {
		return "/", spiderY
	}
	q := u.Query()
	parseRange := func(param string, idx int, limit int64) {
		if val := strings.TrimSpace(q.Get(param)); val != "" {
			aStr, bStr, hasDash := strings.Cut(val, "-")
			a, errA := strconv.ParseInt(strings.TrimSpace(aStr), 10, 64)
			if errA == nil && a >= 0 && a <= limit {
				b := a
				if hasDash {
					if parsedB, errB := strconv.ParseInt(strings.TrimSpace(bStr), 10, 64); errB == nil && parsedB >= 0 && parsedB <= limit {
						b = parsedB
					}
				}
				if b < a {
					a, b = b, a
				}
				spiderY[idx] = a
				spiderY[idx+1] = b
			}
		}
		q.Del(param)
	}
	// Unbounded values from a link exhaust router memory or hang the dial.
	parseRange("p", 0, 4096)  // padding, bytes
	parseRange("c", 2, 16)    // concurrency
	parseRange("t", 4, 16)    // times
	parseRange("i", 6, 60000) // interval, ms
	parseRange("r", 8, 60000) // return, ms
	u.RawQuery = q.Encode()
	u.Scheme = ""
	u.Host = ""
	clean := u.String()
	if clean == "" || clean[0] != '/' {
		clean = "/" + clean
	}
	return clean, spiderY
}

func wgKeyToHex(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 64 {
		if _, err := hex.DecodeString(s); err == nil {
			return strings.ToLower(s), nil
		}
	}
	b, ok := decodeKeyBytes(s)
	if !ok || len(b) != 32 {
		return "", errors.New("ключ должен быть 32 байта (base64 или hex)")
	}
	return hex.EncodeToString(b), nil
}

func parsePortHopList(spec string) []uint32 {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	var out []uint32
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			p1, e1 := strconv.Atoi(strings.TrimSpace(a))
			p2, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 == nil && e2 == nil && p1 > 0 && p2 >= p1 && p2 <= 65535 {
				for p := p1; p <= p2 && len(out) < 4096; p++ {
					out = append(out, uint32(p))
				}
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil && p > 0 && p <= 65535 {
			out = append(out, uint32(p))
		}
	}
	return out
}
