package keqwrt

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	ListsDir    string
	UseRedirect bool // fallback when kmod-nft-tproxy is unavailable
}

func CompileConfigFile(st *State, outPath string, opt CompileOptions) error {
	cfg, err := BuildCoreConfig(st, opt)
	if err != nil {
		return err
	}
	b, err := proto.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}

func BuildCoreConfig(st *State, opt CompileOptions) (*core.Config, error) {
	st.normalize()
	listsDir := EffectiveListsDir(opt.ListsDir)
	if err := EnsureListsDir(listsDir); err != nil {
		return nil, err
	}
	os.Setenv("xray.location.asset", listsDir)

	srv := st.ActiveServer()
	if srv == nil || srv.Dead {
		if st.AutoSubID != "" && st.AutoHomeID == "" {
			if best := st.BestInSub(st.AutoSubID, st.ServerID, true); best != nil {
				srv = best
				st.ServerID = best.ID
			}
		}
		if srv == nil || srv.Dead {
			if best := st.BestOrFirstServer(); best != nil {
				srv = best
				st.ServerID = best.ID
			}
		}
	}
	if srv == nil {
		return nil, errors.New("нет ни одного сервера: добавьте подписку или ссылку")
	}

	proxyOut, err := buildServerOutboundWithStrategy("proxy", srv, st.routeIPv6())
	if err != nil {
		return nil, err
	}
	directOut := buildDirectOutbound("direct", st.routeIPv6())
	blockOut := buildBlockOutbound("block")

	dnsApp, blockDomainRules := buildDNSAndRoutingInputs(st, srv, listsDir)
	dnsOut := buildDNSOutbound("dns-out", blockDomainRules, st.DnsDirect)
	routerApp := buildRouterConfig(st, srv, listsDir)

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
		Outbound: []*core.OutboundHandlerConfig{proxyOut, directOut, blockOut, dnsOut},
	}, nil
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

func buildDNSOutbound(tag string, blockDomains []*geodata.DomainRule, rawDirectDNS string) *core.OutboundHandlerConfig {
	var rules []*proxydns.DNSRuleConfig
	rewriteIP := []byte{1, 1, 1, 1}
	if hasLocalRouterDNS() {
		rewriteIP = []byte{127, 0, 0, 1}
		if lanRules := buildLocalLANRules(); len(lanRules) > 0 {
			rules = append(rules, &proxydns.DNSRuleConfig{
				Action: proxydns.RuleAction_Direct,
				Domain: lanRules,
			})
		}
	} else {
		ep := resolveDirectDNSEndpoint(rawDirectDNS)
		if ep != nil && ep.Address != nil {
			if ip4 := net.IP(ep.Address.GetIp()).To4(); ip4 != nil {
				rewriteIP = []byte(ip4)
			}
		}
	}
	if len(blockDomains) > 0 {
		rules = append(rules, &proxydns.DNSRuleConfig{
			Action: proxydns.RuleAction_Return,
			Domain: blockDomains,
			RCode:  3, // NXDOMAIN
		})
	}
	// Hijack A/AAAA into app/dns; drop HTTPS/SVCB (type 65) to prevent ECH/DoH hint leaks; forward MX/TXT/SRV/PTR.
	rules = append(rules,
		&proxydns.DNSRuleConfig{Action: proxydns.RuleAction_Hijack, QType: []int32{1, 28}},
		&proxydns.DNSRuleConfig{Action: proxydns.RuleAction_Return, QType: []int32{65}, RCode: 0},
		&proxydns.DNSRuleConfig{Action: proxydns.RuleAction_Direct},
	)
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

// HotReloadRoutingAndDNS updates DNS rules, ad-blocking DNS outbound and router rules in-place without restarting Xray.
func HotReloadRoutingAndDNS(inst *core.Instance, st *State, listsDir string) error {
	if inst == nil || st == nil {
		return errors.New("hot-reload: nil instance or state")
	}
	st.normalize()
	listsDir = EffectiveListsDir(listsDir)
	if err := EnsureListsDir(listsDir); err != nil {
		return err
	}
	os.Setenv("xray.location.asset", listsDir)

	srv := st.ActiveServer()
	if srv == nil {
		srv = st.BestOrFirstServer()
	}

	dnsApp, blockDomainRules := buildDNSAndRoutingInputs(st, srv, listsDir)
	dnsOutCfg := buildDNSOutbound("dns-out", blockDomainRules, st.DnsDirect)
	routerCfg := buildRouterConfig(st, srv, listsDir)

	if dc, ok := inst.GetFeature(fdns.ClientType()).(*appdns.DNS); ok && dc != nil {
		if err := dc.Reload(dnsApp); err != nil {
			return err
		}
	}

	ctx := context.Background()
	if ohm, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager); ok && ohm != nil {
		replaceOutbound := func(tag string, cfg *core.OutboundHandlerConfig) {
			raw, err := core.CreateObject(inst, cfg)
			if err != nil {
				return
			}
			h, ok := raw.(outbound.Handler)
			if !ok {
				return
			}
			old := ohm.GetHandler(tag)
			_ = ohm.RemoveHandler(ctx, tag)
			if err := ohm.AddHandler(ctx, h); err != nil {
				if old != nil {
					_ = ohm.AddHandler(ctx, old)
				}
				return
			}
			if old != nil {
				go func() { _ = old.Close() }()
			}
		}
		replaceOutbound("dns-out", dnsOutCfg)
		replaceOutbound("direct", buildDirectOutbound("direct", st.routeIPv6()))
	}

	if rt, ok := inst.GetFeature(routing.RouterType()).(*approuter.Router); ok && rt != nil {
		if err := rt.ReloadRules(routerCfg, false); err != nil {
			return err
		}
	}
	return nil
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
		rc := &reality.Config{
			Fingerprint: firstNonEmpty(srv.FP, "chrome"),
			ServerName:  srv.SNI,
			PublicKey:   pub,
			ShortId:     sid,
			SpiderX:     srv.RealitySPX,
		}
		if srv.RealityPQV != "" {
			if pqv, ok := decodeKeyBytes(srv.RealityPQV); ok {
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

	flow := srv.Flow
	if netType != "tcp" {
		flow = ""
	}
	acc := &vless.Account{
		Id:         srv.UUID,
		Flow:       flow,
		Encryption: firstNonEmpty(srv.Encryption, "none"),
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
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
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
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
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
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream}),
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
	if xm, ok := m["xmux"].(map[string]interface{}); ok && xm != nil {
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
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		key := strings.ToLower(addr)
		if !seen[key] {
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

func routeDomainRules(rt RouteEntry, listsDir string) []*geodata.DomainRule {
	if !rt.On {
		return nil
	}
	if rt.Kind == "preset" {
		switch rt.PresetID {
		case "ads":
			if dr := safeDomainRule("ext:ads.dat:ADS", listsDir); dr != nil {
				return []*geodata.DomainRule{dr}
			}
		case "ru":
			if dr := safeDomainRule("ext:ru.dat:RU", listsDir); dr != nil {
				return []*geodata.DomainRule{dr}
			}
		case "refilter":
			if dr := safeDomainRule("ext:refilter.dat:REFILTER", listsDir); dr != nil {
				return []*geodata.DomainRule{dr}
			}
		}
		return nil
	}
	var out []*geodata.DomainRule
	for _, part := range splitRouteTargets(rt.Target) {
		if isIPRuleSyntax(part) {
			continue
		}
		if dr := safeDomainRule(part, listsDir); dr != nil {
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

func buildDNSAndRoutingInputs(st *State, srv *ServerNode, listsDir string) (*appdns.Config, []*geodata.DomainRule) {
	var serverDirectDomains, blockDomains []*geodata.DomainRule

	// All configured proxy server hostnames resolve directly so hot-swapping never loops DNS.
	for _, addr := range collectServerAddresses(st, srv) {
		if net.ParseIP(addr) == nil {
			if dr, err := geodata.ParseDomainRule("full:"+strings.ToLower(addr), geodata.Domain_Full); err == nil {
				serverDirectDomains = append(serverDirectDomains, dr)
			}
		}
	}

	type dnsGroup struct {
		out     string // direct | proxy
		domains []*geodata.DomainRule
	}
	var groups []dnsGroup

	for _, rt := range st.Routes {
		if !rt.On {
			continue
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
		if rt.Out == "proxy" {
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

	if len(serverDirectDomains) > 0 {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-srv-direct",
			Address:       directNSAddr,
			Domain:        serverDirectDomains,
			SkipFallback:  true,
			QueryStrategy: qs,
			Tag:           "dns-direct",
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
			QueryStrategy: qs,
			Tag:           nsTag,
			PolicyID:      pid,
		})
		pid++
	}

	// Default fallback nameserver follows FinalOut so unmatched domains don't leak DNS when FinalOut=proxy.
	if st.FinalOut == "proxy" {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-default",
			Address:       proxyNSAddr,
			QueryStrategy: qs,
			Tag:           "dns-proxy",
			PolicyID:      pid,
		})
	} else {
		servers = append(servers, &appdns.NameServer{
			Id:            "ns-default",
			Address:       directNSAddr,
			QueryStrategy: qs,
			Tag:           "dns-direct",
			PolicyID:      pid,
		})
	}

	return &appdns.Config{
		Tag:           "dns-internal",
		QueryStrategy: qs,
		NameServer:    servers,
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

func resolveProxyDNSEndpoint(raw string) *xnet.Endpoint {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = "https://1.1.1.1/dns-query"
	}
	if ip := net.ParseIP(v); ip != nil {
		// Use TCP DNS over tunnel when user enters a bare IP like 1.1.1.1 (works over raw VLESS without UDP).
		v = "tcp://" + ip.String() + ":53"
	}
	return &xnet.Endpoint{
		Network: xnet.Network_UDP,
		Address: xnet.NewIPOrDomain(xnet.DomainAddress(v)),
		Port:    53,
	}
}

func buildRouterConfig(st *State, srv *ServerNode, listsDir string) *approuter.Config {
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

	if privIP, err := geodata.ParseIPRules([]string{"ext:geoip.dat:PRIVATE"}); err == nil {
		rules = append(rules, &approuter.RoutingRule{
			RuleTag:   "Локальная сеть",
			Ip:        privIP,
			TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
		})
	}

	// Ordered routes in exact visual top-to-bottom priority (Block section first, then Routes).
	for i, rt := range st.Routes {
		if !rt.On {
			continue
		}
		out := rt.Out
		if out != "proxy" && out != "direct" && out != "block" {
			continue
		}
		if rt.Kind == "preset" {
			switch rt.PresetID {
			case "ads":
				if dr := safeDomainRule("ext:ads.dat:ADS", listsDir); dr != nil {
					rules = append(rules, &approuter.RoutingRule{
						RuleTag:   "Реклама и трекеры",
						Domain:    []*geodata.DomainRule{dr},
						TargetTag: &approuter.RoutingRule_Tag{Tag: "block"},
					})
				}
			case "ru":
				if dr := safeDomainRule("ext:ru.dat:RU", listsDir); dr != nil {
					rules = append(rules, &approuter.RoutingRule{
						RuleTag:   "Российские сайты",
						Domain:    []*geodata.DomainRule{dr},
						TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
					})
				}
				if ipRules, err := geodata.ParseIPRules([]string{"ext:ru-ip.dat:RU"}); err == nil {
					rules = append(rules, &approuter.RoutingRule{
						RuleTag:   "Российские IP",
						Ip:        ipRules,
						TargetTag: &approuter.RoutingRule_Tag{Tag: "direct"},
					})
				}
			case "refilter":
				if dr := safeDomainRule("ext:refilter.dat:REFILTER", listsDir); dr != nil {
					rules = append(rules, &approuter.RoutingRule{
						RuleTag:   "Re-filter",
						Domain:    []*geodata.DomainRule{dr},
						TargetTag: &approuter.RoutingRule_Tag{Tag: "proxy"},
					})
				}
				if ipRules, err := geodata.ParseIPRules([]string{"ext:refilter-ip.dat:REFILTER"}); err == nil {
					rules = append(rules, &approuter.RoutingRule{
						RuleTag:   "Re-filter IP",
						Ip:        ipRules,
						TargetTag: &approuter.RoutingRule_Tag{Tag: "proxy"},
					})
				}
			}
			continue
		}

		rTag := fmt.Sprintf("u%d:%s", i, rt.Target)
		var doms []*geodata.DomainRule
		var ipStrs []string
		for _, part := range splitRouteTargets(rt.Target) {
			if isIPRuleSyntax(part) {
				ipStrs = append(ipStrs, part)
			} else if dr := safeDomainRule(part, listsDir); dr != nil {
				doms = append(doms, dr)
			}
		}
		if len(doms) > 0 {
			rules = append(rules, &approuter.RoutingRule{
				RuleTag:   rTag,
				Domain:    doms,
				TargetTag: &approuter.RoutingRule_Tag{Tag: out},
			})
		}
		if len(ipStrs) > 0 {
			if ipRules, err := geodata.ParseIPRules(ipStrs); err == nil && len(ipRules) > 0 {
				rules = append(rules, &approuter.RoutingRule{
					RuleTag:   rTag,
					Ip:        ipRules,
					TargetTag: &approuter.RoutingRule_Tag{Tag: out},
				})
			}
		}
	}

	rules = append(rules, &approuter.RoutingRule{
		RuleTag:   "Всё остальное",
		Networks:  []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
		TargetTag: &approuter.RoutingRule_Tag{Tag: st.FinalOut},
	})

	// Xray rejects duplicate non-empty tags when one logical rule needs separate IP and domain rules.
	seenTags := make(map[string]int)
	for _, rule := range rules {
		if rule.RuleTag == "" {
			continue
		}
		seenTags[rule.RuleTag]++
		if n := seenTags[rule.RuleTag]; n > 1 {
			rule.RuleTag = fmt.Sprintf("%s #%d", rule.RuleTag, n)
		}
	}

	return &approuter.Config{
		DomainStrategy: approuter.Config_IpOnDemand,
		Rule:           rules,
	}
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
