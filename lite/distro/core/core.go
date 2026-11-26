// Package core is the minimal feature set for a router client:
// transparent proxy in (dokodemo/tproxy), VLESS (raw/XHTTP, TLS/Reality)
// and Hysteria2 out, DNS, routing and traffic stats.
// No JSON parser, no gRPC API, no other protocols.
package core

import (
	// Mandatory.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"

	// What a router actually needs.
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"

	// Fix dependency cycle caused by core import in internet package.
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"

	// In: tproxy/redirect. Out: direct, DNS hijack, VLESS, Hysteria2, AmneziaWG.
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/dokodemo"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard" // AmneziaWG (amneziawg-go)

	// Transports: raw TCP (+ HTTP header), XHTTP, gRPC, WS, HTTPUpgrade, mKCP, Hysteria (QUIC), UDP.
	_ "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	_ "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
	_ "github.com/xtls/xray-core/transport/internet/finalmask/mkcp/original"
	_ "github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	_ "github.com/xtls/xray-core/transport/internet/finalmask/udphop"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/headers/http"
	_ "github.com/xtls/xray-core/transport/internet/headers/noop"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/kcp"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)
