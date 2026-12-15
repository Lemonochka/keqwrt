package keqwrt

import (
	"encoding/base64"
	"strings"
	"testing"
)

const importLink = "vless://11111111-2222-4333-8444-555555555555@node.example:443?security=tls"

func TestImportTextBOM(t *testing.T) {
	links := "\uFEFF" + importLink + "#First #1\r\nhy2://demo@[2001:db8::1]:443#Second"
	for _, text := range []string{links, base64.StdEncoding.EncodeToString([]byte(links))} {
		_, nodes, err := ParseInput(text)
		if err != nil || len(nodes) != 2 || nodes[0].Name != "First #1" || nodes[1].Address != "2001:db8::1" {
			t.Fatalf("BOM lost the first node or changed the fragment: count=%d, err=%v", len(nodes), err)
		}
	}
}

func TestImportWireGuard(t *testing.T) {
	// Synthetic, non-secret 32-byte values; no WireGuard endpoint is contacted.
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	conf := "[Interface] # client\nPrivateKey = " + key + " # key\nAddress = 10.1.1.5/32 # local\n" +
		"DNS = 192.0.2.1 # resolver\n[Peer] # server\nPublicKey = " + key +
		" # public\nEndpoint = [2001:db8::1]:32123 # endpoint\nPersistentKeepalive = 25 # seconds"
	for name, text := range map[string]string{
		"plain": conf, "base64": base64.RawStdEncoding.EncodeToString([]byte("\uFEFF" + conf)),
	} {
		t.Run(name, func(t *testing.T) {
			_, nodes, err := ParseInput(text)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("import: count=%d err=%v", len(nodes), err)
			}
			n := nodes[0]
			if n.Address != "2001:db8::1" || n.Port != 32123 || n.WGKeepAlive != 25 || n.WGPrivKey != key ||
				strings.Join(n.WGDNS, ",") != "192.0.2.1" || strings.Join(n.WGAddresses, ",") != "10.1.1.5/32" {
				t.Fatal("incorrect WireGuard endpoint, key, address, DNS or keepalive")
			}
			if _, err := buildServerOutbound("proxy", &n); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("different resolvers", func(t *testing.T) {
		plain := "[Interface]\nPrivateKey=" + key + "\nDNS=192.0.2.1\n[Peer]\nPublicKey=" + key + "\nEndpoint=one.example:1234"
		_, a, err := ParseInput(plain)
		if err != nil {
			t.Fatal(err)
		}
		_, b, err := ParseInput(strings.Replace(plain, "192.0.2.1", "192.0.2.2", 1))
		if err != nil {
			t.Fatal(err)
		}
		if len(dedupeServers(append(a, b...), nil)) != 2 {
			t.Error("different WireGuard DNS settings were collapsed")
		}
	})
	t.Run("multiple peers", func(t *testing.T) {
		raw := "[Interface]\nPrivateKey=" + key + "\n[Peer]\nPublicKey=" + key + "\nEndpoint=one.example:1234\n[Peer]\nPublicKey=" + key + "\nEndpoint=two.example:1234"
		if _, _, err := ParseInput(raw); err == nil {
			t.Fatal("a single-peer client must not silently import only the last peer")
		}
	})
}

func TestImportXrayJSON(t *testing.T) {
	const account = `"id":"11111111-2222-4333-8444-555555555555","encryption":"none"`
	const flat = `{"address":"v.example","port":8443,` + account + `}`
	const legacy = `{"vnext":[{"address":"v.example","port":8443,"users":[{` + account + `}]}]}`
	const pbk = "XUTebPhnG_nc1Vmr-n9qSQmBLgMxJIcBkLvGY1X1uEk"
	for _, tc := range []struct{ name, settings, stream string }{
		{"flat", flat, `"network":"raw","security":"reality","realitySettings":{"publicKey":"` + pbk + `","serverName":"s.example"}`},
		{"password", legacy, `"network":"tcp","security":"reality","realitySettings":{"password":"` + pbk + `","serverName":"s.example"}`},
		{"tls", legacy, `"network":"tcp","security":"tls","tlsSettings":{"verifyPeerCertByName":"name.example","pinnedPeerCertSha256":"` + strings.Repeat("fa", 32) + `"}`},
		{"legacy", legacy, `"network":"tcp","security":"reality","realitySettings":{"publicKey":"` + pbk + `","serverName":"s.example"}`},
		{"ws", legacy, `"network":"ws","security":"tls","wsSettings":{"headers":{"Host":"ws.example"},"path":"/a?ed=1024&x=y"}`},
		{"httpupgrade", legacy, `"network":"httpupgrade","security":"tls","httpupgradeSettings":{"host":"ws.example","path":"/a?ed=1024&x=y"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"outbounds":[{"protocol":"vless","settings":` + tc.settings + `,"streamSettings":{` + tc.stream + `}}]}`
			_, nodes, err := ParseInput(raw)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("import: count=%d err=%v", len(nodes), err)
			}
			n := nodes[0]
			if n.UUID != "11111111-2222-4333-8444-555555555555" || n.Port != 8443 || n.Address != "v.example" {
				t.Fatal("wrong VLESS settings")
			}
			if tc.name == "ws" || tc.name == "httpupgrade" {
				if n.WSPath != "/a?x=y" || n.EarlyData != 1024 || n.WSHost != "ws.example" {
					t.Fatalf("path=%q ed=%d host=%q", n.WSPath, n.EarlyData, n.WSHost)
				}
			} else if tc.name == "tls" {
				if n.VerifyPeerName != "name.example" || n.CertPinHex != strings.Repeat("fa", 32) {
					t.Error("TLS peer settings missing")
				}
			} else if n.RealityPBK != pbk {
				t.Fatal("REALITY key missing")
			}
			if _, err := buildServerOutbound("proxy", &n); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestImportLinkValidation(t *testing.T) {
	t.Run("empty host", func(t *testing.T) {
		for _, raw := range []string{"hy2://demo@:443", strings.Replace(importLink, "node.example", "", 1)} {
			if _, err := ParseServerURI(raw); err == nil {
				t.Error("accepted a port without a server address")
			}
		}
	})
	t.Run("prefixed SHA256", func(t *testing.T) {
		pin := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\xfa", 32)))
		for _, raw := range []string{importLink + "&pcs=sha256/" + pin, "hy2://demo@node.example:443?pinSHA256=SHA256:" + pin} {
			n, err := ParseServerURI(raw)
			if err != nil || n.CertPinHex != strings.Repeat("fa", 32) {
				t.Error("prefixed base64 fingerprint was lost")
			}
		}
	})
}
