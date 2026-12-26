package keqwrt

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xtlsreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/lite/distro/core"
	"github.com/xtls/xray-core/transport/internet/reality"
	"golang.org/x/net/http2"
)

func TestParseRealitySpider(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		wantX string
		wantY []int64
	}{
		{
			name:  "empty defaults to root and 10 zeros",
			raw:   "",
			wantX: "/",
			wantY: make([]int64, 10),
		},
		{
			name:  "whitespace defaults to root",
			raw:   "   \t  ",
			wantX: "/",
			wantY: make([]int64, 10),
		},
		{
			name:  "plain root",
			raw:   "/",
			wantX: "/",
			wantY: make([]int64, 10),
		},
		{
			name:  "all spider params stripped and parsed",
			raw:   "/news?foo=1&p=10-20&c=2&t=1-3&i=100-200&r=50-150",
			wantX: "/news?foo=1",
			wantY: []int64{10, 20, 2, 2, 1, 3, 100, 200, 50, 150},
		},
		{
			name:  "missing leading slash is normalized",
			raw:   "news?p=10&bar=2",
			wantX: "/news?bar=2",
			wantY: []int64{10, 10, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name:  "query only normalizes to root",
			raw:   "?p=5-15&r=25",
			wantX: "/",
			wantY: []int64{5, 15, 0, 0, 0, 0, 0, 0, 25, 25},
		},
		{
			name:  "reversed ranges are sorted",
			raw:   "/path?p=20-10&r=150-50",
			wantX: "/path",
			wantY: []int64{10, 20, 0, 0, 0, 0, 0, 0, 50, 150},
		},
		{
			name:  "negative and malformed values never yield negative entries",
			raw:   "/?p=-5&c=-1-2&t=1--3&i=abc&r=50-xyz",
			wantX: "/",
			wantY: []int64{0, 0, 0, 0, 1, 1, 0, 0, 50, 50},
		},
		{
			name:  "32-bit overflow values are rejected",
			raw:   "/?p=3000000000&c=1-9999999999",
			wantX: "/",
			wantY: []int64{0, 0, 1, 1, 0, 0, 0, 0, 0, 0},
		},
		{
			name:  "values that would exhaust router memory are rejected",
			raw:   "/?p=2000000000&c=100000&t=17&i=60001&r=100-60001",
			wantX: "/",
			wantY: []int64{0, 0, 0, 0, 0, 0, 0, 0, 100, 100},
		},
		{
			name:  "protocol-relative host is stripped",
			raw:   "//evil.example/a?p=4-8&x=1",
			wantX: "/a?x=1",
			wantY: []int64{4, 8, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name:  "protocol-relative host without path normalizes to root",
			raw:   "//evil.example?p=4",
			wantX: "/",
			wantY: []int64{4, 4, 0, 0, 0, 0, 0, 0, 0, 0},
		},
		{
			name:  "invalid percent encoding falls back safely",
			raw:   "/%zz",
			wantX: "/",
			wantY: make([]int64, 10),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotX, gotY := parseRealitySpider(tc.raw)
			if gotX != tc.wantX {
				t.Fatalf("SpiderX = %q, want %q", gotX, tc.wantX)
			}
			if !slices.Equal(gotY, tc.wantY) {
				t.Fatalf("SpiderY = %v, want %v", gotY, tc.wantY)
			}
			if len(gotY) != 10 {
				t.Fatalf("len(SpiderY) = %d, want 10", len(gotY))
			}
			for i, v := range gotY {
				if v < 0 {
					t.Fatalf("SpiderY[%d] = %d, must be non-negative", i, v)
				}
			}
		})
	}
}

func TestRealityFingerprint(t *testing.T) {
	for raw, want := range map[string]string{
		"":                         "chrome",
		" Firefox ":                "firefox",
		"HelloFirefox_148":         "hellofirefox_148",
		"HelloGolang":              "chrome",
		"HelloChrome_100_PSK":      "chrome",
		"hellochrome_112_psk_shuf": "chrome",
		"hellochrome_115_pq_psk":   "chrome",
		"hellochrome_115_pq":       "hellochrome_115_pq",
	} {
		if got := realityFingerprint(raw); got != want {
			t.Errorf("realityFingerprint(%q) = %q, want %q", raw, got, want)
		}
	}
}

func extractRealityConfig(t *testing.T, ob *core.OutboundHandlerConfig) *reality.Config {
	t.Helper()
	scRaw, err := ob.SenderSettings.GetInstance()
	if err != nil {
		t.Fatalf("SenderSettings.GetInstance: %v", err)
	}
	sc, ok := scRaw.(*proxyman.SenderConfig)
	if !ok || sc.StreamSettings == nil || len(sc.StreamSettings.SecuritySettings) != 1 {
		t.Fatalf("unexpected SenderConfig / SecuritySettings")
	}
	rcRaw, err := sc.StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatalf("SecuritySettings[0].GetInstance: %v", err)
	}
	rc, ok := rcRaw.(*reality.Config)
	if !ok {
		t.Fatalf("SecuritySettings[0] is %T, want *reality.Config", rcRaw)
	}
	return rc
}

func TestBuildVLESSRealityConfigRoundTrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	validPQVBytes := make([]byte, 1952)
	for i := range validPQVBytes {
		validPQVBytes[i] = byte(i)
	}
	validPQV := base64.RawURLEncoding.EncodeToString(validPQVBytes)
	shortPQV := base64.RawURLEncoding.EncodeToString(make([]byte, 32))

	cases := []struct {
		name      string
		spx       string
		fp        string
		pqv       string
		wantX     string
		wantY     []int64
		wantFP    string
		wantPQVLn int
	}{
		{
			name:      "empty spx survives protobuf round-trip with 10 SpiderY elements",
			spx:       "",
			fp:        "",
			pqv:       "",
			wantX:     "/",
			wantY:     make([]int64, 10),
			wantFP:    "chrome",
			wantPQVLn: 0,
		},
		{
			name:      "spider params, uppercase fp, and valid 1952-byte pqv",
			spx:       "/news?foo=1&p=10-20&c=2&t=1-3&i=100-200&r=50-150",
			fp:        "  Firefox  ",
			pqv:       validPQV,
			wantX:     "/news?foo=1",
			wantY:     []int64{10, 20, 2, 2, 1, 3, 100, 200, 50, 150},
			wantFP:    "firefox",
			wantPQVLn: 1952,
		},
		{
			name:      "short pqv is ignored instead of producing nil ML-DSA key",
			spx:       "/?p=-5&r=10",
			fp:        "Chrome",
			pqv:       shortPQV,
			wantX:     "/",
			wantY:     []int64{0, 0, 0, 0, 0, 0, 0, 0, 10, 10},
			wantFP:    "chrome",
			wantPQVLn: 0,
		},
		{
			name:      "malformed base64 pqv is ignored",
			spx:       "/",
			fp:        "Safari",
			pqv:       "!!!not-base64!!!",
			wantX:     "/",
			wantY:     make([]int64, 10),
			wantFP:    "safari",
			wantPQVLn: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := ServerNode{
				ID:         "s1",
				Proto:      "VLESS",
				Address:    "192.0.2.10",
				Port:       443,
				UUID:       "11111111-2222-3333-4444-555555555555",
				Transport:  "xhttp",
				Security:   "reality",
				SNI:        "example.com",
				FP:         tc.fp,
				RealityPBK: pbk,
				RealitySID: "abcd",
				RealitySPX: tc.spx,
				RealityPQV: tc.pqv,
			}

			dir := t.TempDir()
			pbPath := filepath.Join(dir, "config.pb")
			st := &State{
				VpnOn:    true,
				ServerID: "s1",
				FinalOut: "proxy",
				Subs:     []Subscription{{ID: "sub1", Servers: []ServerNode{srv}}},
			}
			if err := CompileConfigFile(st, pbPath, CompileOptions{ListsDir: dir}); err != nil {
				t.Fatalf("CompileConfigFile: %v", err)
			}
			f, err := os.Open(pbPath)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := core.LoadConfig("protobuf", f)
			f.Close()
			if err != nil {
				t.Fatalf("core.LoadConfig: %v", err)
			}
			var proxyOut *core.OutboundHandlerConfig
			for _, o := range loaded.Outbound {
				if o.Tag == "proxy" {
					proxyOut = o
					break
				}
			}
			if proxyOut == nil {
				t.Fatal("proxy outbound not found in compiled config.pb")
			}

			rc := extractRealityConfig(t, proxyOut)
			if rc.SpiderX != tc.wantX {
				t.Fatalf("SpiderX = %q, want %q", rc.SpiderX, tc.wantX)
			}
			if !slices.Equal(rc.SpiderY, tc.wantY) {
				t.Fatalf("SpiderY = %v, want %v", rc.SpiderY, tc.wantY)
			}
			if rc.Fingerprint != tc.wantFP {
				t.Fatalf("Fingerprint = %q, want %q", rc.Fingerprint, tc.wantFP)
			}
			if len(rc.Mldsa65Verify) != tc.wantPQVLn {
				t.Fatalf("len(Mldsa65Verify) = %d, want %d", len(rc.Mldsa65Verify), tc.wantPQVLn)
			}
		})
	}
}

type recordedSpiderReq struct {
	requestURI string
	paddingLen int
	hasPadding bool
}

func startFallbackTLSServer(t *testing.T, sni string) (caFile, host string, port uint16, reqs func() []recordedSpiderReq, closeFn func()) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "keqwrt Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Match real-world cert chain size (>4 KB) so ML-DSA-65 REALITY certs fit handshakeLen padding.
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
			Value: make([]byte, 4096),
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		recorded []recordedSpiderReq
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := recordedSpiderReq{requestURI: r.URL.RequestURI()}
			if c, cerr := r.Cookie("padding"); cerr == nil {
				rec.hasPadding = true
				rec.paddingLen = len(c.Value)
			}
			mu.Lock()
			recorded = append(recorded, rec)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><a href="/subpage">next</a></body></html>`))
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{leafDER, caDER},
				PrivateKey:  leafKey,
			}},
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
		},
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)
	go srv.Serve(tlsLn)

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return caFile, "127.0.0.1", uint16(tcpAddr.Port), func() []recordedSpiderReq {
			mu.Lock()
			defer mu.Unlock()
			out := make([]recordedSpiderReq, len(recorded))
			copy(out, recorded)
			return out
		}, func() {
			_ = srv.Close()
			_ = ln.Close()
		}
}

func TestRealityFallbackDoesNotPanic(t *testing.T) {
	if os.Getenv("KEQWRT_REALITY_FALLBACK_CHILD") == "1" {
		addr := os.Getenv("KEQWRT_TEST_ADDR")
		transport := os.Getenv("KEQWRT_TEST_TRANSPORT")
		sni := os.Getenv("KEQWRT_TEST_SNI")
		spx := os.Getenv("KEQWRT_TEST_SPX")
		fp := os.Getenv("KEQWRT_TEST_FP")

		pbk := os.Getenv("KEQWRT_TEST_PBK")
		if pbk == "" {
			priv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pbk = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}

		srv := ServerNode{
			ID:         "s1",
			Proto:      "VLESS",
			Address:    host,
			Port:       uint16(port),
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  transport,
			Security:   "reality",
			SNI:        sni,
			FP:         fp,
			RealityPBK: pbk,
			RealitySID: "abcd",
			RealitySPX: spx,
		}
		dir := t.TempDir()
		pbPath := filepath.Join(dir, "config.pb")
		st := &State{
			VpnOn:    true,
			ServerID: "s1",
			FinalOut: "proxy",
			Subs:     []Subscription{{ID: "sub1", Servers: []ServerNode{srv}}},
		}
		if err := CompileConfigFile(st, pbPath, CompileOptions{ListsDir: dir}); err != nil {
			t.Fatalf("CompileConfigFile: %v", err)
		}
		f, err := os.Open(pbPath)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := core.LoadConfig("protobuf", f)
		f.Close()
		if err != nil {
			t.Fatalf("core.LoadConfig: %v", err)
		}

		for _, o := range loaded.Outbound {
			if o.Tag == "proxy" {
				// Clear SO_MARK so unprivileged CI runners can dial loopback.
				if scRaw, err := o.SenderSettings.GetInstance(); err == nil {
					if sc, ok := scRaw.(*proxyman.SenderConfig); ok && sc.StreamSettings != nil && sc.StreamSettings.SocketSettings != nil {
						sc.StreamSettings.SocketSettings.Mark = 0
						o.SenderSettings = serial.ToTypedMessage(sc)
					}
				}
				loaded.Outbound = []*core.OutboundHandlerConfig{o}
				break
			}
		}
		loaded.Inbound = nil

		inst, err := core.New(loaded)
		if err != nil {
			t.Fatalf("core.New: %v", err)
		}
		if err := inst.Start(); err != nil {
			t.Fatalf("inst.Start: %v", err)
		}
		defer inst.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, dialErr := core.Dial(ctx, inst, xnet.TCPDestination(xnet.DomainAddress("example.org"), 80))
		if dialErr == nil {
			_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
			buf := make([]byte, 16)
			n, readErr := conn.Read(buf)
			_ = conn.Close()
			if readErr == nil && n > 0 {
				t.Fatalf("expected REALITY fallback connection to fail, read %d bytes", n)
			}
		}

		// Also verify reality.UClient directly with the compiled reality.Config.
		if transport == "tcp" {
			rc := extractRealityConfig(t, loaded.Outbound[0])
			rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("raw dial: %v", err)
			}
			uCtx, uCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer uCancel()
			dest := xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))
			uConn, uErr := reality.UClient(rawConn, rc, uCtx, dest)
			if uConn != nil {
				_ = uConn.Close()
			}
			if uErr == nil || !strings.Contains(uErr.Error(), "REALITY: processed invalid connection") {
				t.Fatalf("reality.UClient error = %v, want REALITY: processed invalid connection", uErr)
			}
		}

		// Give the background spider goroutine in reality.UClient time to run and finish without panicking.
		time.Sleep(300 * time.Millisecond)
		return
	}

	cases := []struct {
		name          string
		transport     string
		spx           string
		fp            string
		wantFirstURI  string
		minPadding    int
		maxPadding    int
		minRequestCnt int
	}{
		{
			name:          "tcp_empty_spx",
			transport:     "tcp",
			spx:           "",
			fp:            "chrome",
			wantFirstURI:  "/",
			minPadding:    0,
			maxPadding:    0,
			minRequestCnt: 1,
		},
		{
			name:          "xhttp_empty_spx",
			transport:     "xhttp",
			spx:           "",
			fp:            "Chrome",
			wantFirstURI:  "/",
			minPadding:    0,
			maxPadding:    0,
			minRequestCnt: 1,
		},
		{
			name:          "grpc_empty_spx",
			transport:     "grpc",
			spx:           "",
			fp:            "firefox",
			wantFirstURI:  "/",
			minPadding:    0,
			maxPadding:    0,
			minRequestCnt: 1,
		},
		{
			name:          "xhttp_spider_params_active",
			transport:     "xhttp",
			spx:           "/news?keep=1&p=8-12&c=1&t=1&i=5-10&r=10-20",
			fp:            "chrome",
			wantFirstURI:  "/news?keep=1",
			minPadding:    8,
			maxPadding:    12,
			minRequestCnt: 2,
		},
		{
			name:          "tcp_golang_fp_and_huge_padding_safe",
			transport:     "tcp",
			spx:           "/big?p=2000000000",
			fp:            "HelloGolang",
			wantFirstURI:  "/big",
			minPadding:    0,
			maxPadding:    0,
			minRequestCnt: 1,
		},
		{
			name:          "tcp_negative_spider_params_safe",
			transport:     "tcp",
			spx:           "/check?p=-10&c=-2&t=-3&i=-5&r=-1",
			fp:            "chrome",
			wantFirstURI:  "/check",
			minPadding:    0,
			maxPadding:    0,
			minRequestCnt: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sni := strings.ReplaceAll(tc.name, "_", "-") + ".example.test"
			caFile, host, port, getReqs, cleanup := startFallbackTLSServer(t, sni)
			defer cleanup()

			// Run each case in an isolated subprocess with SSL_CERT_FILE pointing to our test CA
			// so x509.SystemCertPool stays isolated and any background spider panic kills the child.
			cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestRealityFallbackDoesNotPanic$")
			cmd.Env = append(os.Environ(),
				"KEQWRT_REALITY_FALLBACK_CHILD=1",
				"KEQWRT_TEST_ADDR="+net.JoinHostPort(host, strconv.Itoa(int(port))),
				"KEQWRT_TEST_TRANSPORT="+tc.transport,
				"KEQWRT_TEST_SNI="+sni,
				"KEQWRT_TEST_SPX="+tc.spx,
				"KEQWRT_TEST_FP="+tc.fp,
				"SSL_CERT_FILE="+caFile,
				"SSL_CERT_DIR=/nonexistent",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("REALITY fallback subprocess failed (%v):\n%s", err, string(out))
			}

			reqs := getReqs()
			if len(reqs) < tc.minRequestCnt {
				t.Fatalf("fallback server recorded %d spider request(s), want >= %d\nchild output:\n%s", len(reqs), tc.minRequestCnt, string(out))
			}
			if reqs[0].requestURI != tc.wantFirstURI {
				t.Fatalf("first spider request URI = %q, want %q", reqs[0].requestURI, tc.wantFirstURI)
			}
			for i, r := range reqs {
				if !r.hasPadding {
					t.Fatalf("spider request[%d] missing padding cookie", i)
				}
				if r.paddingLen < tc.minPadding || r.paddingLen > tc.maxPadding {
					t.Fatalf("spider request[%d] padding len = %d, want in [%d, %d]", i, r.paddingLen, tc.minPadding, tc.maxPadding)
				}
				parsed, perr := url.Parse(r.requestURI)
				if perr != nil {
					t.Fatalf("url.Parse(%q): %v", r.requestURI, perr)
				}
				q := parsed.Query()
				for _, forbidden := range []string{"p", "c", "t", "i", "r"} {
					if q.Has(forbidden) {
						t.Fatalf("spider request[%d] URI %q leaked spider param %q", i, r.requestURI, forbidden)
					}
				}
			}
		})
	}
}

func TestBuildVLESSRealityValidHandshake(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pqv := base64.RawURLEncoding.EncodeToString(mldsaKey.PublicKey().Bytes())

	var shortID [8]byte
	shortID[0], shortID[1] = 0xab, 0xcd

	for _, tc := range []struct {
		name     string
		fp       string
		useMLDSA bool
	}{
		{name: "x25519_uppercase_fp", fp: "Chrome", useMLDSA: false},
		{name: "x25519_mldsa65_pqv", fp: "HelloFirefox_148", useMLDSA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sni := "valid.example.test"
			_, destHost, destPort, _, cleanupDest := startFallbackTLSServer(t, sni)
			defer cleanupDest()

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			tcpAddr := ln.Addr().(*net.TCPAddr)

			srvNode := ServerNode{
				ID:         "s1",
				Proto:      "VLESS",
				Address:    "127.0.0.1",
				Port:       uint16(tcpAddr.Port),
				UUID:       "11111111-2222-3333-4444-555555555555",
				Transport:  "tcp",
				Security:   "reality",
				SNI:        sni,
				FP:         tc.fp,
				RealityPBK: pbk,
				RealitySID: "abcd",
				RealitySPX: "/app?p=4-8&r=10",
			}
			if tc.useMLDSA {
				srvNode.RealityPQV = pqv
			}
			ob, err := buildServerOutbound("proxy", &srvNode)
			if err != nil {
				t.Fatalf("buildServerOutbound: %v", err)
			}
			rc := extractRealityConfig(t, ob)

			var dialer net.Dialer
			srvCfg := &xtlsreality.Config{
				DialContext:            dialer.DialContext,
				Type:                   "tcp",
				Dest:                   net.JoinHostPort(destHost, strconv.Itoa(int(destPort))),
				PrivateKey:             priv,
				ServerNames:            map[string]bool{sni: true},
				ShortIds:               map[[8]byte]bool{shortID: true},
				SessionTicketsDisabled: true,
			}
			if tc.useMLDSA {
				srvCfg.Mldsa65Key = mldsaKey
			}
			for alpn := range 3 {
				xtlsreality.GlobalPostHandshakeRecordsLens.Store(srvCfg.Dest+" "+sni+" "+strconv.Itoa(alpn), []int{})
			}

			srvErrCh := make(chan error, 1)
			go func() {
				raw, aerr := ln.Accept()
				if aerr != nil {
					srvErrCh <- aerr
					return
				}
				defer raw.Close()
				rconn, herr := xtlsreality.Server(context.Background(), raw, srvCfg)
				if herr != nil {
					srvErrCh <- herr
					return
				}
				defer rconn.Close()
				buf := make([]byte, 4)
				if _, rerr := io.ReadFull(rconn, buf); rerr != nil {
					srvErrCh <- rerr
					return
				}
				_, werr := rconn.Write(buf)
				srvErrCh <- werr
			}()

			rawClient, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer rawClient.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			dest := xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(tcpAddr.Port))
			uConn, err := reality.UClient(rawClient, rc, ctx, dest)
			if err != nil {
				t.Fatalf("reality.UClient valid handshake failed: %v", err)
			}
			defer uConn.Close()
			if rcConn, ok := uConn.(*reality.UConn); !ok || !rcConn.Verified {
				t.Fatalf("expected verified *reality.UConn, got %T (verified=%v)", uConn, ok && rcConn.Verified)
			}
			if _, err := uConn.Write([]byte("ping")); err != nil {
				t.Fatalf("write: %v", err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(uConn, reply); err != nil {
				t.Fatalf("read: %v", err)
			}
			if string(reply) != "ping" {
				t.Fatalf("reply = %q, want %q", string(reply), "ping")
			}
			if serr := <-srvErrCh; serr != nil {
				t.Fatalf("server error: %v", serr)
			}
		})
	}
}

func TestRealityServerMinClientVerFallback(t *testing.T) {
	sni := "minver-fallback.example.test"
	caFile, destHost, destPort, getReqs, cleanup := startFallbackTLSServer(t, sni)
	defer cleanup()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	var shortID [8]byte
	shortID[0], shortID[1] = 0xab, 0xcd

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var dialer net.Dialer
	srvCfg := &xtlsreality.Config{
		DialContext:            dialer.DialContext,
		Type:                   "tcp",
		Dest:                   net.JoinHostPort(destHost, strconv.Itoa(int(destPort))),
		PrivateKey:             priv,
		MinClientVer:           []byte{99, 0, 0},
		ServerNames:            map[string]bool{sni: true},
		ShortIds:               map[[8]byte]bool{shortID: true},
		SessionTicketsDisabled: true,
	}
	for alpn := range 3 {
		xtlsreality.GlobalPostHandshakeRecordsLens.Store(srvCfg.Dest+" "+sni+" "+strconv.Itoa(alpn), []int{})
	}

	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rconn, herr := xtlsreality.Server(context.Background(), c, srvCfg)
				if herr == nil && rconn != nil {
					_ = rconn.Close()
				}
			}(raw)
		}
	}()

	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestRealityFallbackDoesNotPanic$")
	cmd.Env = append(os.Environ(),
		"KEQWRT_REALITY_FALLBACK_CHILD=1",
		"KEQWRT_TEST_ADDR="+ln.Addr().String(),
		"KEQWRT_TEST_TRANSPORT=xhttp",
		"KEQWRT_TEST_SNI="+sni,
		"KEQWRT_TEST_SPX=/minver?ok=1&p=6-10&r=10",
		"KEQWRT_TEST_FP=chrome",
		"KEQWRT_TEST_PBK="+pbk,
		"SSL_CERT_FILE="+caFile,
		"SSL_CERT_DIR=/nonexistent",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("REALITY server MinClientVer fallback subprocess failed (%v):\n%s", err, string(out))
	}

	reqs := getReqs()
	if len(reqs) < 1 {
		t.Fatalf("fallback destination received 0 spider requests\nchild output:\n%s", string(out))
	}
	if reqs[0].requestURI != "/minver?ok=1" {
		t.Fatalf("spider request URI = %q, want %q", reqs[0].requestURI, "/minver?ok=1")
	}
	if !reqs[0].hasPadding || reqs[0].paddingLen < 6 || reqs[0].paddingLen > 10 {
		t.Fatalf("spider padding = (present=%v, len=%d), want len in [6, 10]", reqs[0].hasPadding, reqs[0].paddingLen)
	}
}
