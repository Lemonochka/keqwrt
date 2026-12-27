package keqwrt

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	appdispatcher "github.com/xtls/xray-core/app/dispatcher"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const (
	DefaultPingURL     = "https://connectivitycheck.gstatic.com/generate_204"
	DefaultPingTimeout = 4 * time.Second
	pingBatchSize      = 2
	pingWorkers        = 2
)

// ProxyPingURL is overridden only in unit tests against a local 204 endpoint.
var ProxyPingURL = DefaultPingURL

type PingOutcome struct {
	Ms int
	OK bool
}

// PingServersSlice measures real HTTP 204 round-trip latency through each server outbound.
func PingServersSlice(servers []ServerNode) {
	PingServersProxy(servers, false, DefaultPingTimeout)
}

func PingServersProxy(servers []ServerNode, ipv6 bool, timeout time.Duration) []PingOutcome {
	return PingServersBatched(servers, ipv6, timeout, nil)
}

func PingServersBatched(servers []ServerNode, ipv6 bool, timeout time.Duration, onBatch func(map[string]PingOutcome)) []PingOutcome {
	outcomes := make([]PingOutcome, len(servers))
	if len(servers) == 0 {
		return outcomes
	}
	if timeout <= 0 {
		timeout = DefaultPingTimeout
	}

	type job struct {
		start, end int
		retry      bool
	}
	type result struct {
		idx   int
		out   PingOutcome
		retry bool
	}

	count := (len(servers) + pingBatchSize - 1) / pingBatchSize
	jobs := make(chan job, count+len(servers))
	done := make(chan result, pingWorkers*pingBatchSize)
	for start := 0; start < len(servers); start += pingBatchSize {
		jobs <- job{start, min(start+pingBatchSize, len(servers)), false}
	}
	var wg sync.WaitGroup
	for range min(pingWorkers, count) {
		wg.Go(func() {
			for j := range jobs {
				pingBatch(servers[j.start:j.end], ipv6, timeout, func(i int, out PingOutcome, networkFailure bool) {
					done <- result{j.start + i, out, networkFailure && !j.retry}
				})
			}
		})
	}

	var part map[string]PingOutcome
	var publish <-chan time.Time
	flush := func() {
		if len(part) > 0 {
			onBatch(part)
			part = nil
			publish = nil
		}
	}
	for remaining := len(servers); remaining > 0; {
		select {
		case <-publish:
			flush()
		case r := <-done:
			if r.retry {
				jobs <- job{r.idx, r.idx + 1, true}
				continue
			}
			remaining--
			outcomes[r.idx] = r.out
			n := &servers[r.idx]
			applyPingOutcome(n, r.out)
			if onBatch != nil && n.ID != "" {
				if part == nil {
					part = make(map[string]PingOutcome)
					publish = time.After(250 * time.Millisecond)
				}
				part[n.ID] = r.out
				if len(part) >= pingWorkers*pingBatchSize {
					flush()
				}
			}
		}
	}
	close(jobs)
	flush()
	wg.Wait()
	return outcomes
}

func pingBatch(batch []ServerNode, ipv6 bool, timeout time.Duration, report func(int, PingOutcome, bool)) {
	type item struct {
		idx int
		ob  *core.OutboundHandlerConfig
	}
	var valid []item
	for i := range batch {
		tag := "ping_" + string(rune('a'+i))
		ob, err := buildServerOutboundWithStrategy(tag, &batch[i], ipv6)
		if err != nil {
			report(i, PingOutcome{}, false)
			continue
		}
		valid = append(valid, item{i, ob})
	}
	if len(valid) == 0 {
		return
	}
	var run func([]item)
	run = func(group []item) {
		var outbounds []*core.OutboundHandlerConfig
		for _, it := range group {
			outbounds = append(outbounds, it.ob)
		}
		inst, err := startPingCore(outbounds)
		if err != nil {
			if len(group) == 1 {
				report(group[0].idx, PingOutcome{}, false)
				return
			}
			mid := len(group) / 2
			run(group[:mid])
			run(group[mid:])
			return
		}
		defer inst.Close()
		var probes sync.WaitGroup
		for _, it := range group {
			probes.Go(func() {
				ms, ok := probeOutboundHTTP(inst, it.ob.Tag, ProxyPingURL, timeout)
				report(it.idx, PingOutcome{Ms: ms, OK: ok}, !ok)
			})
		}
		probes.Wait()
	}
	run(valid)
}

func startPingCore(outbounds []*core.OutboundHandlerConfig) (*core.Instance, error) {
	// Omit applog.Config so core.New never replaces the process-wide log handler.
	cfg := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&appdispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&apppolicy.Config{}),
		},
		Outbound: outbounds,
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

func applyPingOutcome(n *ServerNode, res PingOutcome) {
	if res.OK {
		ms := res.Ms
		if ms < 1 {
			ms = 1
		}
		n.Ping = &ms
		n.Dead = false
		n.FailCount = 0
	} else {
		n.Ping = nil
		n.Dead = true
		n.FailCount++
	}
}

// Two consecutive GETs over keep-alive: 1st warms DNS + Reality/TLS + exit, 2nd measures pure proxy RTT.
func probeOutboundHTTP(inst *core.Instance, tag, targetURL string, timeout time.Duration) (int, bool) {
	u, err := url.Parse(targetURL)
	if err != nil || u == nil {
		return 0, false
	}
	skipVerify := isLoopbackHost(u.Hostname()) || !hasSystemCABundle()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: skipVerify,
		},
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     10 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dest, derr := xnet.ParseDestination("tcp:" + addr)
			if derr != nil {
				return nil, derr
			}
			pctx := session.SetForcedOutboundTagToContext(ctx, tag)
			return core.Dial(pctx, inst, dest)
		},
	}
	defer tr.CloseIdleConnections()

	cli := &http.Client{Transport: tr}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ms1, ok1 := singleHTTPProbe(ctx, cli, targetURL)
	if !ok1 {
		return 0, false
	}
	best := ms1

	rem := time.Until(deadlineOr(ctx, time.Now().Add(1200*time.Millisecond)))
	if rem > 200*time.Millisecond {
		if rem > 1200*time.Millisecond {
			rem = 1200 * time.Millisecond
		}
		ctx2, cancel2 := context.WithTimeout(ctx, rem)
		if ms2, ok2 := singleHTTPProbe(ctx2, cli, targetURL); ok2 && ms2 < best {
			best = ms2
		}
		cancel2()
	}
	if best < 1 {
		best = 1
	}
	return best, true
}

func deadlineOr(ctx context.Context, fallback time.Time) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return fallback
}

func singleHTTPProbe(ctx context.Context, cli *http.Client, targetURL string) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", "KEQDIS/1.0")
	t0 := time.Now()
	resp, err := cli.Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, false
	}
	ms := int(time.Since(t0).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func isLoopbackHost(h string) bool {
	h = strings.TrimSpace(h)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

var (
	caCheckOnce sync.Once
	caAvailable bool
)

func hasSystemCABundle() bool {
	caCheckOnce.Do(func() {
		for _, p := range []string{
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/ssl/cert.pem",
			"/etc/pki/tls/certs/ca-bundle.crt",
		} {
			if st, err := os.Stat(p); err == nil && st.Size() > 0 {
				caAvailable = true
				return
			}
		}
		if entries, err := os.ReadDir("/etc/ssl/certs"); err == nil && len(entries) > 0 {
			caAvailable = true
			return
		}
		// Non-Linux test hosts (Windows/macOS) use OS certificate store via crypto/x509.
		if os.PathSeparator == '\\' {
			caAvailable = true
		}
	})
	return caAvailable
}
