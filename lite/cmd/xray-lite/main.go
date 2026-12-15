// xray-lite: minimal xray runner and keqwrt controller for OpenWrt routers.
//
// Reads protobuf configs (config.pb) so the JSON config layer (infra/conf),
// which imports every protocol, is not linked in.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/lite/distro/core"
	"github.com/xtls/xray-core/lite/keqwrt"
)

func main() {
	if os.Getenv("SSL_CERT_DIR") == "" {
		if st, err := os.Stat("/etc/ssl/certs"); err == nil && st.IsDir() {
			_ = os.Setenv("SSL_CERT_DIR", "/etc/ssl/certs")
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		os.Exit(keqwrt.RunCLI(os.Args[2:]))
	}

	cfg := flag.String("c", "config.pb", "config file")
	mem := flag.Int("mem", 0, "soft memory limit in MB (0 = Go default)")
	sock := flag.String("sock", "", "optional unix control socket path")
	statePath := flag.String("state", keqwrt.DefaultStatePath, "keqwrt state.json path")
	listsDir := flag.String("lists", keqwrt.DefaultListsDir, "keqwrt lists dir")
	ver := flag.Bool("version", false, "print version")
	flag.Parse()

	if *ver {
		fmt.Println(strings.Join(core.VersionStatement(), "\n"))
		return
	}
	if *mem > 0 {
		debug.SetMemoryLimit(int64(*mem) << 20)
	}
	effLists := keqwrt.EffectiveListsDir(*listsDir)
	if effLists != "" {
		_ = os.Setenv("xray.location.asset", effLists)
		_ = os.Setenv("XRAY_LOCATION_ASSET", effLists)
	}
	if *sock != "" {
		st, _ := keqwrt.LoadState(*statePath)
		keqwrt.ConfigureRoutingEngine(st)
	}

	f, err := os.Open(*cfg)
	if err != nil {
		fatal("open config", err)
	}
	c, err := core.LoadConfig(core.GetFormat(*cfg), f)
	f.Close()
	if err != nil {
		fatal("load config", err)
	}
	server, err := core.New(c)
	if err != nil {
		fatal("create", err)
	}

	if err := server.Start(); err != nil {
		fatal("start", err)
	}

	var rt *keqwrt.DaemonRuntime
	if *sock != "" {
		rt, err = keqwrt.StartDaemonRuntime(server, *sock, *statePath, effLists)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warn: control socket:", err)
		}
	}
	runtime.GC()
	debug.FreeOSMemory()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	if rt != nil {
		rt.Close()
	}
	server.Close()
}

func fatal(what string, err error) {
	fmt.Fprintln(os.Stderr, what+":", err)
	os.Exit(1)
}
