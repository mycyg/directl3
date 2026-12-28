package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mycyg/directl3/pkg/directl3"
	dl3runtime "github.com/mycyg/directl3/pkg/directl3/runtime"
)

const version = "1.1.0"

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// Subcommand: `directl3 keygen`
	if len(os.Args) > 1 && os.Args[1] == "keygen" {
		runKeygen()
		return
	}

	var (
		configPath       = flag.String("config", "", "Path to JSON config file (CLI flags override file values)")
		mode             = flag.String("mode", "", "Operating mode: client or server")
		transportName    = flag.String("transport", "", "Transport: reality-std (default), lowentropy, or connect-ip")
		listen           = flag.String("listen", "", "Server listen address(es), comma-separated (e.g. :443,:8443)")
		server           = flag.String("server", "", "Client target server address (e.g. host:443)")
		peerID           = flag.String("peer-id", "", "Client peer identifier")
		tokenHex         = flag.String("token-hex", "", "Client 64-char hex peer authentication token")
		realityPrivKey   = flag.String("reality-private-key", "", "Server X25519 private key (hex or base64)")
		realityPubKey    = flag.String("reality-public-key", "", "Client server X25519 public key (hex or base64)")
		realityDest      = flag.String("reality-dest", "", "Server REALITY borrow destination host:port")
		realitySNI       = flag.String("reality-sni", "", "REALITY ServerName (SNI); server accepts comma-separated allowlist")
		realityShortID   = flag.String("reality-short-id", "", "Client 16-char hex REALITY ShortID")
		tfcProfile       = flag.String("tfc-profile", "", "TFC profile: stealth-bucket (default), tfc-cbr, or perf")
		dormantMode      = flag.String("dormant-mode", "", "Idle dormant mode: keep_lane0 (default), close_all, or disabled")
		tunName          = flag.String("tun-name", "", "TUN interface name (default tun-dl3)")
		tunMTU           = flag.Int("tun-mtu", 0, "TUN MTU (default 1380)")
		tunCIDR          = flag.String("tun-cidr", "", "Optional TUN IP/prefix (configured only if running as root)")
		lanes            = flag.Int("lanes", 0, "Total TCP lanes including Lane 0 express (default 5)")
		bulkQueueCap     = flag.Int("bulk-queue-cap", 0, "Per-bulk-lane bounded queue packets (default 112)")
		bulkECNThreshold = flag.Int("bulk-ecn-threshold", 0, "Bulk lane ECN CE mark threshold packets (default 56)")
		notsentLowat     = flag.Int("notsent-lowat", 0, "Bulk/single-lane TCP_NOTSENT_LOWAT bytes (default 98304)")
		bulkCC           = flag.String("bulk-cc", "", "Bulk lane congestion control: bbr (default) or brutal")
		brutalMbps       = flag.Int("brutal-mbps", -1, "Target Mbps per bulk lane when bulk-cc=brutal")
		statsInterval    = flag.Duration("stats-interval", -1, "Periodic stats log interval (default 10s, 0=disable)")
		statsFile        = flag.String("stats-file", "", "SIGUSR1 JSON stats dump path (default /tmp/directl3-stats.json)")
		showVersion      = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("directl3 %s\n", version)
		return
	}

	var cfg directl3.Config
	var err error
	if *configPath != "" {
		cfg, err = directl3.LoadConfigFile(*configPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	} else {
		cfg = directl3.DefaultConfig()
	}

	// Apply explicit CLI overrides.
	if *mode != "" {
		cfg.Mode = *mode
	}
	if *transportName != "" {
		cfg.Transport = *transportName
	}
	if *listen != "" {
		parts := strings.Split(*listen, ",")
		cfg.ListenAddrs = cfg.ListenAddrs[:0]
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				cfg.ListenAddrs = append(cfg.ListenAddrs, s)
			}
		}
	}
	if *server != "" {
		cfg.Server = *server
	}
	if *peerID != "" {
		cfg.PeerID = *peerID
	}
	if *tokenHex != "" {
		cfg.TokenHex = *tokenHex
	}
	if *realityPrivKey != "" {
		cfg.RealityPrivateKey = *realityPrivKey
	}
	if *realityPubKey != "" {
		cfg.RealityPublicKey = *realityPubKey
	}
	if *realityDest != "" {
		cfg.RealityDest = *realityDest
	}
	if *realitySNI != "" {
		if strings.EqualFold(cfg.Mode, directl3.ModeServer) {
			parts := strings.Split(*realitySNI, ",")
			cfg.RealityServerNames = cfg.RealityServerNames[:0]
			for _, p := range parts {
				if s := strings.TrimSpace(p); s != "" {
					cfg.RealityServerNames = append(cfg.RealityServerNames, s)
				}
			}
		} else {
			cfg.RealityServerName = strings.TrimSpace(*realitySNI)
		}
	}
	if *realityShortID != "" {
		cfg.RealityShortID = *realityShortID
	}
	if *tfcProfile != "" {
		cfg.TFC.Profile = *tfcProfile
	}
	if *dormantMode != "" {
		cfg.Lifecycle.DormantMode = *dormantMode
	}
	if *tunName != "" {
		cfg.TunName = *tunName
	}
	if *tunMTU > 0 {
		cfg.TunMTU = *tunMTU
	}
	if *tunCIDR != "" {
		cfg.TunCIDR = *tunCIDR
	}
	if *lanes > 0 {
		cfg.Lanes = *lanes
	}
	if *bulkQueueCap > 0 {
		cfg.BulkQueueCap = *bulkQueueCap
	}
	if *bulkECNThreshold > 0 {
		cfg.BulkECNThreshold = *bulkECNThreshold
	}
	if *notsentLowat > 0 {
		cfg.NotsentLowat = *notsentLowat
	}
	if *bulkCC != "" {
		cfg.BulkCC = *bulkCC
	}
	if *brutalMbps >= 0 {
		cfg.BrutalMbps = *brutalMbps
	}
	if *statsInterval >= 0 {
		cfg.StatsInterval = directl3.Duration(*statsInterval)
	}
	if *statsFile != "" {
		cfg.StatsFile = *statsFile
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}

	tunDev, err := directl3.OpenTUN(cfg.TunName, cfg.TunMTU, cfg.TunCIDR)
	if err != nil {
		log.Fatalf("open TUN %s: %v", cfg.TunName, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		engine *directl3.Engine
		srvRT  *dl3runtime.ServerRuntime
		cliRT  *dl3runtime.ClientRuntime
	)

	if cfg.Mode == directl3.ModeServer {
		srvRT, err = dl3runtime.BuildServer(cfg, tunDev, nil)
		if err != nil {
			_ = tunDev.Close()
			log.Fatalf("init server runtime: %v", err)
		}
		engine = srvRT.Engine
	} else {
		cliRT, err = dl3runtime.BuildClient(cfg, tunDev, nil)
		if err != nil {
			_ = tunDev.Close()
			log.Fatalf("init client runtime: %v", err)
		}
		engine = cliRT.Engine
	}

	// SIGUSR1 dumps live JSON stats without interrupting traffic.
	usrCh := make(chan os.Signal, 2)
	signal.Notify(usrCh, syscall.SIGUSR1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-usrCh:
				snap := engine.Snapshot()
				if err := snap.WriteJSON(cfg.StatsFile); err != nil {
					log.Printf("SIGUSR1 write stats %s failed: %v", cfg.StatsFile, err)
				} else {
					log.Printf("SIGUSR1 wrote stats JSON to %s (%s)", cfg.StatsFile, snap.FormatLine())
				}
			}
		}
	}()

	// SIGHUP reloads peers online in server mode (instant revocation & additions, zero disruption to unaffected peers).
	if srvRT != nil {
		hupCh := make(chan os.Signal, 2)
		signal.Notify(hupCh, syscall.SIGHUP)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupCh:
					if *configPath == "" {
						log.Printf("SIGHUP ignored: no -config file specified")
						continue
					}
					revoked, err := srvRT.ReloadConfigFile(*configPath)
					if err != nil {
						log.Printf("SIGHUP reload %s failed (existing peers preserved): %v", *configPath, err)
					} else {
						log.Printf("SIGHUP reloaded %s cleanly (revoked_peers=%v active_peers=%d)", *configPath, revoked, len(srvRT.PeerStore.ActivePeers()))
					}
				}
			}
		}()
	}

	// Graceful shutdown on SIGINT / SIGTERM.
	termCh := make(chan os.Signal, 1)
	signal.Notify(termCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-termCh
		log.Printf("received %s, shutting down directl3 (%s)", sig, engine.Snapshot().FormatLine())
		cancel()
		time.AfterFunc(5*time.Second, func() {
			log.Fatalf("forced exit after shutdown timeout")
		})
	}()

	log.Printf("starting directl3 %s mode=%s transport=%s tfc=%s dormant=%s tun=%s mtu=%d lanes=%d bulk_q=%d ecn_th=%d lowat=%d bulk_cc=%s (uid=%d gid=%d)",
		version, cfg.Mode, cfg.Transport, cfg.TFC.Profile, cfg.Lifecycle.DormantMode,
		tunDev.Name(), tunDev.MTU(), cfg.Lanes, cfg.BulkQueueCap, cfg.BulkECNThreshold, cfg.NotsentLowat, cfg.BulkCC,
		os.Geteuid(), os.Getegid())

	if srvRT != nil {
		err = srvRT.Run(ctx)
	} else {
		err = cliRT.Run(ctx)
	}
	if err != nil {
		log.Fatalf("directl3 exited with error: %v", err)
	}
	log.Printf("directl3 stopped cleanly")
}

func runKeygen() {
	res, err := directl3.Keygen()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Fatalf("marshal keygen output: %v", err)
	}
	fmt.Println(string(out))
}
