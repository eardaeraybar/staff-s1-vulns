// Staff prioritises the vulnerabilities SentinelOne finds in our own sites. It mirrors
// SentinelOne Application Risk (applications, their CVEs, the endpoints they run on), adds the
// exploitation signals that matter (CISA KEV, FIRST EPSS, CISA SSVC), sorts every CVE into a
// priority tier with plain reasons, and raises signals when something changes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const version = "1.0.0"

func main() {
	cfgPath := flag.String("config", defaultConfigPath(), "path to config file (optional)")
	listen := flag.String("listen", "", "listen address (overrides config)")
	once := flag.Bool("sync-once", false, "sync every source once, then exit")
	setTok := flag.String("set-token", "", "store a secret in the OS credential store: sentinelone or smtp")
	listSites := flag.Bool("list-sites", false, "list the SentinelOne sites the token can read (IDs for sentinelone.site_ids), then exit")
	demo := flag.Bool("demo", false, "run with demo data: no token, no network, nothing written to disk")
	ver := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *ver {
		fmt.Println("Staff", version)
		return
	}
	if *demo {
		cfg := defaultConfig()
		if *listen != "" {
			cfg.Listen = *listen
		}
		now := time.Now().UTC()
		store, rec, err := demoStore(cfg, now)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		serve(ctx, &Server{s: store, y: demoSyncer(store, cfg, now), rec: rec, cfg: cfg, started: now, demo: true}, "demo data")
		return
	}
	if *setTok != "" {
		if err := setSecret(*setTok); err != nil {
			log.Fatal(err)
		}
		return
	}

	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if *listSites {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := listS1Sites(ctx, cfg.SentinelOne); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("open store in %s: %v", cfg.DataDir, err)
	}
	if cfg.SentinelOne.Enabled() {
		if n := store.keepSites(cfg.SentinelOne.SiteIDs); n > 0 {
			log.Printf("removed %d applications of sites no longer in sentinelone.site_ids", n)
			store.Save()
		}
	}
	client := NewClient()
	syncer := NewSyncer(client, store, cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		failed := false
		for _, j := range syncer.Jobs {
			if err := syncer.RunOnce(ctx, j); err != nil {
				failed = true
			}
		}
		if failed {
			os.Exit(1)
		}
		return
	}

	if err := cfg.checkListen(); err != nil {
		log.Fatal(err)
	}
	rec := NewRecordCache(client)
	notifier := NewNotifier(store, cfg, rec)
	srv := &Server{s: store, y: syncer, rec: rec, cfg: cfg, n: notifier, started: time.Now()}
	syncer.ssvc = srv.ssvc
	syncer.Start(ctx)
	notifier.Start(ctx)
	serve(ctx, srv, "data: "+cfg.DataDir)
	if err := store.Save(); err != nil {
		log.Printf("save: %v", err)
	}
}

// serve runs the console until ctx ends.
func serve(ctx context.Context, srv *Server, note string) {
	if err := srv.cfg.checkListen(); err != nil {
		log.Fatal(err)
	}
	hs := &http.Server{Addr: srv.cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(sh)
	}()
	fmt.Printf("Staff %s on http://%s  (%s)\n", version, srv.cfg.Listen, note)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
