// Command judah-runtime-agent reports which packages are installed, loaded
// and running on a Linux host, and what it listens on and connects to. See
// docs/RUNTIME_AGENT.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/agent"
	"github.com/judahsecurity/judah-runtime-agent/internal/client"
	"github.com/judahsecurity/judah-runtime-agent/internal/ebpf"
	"github.com/judahsecurity/judah-runtime-agent/internal/hostinfo"
	"github.com/judahsecurity/judah-runtime-agent/internal/procfs"
	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

var version = "0.1.0"

type config struct {
	url, keyFile, mode     string
	interval               time.Duration
	once, dryRun, insecure bool
}

func main() {
	var cfg config
	flag.StringVar(&cfg.url, "url", "", "Judah base URL")
	flag.StringVar(&cfg.keyFile, "key-file", "/etc/judah/agent.key", "file holding the tfasm_ runtime agent key")
	flag.DurationVar(&cfg.interval, "interval", 15*time.Minute, "report window")
	flag.StringVar(&cfg.mode, "mode", "auto", "auto, ebpf (fail if unavailable) or proc")
	flag.BoolVar(&cfg.once, "once", false, "take one snapshot, send it, exit")
	flag.BoolVar(&cfg.dryRun, "dry-run", false, "print the report instead of sending it")
	flag.BoolVar(&cfg.insecure, "insecure-http", false, "allow an http:// URL (local testing only)")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := run(cfg); err != nil {
		log.Fatalf("judah-runtime-agent: %v", err)
	}
}

func run(cfg config) error {
	if cfg.mode != "auto" && cfg.mode != "ebpf" && cfg.mode != "proc" {
		return fmt.Errorf("--mode must be auto, ebpf or proc")
	}
	if cfg.interval < time.Minute {
		return fmt.Errorf("--interval must be at least 1m")
	}
	var c *client.Client
	if !cfg.dryRun {
		var err error
		if c, err = newClient(cfg); err != nil {
			return err
		}
	}
	host, err := hostinfo.Collect()
	if err != nil {
		return err
	}
	a := agent.New(procfs.FS{Root: "/proc"}, host, version)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	emit := func(r *report.Report) error {
		if cfg.dryRun {
			if err := r.Validate(); err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(r)
		}
		return c.Send(ctx, r)
	}

	if cfg.once {
		// A single snapshot covers no eBPF window, so it is always proc mode.
		now := time.Now().UTC()
		r, err := snapshotReport(a, "proc", now, now, nil, 0)
		if err != nil {
			return err
		}
		return emit(r)
	}

	var col *ebpf.Collector
	if cfg.mode != "proc" {
		col, err = ebpf.Start()
		if err != nil {
			if cfg.mode == "ebpf" {
				return fmt.Errorf("eBPF unavailable: %w", err)
			}
			log.Printf("eBPF unavailable, reporting /proc snapshots only: %v", err)
		} else {
			defer col.Close()
			log.Printf("eBPF attached (mmap hook: %s)", col.MmapHook)
		}
	}
	mode := "proc"
	var continuousSince *time.Time
	if col != nil {
		mode = "ebpf"
		t := time.Now().UTC()
		continuousSince = &t
		events := make(chan ebpf.Event, 8192)
		go func() {
			if err := col.Run(ctx, events); err != nil {
				log.Printf("eBPF reader stopped: %v", err)
			}
		}()
		go func() {
			retry := time.NewTicker(200 * time.Millisecond)
			defer retry.Stop()
			for {
				select {
				case ev := <-events:
					a.HandleEvent(ev, time.Now().UTC())
				case <-retry.C:
					a.RetryPending(5)
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	var lastLost uint64
	start := time.Now().UTC()
	ticker := time.NewTicker(cfg.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		end := time.Now().UTC()
		var lost uint64
		if col != nil {
			total, err := col.LostEvents()
			if err != nil {
				log.Printf("read lost-event counter: %v", err)
				total = lastLost + 1 // unknown loss: do not claim continuity
			}
			lost = total - lastLost
			if lost > 0 {
				t := end
				continuousSince = &t // coverage restarts now
			}
			lastLost = total
		}
		r, err := snapshotReport(a, mode, start, end, continuousSince, lost)
		start = end
		if err != nil {
			log.Printf("window %s: %v", end.Format(time.RFC3339), err)
			continue
		}
		if err := emit(r); err != nil {
			var perm *client.PermanentError
			if errors.As(err, &perm) && (perm.Status == 401 || perm.Status == 403) {
				return err // a revoked or wrong key will not fix itself
			}
			log.Printf("window %s not delivered: %v", end.Format(time.RFC3339), err)
		}
	}
}

func snapshotReport(a *agent.Agent, mode string, start, end time.Time, since *time.Time, lost uint64) (*report.Report, error) {
	snap, err := a.FS.Snapshot()
	if err != nil {
		return nil, err
	}
	a.ApplySnapshot(snap, end)
	a.Agg.SetPackages(a.Inventory(snap))
	r := a.Finish(mode, start, end, since, lost)
	if a.Unresolved > 0 {
		log.Printf("window %s: %d library loads could not be resolved to a path (process exited first)",
			end.Format(time.RFC3339), a.Unresolved)
		a.Unresolved = 0
	}
	if err := r.Validate(); err != nil {
		return nil, err // over a cap: refuse rather than send a partial list
	}
	return r, nil
}

func newClient(cfg config) (*client.Client, error) {
	u, err := url.Parse(cfg.url)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("--url must be an absolute URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && cfg.insecure) {
		return nil, fmt.Errorf("--url must use https (use --insecure-http only for local testing)")
	}
	info, err := os.Stat(cfg.keyFile)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		log.Printf("warning: %s is readable by other users; use mode 0600", cfg.keyFile)
	}
	raw, err := os.ReadFile(cfg.keyFile)
	if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(key, "tfasm_") {
		return nil, fmt.Errorf("%s does not hold a tfasm_ agent key", cfg.keyFile)
	}
	return &client.Client{URL: cfg.url, Key: key, UserAgent: "judah-runtime-agent/" + version,
		Attempts: 5, Backoff: 5 * time.Second}, nil
}
