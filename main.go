package main

import (
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/server"
	"github.com/xeland314/catsplash/state"
)

func main() {
	// 1. Load configuration
	cfgPath := "config.toml"
	if _, err := os.Stat("/opt/catsplash/config.toml"); err == nil {
		cfgPath = "/opt/catsplash/config.toml"
	}
	cfg, err := config.Load(cfgPath, os.Args[1:])
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// 2. Open database
	db, err := state.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	defer func() { _ = db.Close() }()

	// 3. Initialize firewall
	fw := firewall.New(cfg.Iface, cfg.WanIface, nil)
	fw.DownloadSpeed = cfg.DownloadSpeed
	fw.UploadSpeed = cfg.UploadSpeed
	if err := fw.Init(); err != nil {
		log.Fatalf("Failed to initialize firewall: %v", err)
	}
	// Ensure cleanup on exit
	defer func() {
		log.Println("Cleaning up firewall rules...")
		// Never released: no session may change once the rules are being removed.
		db.SessionMu.Lock()
		// Remove per-client rules too; DB state is kept so they are
		// restored on the next start.
		if clients, err := db.ListAuthenticated(); err == nil {
			for _, c := range clients {
				if err := fw.BlockClient(c.MAC, c.IP); err != nil {
					log.Printf("Warning: cleanup failed for %s: %v", state.MaskMAC(c.MAC), err)
				}
			}
		} else {
			log.Printf("Warning: could not list clients for cleanup: %v", err)
		}
		fw.Teardown()
	}()

	// 4. Setup redirect (DNAT)
	portalIP := "192.168.10.1"
	if u, err := url.Parse(cfg.RedirectURL); err == nil && u.Hostname() != "" {
		portalIP = u.Hostname()
	}
	if err := fw.SetupRedirect(portalIP, cfg.PortalPort); err != nil {
		// #nosec G706
		log.Printf("Warning: failed to setup redirect to %s: %v", portalIP, err) // lopdp:ignore — portalIP is config, not user PII
	}

	// 4.5 Restore firewall rules for clients still authenticated in the DB
	// (e.g. after a restart). handleAuth treats already-authenticated clients
	// as a no-op, so without this they would be stuck without connectivity.
	if clients, err := db.ListAuthenticated(); err != nil {
		log.Printf("Warning: could not list authenticated clients to restore: %v", err)
	} else {
		for _, c := range clients {
			if err := fw.AllowClient(c.MAC, c.IP); err != nil {
				log.Printf("Warning: failed to restore rules for %s (%s): %v", state.MaskMAC(c.MAC), state.MaskIP(c.IP), err)
			}
		}
	}

	// 5. Start Session Reaper
	reaper := state.NewReaper(db, cfg.SessionTimeout, cfg.IdleTimeout, func(mac, ip string) error {
		log.Printf("Expiring session for %s (%s)", state.MaskMAC(mac), state.MaskIP(ip))
		return fw.BlockClient(mac, ip)
	})
	go reaper.Start(10 * time.Second)

	// 5.5 Start Traffic Monitor and removal of stale rules
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		for range ticker.C {
			checkQuotas(db, fw)
			reconcile(db, fw)
		}
	}()

	// 6. Start Web Server
	srv := server.New(cfg, db, fw)
	go func() {
		// #nosec G706
		log.Printf("Starting portal server on :%d", cfg.PortalPort)
		if err := srv.Start(); err != nil {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	// 7. Handle termination signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	log.Println("Catsplash is running. Press Ctrl+C to stop.")
	<-sigChan
	log.Println("Shutting down...")
}

// checkQuotas accounts for the traffic of each client and cuts off those that have
// used up their quota.
func checkQuotas(db *state.DB, fw *firewall.Firewall) {
	db.SessionMu.Lock()
	defer db.SessionMu.Unlock()

	stats, err := fw.QueryTrafficCounters()
	if err != nil {
		log.Printf("Error querying traffic counters: %v", err)
		return
	}

	// List authenticated clients to check quotas
	clients, err := db.ListAuthenticated()
	if err != nil {
		log.Printf("Error listing authenticated clients: %v", err)
		return
	}

	for _, c := range clients {
		stat, found := stats[strings.ToLower(c.MAC)]
		if !found {
			continue
		}

		// Update database
		totalIn, totalOut, err := db.AddTraffic(c.MAC, stat.BytesIn, stat.BytesOut)
		if err != nil {
			log.Printf("Error updating traffic for %s: %v", state.MaskMAC(c.MAC), err)
			continue
		}

		// Check data limit against cumulative usage
		totalBytes := totalIn + totalOut
		if c.MaxBytes > 0 && totalBytes >= c.MaxBytes {
			log.Printf("Client %s (%s) exceeded data quota (%d >= %d bytes). Expiring session...", state.MaskMAC(c.MAC), state.MaskIP(c.IP), totalBytes, c.MaxBytes)
			if err := fw.BlockClient(c.MAC, c.IP); err != nil {
				log.Printf("Error blocking client: %v", err)
			}
			_ = db.Deauthenticate(c.MAC)
		}
	}
}

// reconcile removes the firewall rules of clients without an active session.
func reconcile(db *state.DB, fw *firewall.Firewall) {
	db.SessionMu.Lock()
	defer db.SessionMu.Unlock()

	removed, err := fw.Reconcile(func() ([]firewall.ClientRule, error) {
		clients, err := db.ListAuthenticated()
		if err != nil {
			return nil, err
		}
		rules := make([]firewall.ClientRule, 0, len(clients))
		for _, c := range clients {
			rules = append(rules, firewall.ClientRule{MAC: c.MAC, IP: c.IP})
		}
		return rules, nil
	})
	if err != nil {
		log.Printf("Error removing stale firewall rules, will retry: %v", err)
	}
	if removed > 0 {
		log.Printf("Removed %d stale firewall rules", removed)
	}
}
