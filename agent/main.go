package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openpatch/agent/internal/client"
	"github.com/openpatch/agent/internal/config"
	"github.com/openpatch/agent/internal/report"
	"github.com/openpatch/agent/internal/service"
	"github.com/openpatch/agent/internal/tasks"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	command := ""
	if len(os.Args) > 1 {
		command = strings.ToLower(strings.TrimSpace(os.Args[1]))
	}
	switch command {
	case "install-service", "--install-service":
		if err := service.Install(); err != nil {
			log.Fatalf("install service: %v", err)
		}
		log.Print("OpenPatch agent service installed")
		return
	case "uninstall-service", "--uninstall-service":
		if err := service.Uninstall(); err != nil {
			log.Fatalf("uninstall service: %v", err)
		}
		log.Print("OpenPatch agent service removed")
		return
	case "version", "--version", "-v":
		fmt.Println(config.Version)
		return
	case "inventory", "--inventory":
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		snapshot := report.Collect(ctx)
		encoded, err := json.MarshalIndent(snapshot, "", "  ")
		if err != nil {
			log.Fatalf("encode inventory: %v", err)
		}
		fmt.Println(string(encoded))
		return
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if cfg.ServerURL == "" {
		log.Fatalf("OPENPATCH_SERVER_URL is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	api, err := client.New(cfg)
	if err != nil {
		log.Fatalf("create client: %v", err)
	}
	if cfg.AgentSecret == "" {
		if err := enroll(ctx, cfg, api); err != nil {
			log.Fatalf("enroll: %v", err)
		}
		api, err = client.New(cfg)
		if err != nil {
			log.Fatalf("create client after enrollment: %v", err)
		}
	}

	if api.NeedsRotation() {
		expires, _ := api.CertificateExpiresAt()
		log.Printf("client certificate expires %s; requesting rotation", expires.UTC().Format(time.RFC3339))
		if err := api.RotateCertificate(ctx); err != nil {
			log.Printf("certificate rotation: %v (continuing with the existing certificate)", err)
		} else if refreshed, err := client.New(cfg); err == nil {
			api = refreshed
			log.Print("client certificate rotated")
		}
	}

	log.Printf("OpenPatch agent %s starting as node %s", config.Version, cfg.NodeID)
	runner := &tasks.Runner{Client: api}
	run(ctx, cfg, api, runner)
	log.Print("OpenPatch agent stopped")
}

func enroll(ctx context.Context, cfg *config.Config, api *client.Client) error {
	token := strings.TrimSpace(os.Getenv("OPENPATCH_ENROLLMENT_TOKEN"))
	if token == "" {
		return fmt.Errorf("no agent secret and OPENPATCH_ENROLLMENT_TOKEN is empty; run the installer or provide a one-time token")
	}
	snapshot := report.Collect(ctx)
	if _, err := api.Register(ctx, token, snapshot.Host); err != nil {
		return err
	}
	_ = api.Inventory(ctx, snapshot.Host, snapshot.Apps, snapshot.Checks, snapshot.Updates)
	log.Printf("enrolled as %s", cfg.NodeID)
	return nil
}

func run(ctx context.Context, cfg *config.Config, api *client.Client, runner *tasks.Runner) {
	heartbeat := cfg.HeartbeatEvery
	if heartbeat < 10*time.Second {
		heartbeat = 30 * time.Second
	}
	inventoryEvery := 6 * time.Hour
	lastInventory := time.Time{}
	rotationEvery := time.Hour
	lastRotationCheck := time.Now()

	cycle := func() {
		if time.Since(lastRotationCheck) >= rotationEvery {
			lastRotationCheck = time.Now()
			if api.NeedsRotation() {
				expires, _ := api.CertificateExpiresAt()
				log.Printf("client certificate expires %s; requesting rotation", expires.UTC().Format(time.RFC3339))
				if err := api.RotateCertificate(ctx); err != nil {
					log.Printf("certificate rotation: %v (continuing with the existing certificate)", err)
				} else {
					log.Print("client certificate rotated")
				}
			}
		}
		snapshot := report.Collect(ctx)
		if err := api.Heartbeat(ctx, snapshot.Host, snapshot.Host.PendingReboot); err != nil {
			log.Printf("heartbeat: %v", err)
		}
		if time.Since(lastInventory) >= inventoryEvery {
			if err := api.Inventory(ctx, snapshot.Host, snapshot.Apps, snapshot.Checks, snapshot.Updates); err != nil {
				log.Printf("inventory: %v", err)
			} else {
				log.Printf("inventory reported: %d packages, %d checks, %d updates",
					len(snapshot.Apps), len(snapshot.Checks), len(snapshot.Updates))
				lastInventory = time.Now()
			}
		}
		tasks, err := api.Tasks(ctx)
		if err != nil {
			log.Printf("task poll: %v", err)
			return
		}
		for _, task := range tasks {
			if ctx.Err() != nil {
				return
			}
			log.Printf("task %s %s (%s)", task.ID, task.Kind, task.PackageName)
			result := runner.Run(ctx, task)
			if err := api.Complete(ctx, task.ID, result.Status, result.ExitCode, result.Output); err != nil {
				log.Printf("report task %s: %v", task.ID, err)
			} else {
				log.Printf("task %s finished: %s", task.ID, result.Status)
			}
			if task.Kind == "INSTALL_PATCH" && result.Status == "succeeded" {
				// A real package changed the inventory. Refresh the update list
				// and report the new SBOM on the next heartbeat, not in six hours.
				report.InvalidateUpdateCache()
				lastInventory = time.Time{}
			}
		}
	}

	cycle()
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cycle()
		}
	}
}
