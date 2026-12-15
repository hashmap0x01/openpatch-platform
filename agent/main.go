package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openpatch/agent/internal/client"
	"github.com/openpatch/agent/internal/config"
	"github.com/openpatch/agent/internal/report"
	"github.com/openpatch/agent/internal/selfupdate"
	"github.com/openpatch/agent/internal/service"
	taskrunner "github.com/openpatch/agent/internal/tasks"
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
	if message, handled := selfupdate.ReconcilePending(cfg.DataDir, config.Version); handled {
		log.Print(message)
	}
	runner := &taskrunner.Runner{Client: api, DataDir: cfg.DataDir}
	if !runV2(ctx, cfg, api, runner) {
		log.Print("server does not support sync v2; using the legacy heartbeat loop")
		runLegacy(ctx, cfg, api, runner)
	}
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
	_ = api.Inventory(ctx, snapshot.Host, snapshot.Apps, snapshot.Checks, snapshot.Updates, snapshot.UpdatesComplete)
	log.Printf("enrolled as %s", cfg.NodeID)
	return nil
}

func syncJitter(nodeID string, max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(nodeID))
	span := uint64(max / time.Millisecond)
	if span == 0 {
		return 0
	}
	return time.Duration(h.Sum64()%span) * time.Millisecond
}

// runV2 runs the sync v2 loop. It returns false when the server does not
// implement the endpoint, so main can fall back to the legacy heartbeat loop.
func runV2(ctx context.Context, cfg *config.Config, api *client.Client, runner *taskrunner.Runner) bool {
	interval := cfg.HeartbeatEvery
	if interval < 10*time.Second {
		interval = 30 * time.Second
	}
	inventoryEvery := 6 * time.Hour
	lastInventory := time.Time{}
	rotationEvery := time.Hour
	lastRotationCheck := time.Now()
	jitterMax := 5 * time.Second
	longPoll := true
	started := false
	var pending []client.SyncResult
	var pendingReboot *taskrunner.RebootPlan
	// Spread a mass boot/deploy so the whole fleet does not hit the server at
	// once; after the first reply the server's advertised jitter takes over.
	if delay := syncJitter(cfg.NodeID, 15*time.Second); delay > 0 {
		select {
		case <-ctx.Done():
			return true
		case <-time.After(delay):
		}
	}

	for {
		if ctx.Err() != nil {
			return true
		}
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
		syncStart := time.Now()
		response, err := api.Sync(ctx, snapshot.Host, snapshot.Host.PendingReboot, pending, longPoll)
		elapsed := time.Since(syncStart)
		if err != nil {
			if ctx.Err() != nil {
				return true
			}
			var httpErr *client.HTTPError
			if errors.As(err, &httpErr) {
				if !started && (httpErr.Status == http.StatusNotFound || httpErr.Status == http.StatusMethodNotAllowed) {
					return false
				}
				if httpErr.Status == http.StatusTooManyRequests || httpErr.Status >= 500 {
					longPoll = false
				}
			}
			log.Printf("sync: %v", err)
			delay := 5*time.Second + syncJitter(cfg.NodeID, jitterMax)
			select {
			case <-ctx.Done():
				return true
			case <-time.After(delay):
			}
			continue
		}
		started = true
		api.SetCompress(true)
		deliveredResults := len(pending) > 0
		pending = nil
		if response.HeartbeatIntervalSeconds >= 10 {
			interval = time.Duration(response.HeartbeatIntervalSeconds) * time.Second
		}
		if response.JitterSeconds >= 0 {
			jitterMax = time.Duration(response.JitterSeconds) * time.Second
		}
		tasks := response.Tasks
		refreshInventory := false
		for _, task := range tasks {
			if ctx.Err() != nil {
				return true
			}
			log.Printf("task %s %s (%s)", task.ID, task.Kind, task.PackageName)
			result := runner.Run(ctx, task)
			pending = append(pending, client.SyncResult{
				TaskID: task.ID, Status: result.Status, ExitCode: result.ExitCode, Output: result.Output,
			})
			log.Printf("task %s finished: %s", task.ID, result.Status)
			if result.RebootDelaySeconds > 0 {
				plan := taskrunner.RebootPlan{DelaySeconds: result.RebootDelaySeconds, Reason: result.RebootReason}
				pendingReboot = &plan
			}
			if task.Kind == "INSTALL_PATCH" && result.Status == "succeeded" {
				report.InvalidateUpdateCache()
				lastInventory = time.Time{}
				refreshInventory = true
			}
		}
		if time.Since(lastInventory) >= inventoryEvery {
			if refreshInventory {
				// The task changed installed packages. Collect a fresh snapshot
				// so the server does not receive the pre-install SBOM and
				// update list, which would resurrect packages that were just
				// upgraded as pending updates.
				snapshot = report.Collect(ctx)
			}
			if err := api.Inventory(ctx, snapshot.Host, snapshot.Apps, snapshot.Checks, snapshot.Updates, snapshot.UpdatesComplete); err != nil {
				log.Printf("inventory: %v", err)
			} else {
				log.Printf("inventory reported: %d packages, %d checks, %d updates",
					len(snapshot.Apps), len(snapshot.Checks), len(snapshot.Updates))
				lastInventory = time.Now()
			}
		}
		if len(tasks) > 0 {
			// Report the finished task results on the next sync immediately;
			// the server long-poll timeout then paces the following cycle.
			continue
		}
		if deliveredResults {
			if handled, err := selfupdate.RestartIfPending(ctx, cfg.DataDir); handled {
				if err != nil {
					log.Printf("self-update restart: %v", err)
				} else {
					log.Print("restarting after self-update")
					return true
				}
			}
			// Only start the restart countdown after the task result has been
			// accepted by the server and no further work arrived in this cycle.
			if pendingReboot != nil && len(tasks) == 0 {
				if err := taskrunner.ScheduleReboot(*pendingReboot); err != nil {
					log.Printf("schedule reboot: %v", err)
				} else {
					log.Printf("reboot scheduled in %ds", pendingReboot.DelaySeconds)
				}
				pendingReboot = nil
			}
		}
		delay := interval - elapsed
		if delay < time.Second {
			delay = time.Second
		}
		if longPoll && response.LongPollSeconds > 0 {
			delay = interval - elapsed
			if delay < time.Second {
				delay = time.Second
			}
		}
		delay += syncJitter(cfg.NodeID, jitterMax)
		select {
		case <-ctx.Done():
			return true
		case <-time.After(delay):
		}
	}
}

func runLegacy(ctx context.Context, cfg *config.Config, api *client.Client, runner *taskrunner.Runner) {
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
			if err := api.Inventory(ctx, snapshot.Host, snapshot.Apps, snapshot.Checks, snapshot.Updates, snapshot.UpdatesComplete); err != nil {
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
			reportErr := api.Complete(ctx, task.ID, result.Status, result.ExitCode, result.Output)
			if reportErr != nil {
				log.Printf("report task %s: %v", task.ID, reportErr)
			} else {
				log.Printf("task %s finished: %s", task.ID, result.Status)
			}
			if result.RebootDelaySeconds > 0 && reportErr == nil {
				plan := taskrunner.RebootPlan{DelaySeconds: result.RebootDelaySeconds, Reason: result.RebootReason}
				if err := taskrunner.ScheduleReboot(plan); err != nil {
					log.Printf("schedule reboot: %v", err)
				} else {
					log.Printf("reboot scheduled in %ds", plan.DelaySeconds)
				}
			}
			if task.Kind == "INSTALL_PATCH" && result.Status == "succeeded" {
				// A real package changed the inventory. Refresh the update list
				// and report the new SBOM on the next heartbeat, not in six hours.
				report.InvalidateUpdateCache()
				lastInventory = time.Time{}
			}
		}
		if handled, err := selfupdate.RestartIfPending(ctx, cfg.DataDir); handled {
			if err != nil {
				log.Printf("self-update restart: %v", err)
			} else {
				log.Print("restarting after self-update")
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
