// Package hypervisor defines the host-side power adapter interface used to
// restart guests (LXC containers and VMs) whose endpoint agents cannot safely
// restart themselves. Credentials are supplied by the server and never placed
// in agent configuration.
package hypervisor

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Guest is one virtual machine or container discovered on a hypervisor host.
type Guest struct {
	HostNode  string   `json:"host_node"`
	GuestType string   `json:"guest_type"` // "lxc" or "qemu"
	VMID      int      `json:"vmid"`
	Name      string   `json:"name"`
	Status    string   `json:"status,omitempty"`
	MACs      []string `json:"macs,omitempty"`
}

// Adapter is implemented by each hypervisor provider (Proxmox v1, later
// vSphere/Hyper-V). Methods must be safe to call with a short-lived context.
type Adapter interface {
	Provider() string
	Test(ctx context.Context) (*TestResult, error)
	ListGuests(ctx context.Context) ([]Guest, error)
	RebootGuest(ctx context.Context, guest Guest) (taskID string, err error)
}

// TestResult describes a successful connection test.
type TestResult struct {
	Provider string `json:"provider"`
	Version  string `json:"version,omitempty"`
	Guests   int    `json:"guests,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ConfigError marks invalid operator configuration (as opposed to a remote
// connectivity failure) so handlers can return 400/409 instead of 502.
type ConfigError struct{ Message string }

func (e *ConfigError) Error() string { return e.Message }

func IsConfigError(err error) bool {
	var target *ConfigError
	return errors.As(err, &target)
}

// NormaliseMAC returns a lower-case colon-separated MAC address, or "" when the
// input is not a valid 48-bit MAC.
func NormaliseMAC(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return ""
	}
	for _, part := range parts {
		if len(part) != 2 {
			return ""
		}
		for _, r := range part {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				return ""
			}
		}
	}
	return strings.Join(parts, ":")
}

// ValidateGuestType keeps path construction safe.
func ValidateGuestType(value string) error {
	switch value {
	case "lxc", "qemu":
		return nil
	default:
		return fmt.Errorf("unsupported guest type %q", value)
	}
}
