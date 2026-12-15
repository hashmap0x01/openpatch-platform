package hypervisor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormaliseMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff",
		"aa-bb-cc-dd-ee-ff": "aa:bb:cc:dd:ee:ff",
		"not-a-mac":         "",
		"":                  "",
	}
	for input, want := range cases {
		if got := NormaliseMAC(input); got != want {
			t.Fatalf("NormaliseMAC(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNewProxmoxValidatesConfig(t *testing.T) {
	if _, err := NewProxmox(ProxmoxConfig{}); !IsConfigError(err) {
		t.Fatalf("missing base URL error = %v", err)
	}
	if _, err := NewProxmox(ProxmoxConfig{BaseURL: "https://pve:8006", TokenID: "bad", TokenSecret: "x"}); !IsConfigError(err) {
		t.Fatalf("bad token id error = %v", err)
	}
	if _, err := NewProxmox(ProxmoxConfig{BaseURL: "https://pve:8006", TokenID: "root@pam!op", TokenSecret: "x", CAPEM: "not pem"}); !IsConfigError(err) {
		t.Fatalf("bad CA PEM error = %v", err)
	}
}

func TestProxmoxTestListAndReboot(t *testing.T) {
	var authSeen string
	var rebootPath string
	var rebootMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authSeen = r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/api2/json/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": "8.2.4", "release": "8.2", "repoid": "abc"}})
		case r.URL.Path == "/api2/json/cluster/resources":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{
				{"vmid": 101, "type": "lxc", "node": "pve", "name": "web", "status": "running"},
				{"vmid": 200, "type": "qemu", "node": "pve", "name": "app", "status": "running"},
				{"vmid": 999, "type": "qemu", "node": "pve", "name": "template", "template": 1},
			}})
		case r.URL.Path == "/api2/json/nodes/pve/lxc/101/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"hostname": "web", "net0": "name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:DD:EE:FF,ip=dhcp",
			}})
		case r.URL.Path == "/api2/json/nodes/pve/qemu/200/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"name": "app", "net0": "virtio=11:22:33:44:55:66,bridge=vmbr0",
			}})
		case r.URL.Path == "/api2/json/nodes/pve/lxc/101/status/reboot":
			rebootPath = r.URL.Path
			rebootMethod = r.Method
			_ = json.NewEncoder(w).Encode(map[string]any{"data": "UPID:pve:0001:reboot"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewProxmox(ProxmoxConfig{BaseURL: server.URL, TokenID: "root@pam!openpatch", TokenSecret: "secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	if authSeen != "" {
		t.Fatal("no request should have been sent yet")
	}
	result, err := client.Test(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != "8.2.4" || result.Guests != 2 {
		t.Fatalf("unexpected test result: %+v", result)
	}
	if authSeen != "PVEAPIToken=root@pam!openpatch=secret-value" {
		t.Fatalf("authorization header = %q", authSeen)
	}

	guests, err := client.ListGuests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 2 {
		t.Fatalf("guests = %+v", guests)
	}
	if len(guests[0].MACs) != 1 || guests[0].MACs[0] != "aa:bb:cc:dd:ee:ff" || guests[0].Name != "web" {
		t.Fatalf("lxc guest = %+v", guests[0])
	}
	if len(guests[1].MACs) != 1 || guests[1].MACs[0] != "11:22:33:44:55:66" || guests[1].GuestType != "qemu" {
		t.Fatalf("qemu guest = %+v", guests[1])
	}

	taskID, err := client.RebootGuest(context.Background(), guests[0])
	if err != nil {
		t.Fatal(err)
	}
	if taskID != "UPID:pve:0001:reboot" || rebootMethod != http.MethodPost || rebootPath != "/api2/json/nodes/pve/lxc/101/status/reboot" {
		t.Fatalf("reboot task=%q method=%q path=%q", taskID, rebootMethod, rebootPath)
	}
}

func TestProxmoxRebootSurfacesAPIErrorWithoutSecret(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "permission denied", http.StatusForbidden)
	}))
	defer server.Close()
	client, err := NewProxmox(ProxmoxConfig{BaseURL: server.URL, TokenID: "root@pam!op", TokenSecret: "super-secret"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.RebootGuest(context.Background(), Guest{HostNode: "pve", GuestType: "lxc", VMID: 101})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("error leaked token secret: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("error missing status: %v", err)
	}
}
