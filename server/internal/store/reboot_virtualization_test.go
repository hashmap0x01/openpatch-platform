package store

import "testing"

func TestIsContainerVirtualization(t *testing.T) {
	for _, value := range []string{"lxc", "LXC", "lxc-libvirt", "systemd-nspawn", "docker", "podman", "openvz"} {
		if !IsContainerVirtualization(value) {
			t.Fatalf("%q should be treated as a container", value)
		}
	}
	for _, value := range []string{"", "none", "kvm", "qemu", "vmware", "xen"} {
		if IsContainerVirtualization(value) {
			t.Fatalf("%q should not be treated as a container", value)
		}
	}
}
