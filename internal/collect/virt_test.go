package collect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestClassifyDetectVirt(t *testing.T) {
	ran := func(out string, code int) virtProbe { return virtProbe{Out: out, Code: code, Ran: true} }
	none := virtProbe{}
	cases := []struct {
		name               string
		container, vm, all virtProbe
		env, virt          string
		ok                 bool
	}{
		{"lxc", ran("lxc\n", 0), ran("none\n", 1), none, envContainer, "lxc", true},
		{"docker", ran("docker\n", 0), none, none, envContainer, "docker", true},
		{"kvm", ran("none\n", 1), ran("kvm\n", 0), none, envVM, "kvm", true},
		{"vmware", ran("none\n", 1), ran("vmware\n", 0), none, envVM, "vmware", true},
		{"bare metal", ran("none\n", 1), ran("none\n", 1), ran("none\n", 1), envBareMetal, "", true},
		{"plain container", ran("", 1), ran("", 1), ran("podman\n", 0), envContainer, "podman", true},
		{"plain vm", none, none, ran("qemu\n", 0), envVM, "qemu", true},
		{"nothing ran", none, none, none, "", "", false},
		{"garbage", ran("none\n", 1), ran("none\n", 1), ran("???\n", 3), "", "", false},
		{"container wins over vm", ran("container-other\n", 0), ran("kvm\n", 0), none, envContainer, "container-other", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, virt, ok := classifyDetectVirt(c.container, c.vm, c.all)
			if env != c.env || virt != c.virt || ok != c.ok {
				t.Fatalf("got %q %q %v", env, virt, ok)
			}
		})
	}
}

func TestDMIVirtualization(t *testing.T) {
	cases := []struct {
		vals []string
		want string
	}{
		{[]string{"KVM", "Red Hat", "Red Hat"}, "kvm"},
		{[]string{"Standard PC (Q35 + ICH9, 2009)", "QEMU"}, "qemu"},
		{[]string{"VMware Virtual Platform", "VMware, Inc."}, "vmware"},
		{[]string{"VirtualBox", "innotek GmbH"}, "oracle"},
		{[]string{"Virtual Machine", "Microsoft Corporation"}, "microsoft"},
		{[]string{"HVM domU", "Xen"}, "xen"},
		{[]string{"Proxmox"}, "qemu"},
		{[]string{"PowerEdge R640", "Dell Inc."}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := dmiVirtualization(c.vals...); got != c.want {
			t.Errorf("%v: got %q want %q", c.vals, got, c.want)
		}
	}
}

func virtRoot(t *testing.T, files map[string]string) func(string) string {
	t.Helper()
	root := t.TempDir()
	for p, data := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, full, data)
	}
	return func(p string) string { return filepath.Join(root, p) }
}

func TestFallbackEnvironment(t *testing.T) {
	cases := []struct {
		name      string
		files     map[string]string
		env, virt string
	}{
		{"dockerenv", map[string]string{".dockerenv": ""}, envContainer, "docker"},
		{"podman", map[string]string{"run/.containerenv": ""}, envContainer, "podman"},
		{"systemd container", map[string]string{"run/systemd/container": "lxc\n"}, envContainer, "lxc"},
		{"dmi kvm", map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU\n", "sys/class/dmi/id/product_name": "KVM\n"}, envVM, "kvm"},
		{"dmi physical", map[string]string{"sys/class/dmi/id/sys_vendor": "Dell Inc.\n"}, envUnknown, ""},
		{"nothing", nil, envUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, virt := fallbackEnvironment(virtRoot(t, c.files))
			if env != c.env || virt != c.virt {
				t.Fatalf("got %q %q", env, virt)
			}
		})
	}
}

func TestDetectEnvironmentPrefersDetectVirt(t *testing.T) {
	path := virtRoot(t, map[string]string{".dockerenv": ""})
	probes := map[string]virtProbe{
		"--container": {Out: "none\n", Code: 1, Ran: true},
		"--vm":        {Out: "none\n", Code: 1, Ran: true},
		"":            {Out: "none\n", Code: 1, Ran: true},
	}
	var calls []string
	detect := func(_ context.Context, arg string) virtProbe {
		calls = append(calls, arg)
		return probes[arg]
	}
	if env, virt := detectEnvironment(context.Background(), path, detect); env != envBareMetal || virt != "" {
		t.Fatalf("got %q %q", env, virt)
	}
	if len(calls) != 3 {
		t.Fatalf("calls %v", calls)
	}

	// Unavailable systemd-detect-virt falls back to files.
	missing := func(context.Context, string) virtProbe { return virtProbe{} }
	if env, virt := detectEnvironment(context.Background(), path, missing); env != envContainer || virt != "docker" {
		t.Fatalf("fallback got %q %q", env, virt)
	}
	if env, virt := detectEnvironment(context.Background(), path, nil); env != envContainer || virt != "docker" {
		t.Fatalf("nil detect got %q %q", env, virt)
	}
}

func TestDetectEnvironmentContainerSkipsPlainProbe(t *testing.T) {
	var calls []string
	detect := func(_ context.Context, arg string) virtProbe {
		calls = append(calls, arg)
		if arg == "--container" {
			return virtProbe{Out: "lxc\n", Code: 0, Ran: true}
		}
		return virtProbe{Out: "none\n", Code: 1, Ran: true}
	}
	env, virt := detectEnvironment(context.Background(), virtRoot(t, nil), detect)
	if env != envContainer || virt != "lxc" {
		t.Fatalf("got %q %q", env, virt)
	}
	if len(calls) != 2 {
		t.Fatalf("calls %v", calls)
	}
}
