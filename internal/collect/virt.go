package collect

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Host environments reported in host.environment.
const (
	envBareMetal = "bare-metal"
	envVM        = "vm"
	envContainer = "container"
	envUnknown   = "unknown"
)

const (
	detectVirtTimeout = 5 * time.Second
	maxVirtFile       = 4 * 1024
)

// virtProbe is the outcome of one systemd-detect-virt invocation.
// Ran is false when the command is unavailable, could not start, or timed out.
type virtProbe struct {
	Out  string
	Code int
	Ran  bool
}

// detectEnvironment classifies the host as bare-metal, vm, container, or
// unknown, with the virtualization runtime when known. It prefers
// systemd-detect-virt and falls back to marker files and DMI strings.
// detect may be nil to skip systemd-detect-virt. Detection never fails the
// report; an undetermined host is "unknown".
func detectEnvironment(ctx context.Context, path func(string) string, detect func(ctx context.Context, arg string) virtProbe) (env, virt string) {
	if detect != nil {
		container := detect(ctx, "--container")
		vm := detect(ctx, "--vm")
		plain := virtProbe{}
		// Only ask the plain question when neither specific check matched.
		if !(container.Ran && container.Code == 0) && !(vm.Ran && vm.Code == 0) {
			plain = detect(ctx, "")
		}
		if env, virt, ok := classifyDetectVirt(container, vm, plain); ok {
			return env, virt
		}
	}
	return fallbackEnvironment(path)
}

// classifyDetectVirt interprets systemd-detect-virt output. ok is false when
// the probes do not settle the question, so the caller uses the fallback.
func classifyDetectVirt(container, vm, plain virtProbe) (env, virt string, ok bool) {
	if container.Ran && container.Code == 0 {
		return envContainer, virtName(container.Out), true
	}
	if vm.Ran && vm.Code == 0 {
		return envVM, virtName(vm.Out), true
	}
	if plain.Ran {
		name := virtName(plain.Out)
		if plain.Code != 0 && name == "none" {
			return envBareMetal, "", true
		}
		if plain.Code == 0 && name != "" && name != "none" {
			if isContainerVirt(name) {
				return envContainer, name, true
			}
			return envVM, name, true
		}
	}
	return "", "", false
}

// virtName normalizes one line of systemd-detect-virt output.
func virtName(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	name := strings.ToLower(strings.TrimSpace(line))
	if len(name) > 32 {
		return ""
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return ""
		}
	}
	return name
}

func isContainerVirt(name string) bool {
	switch name {
	case "lxc", "lxc-libvirt", "systemd-nspawn", "docker", "podman", "rkt",
		"wsl", "proot", "pouch", "openvz", "container-other":
		return true
	}
	return strings.HasPrefix(name, "lxc")
}

// fallbackEnvironment checks container marker files, then DMI vendor strings.
func fallbackEnvironment(path func(string) string) (env, virt string) {
	if fileExists(path("/.dockerenv")) {
		return envContainer, "docker"
	}
	if fileExists(path("/run/.containerenv")) {
		return envContainer, "podman"
	}
	if data, err := readFileString(path("/run/systemd/container"), maxVirtFile); err == nil {
		name := virtName(data)
		if name == "" {
			name = "container"
		}
		return envContainer, name
	}
	var dmi []string
	for _, f := range []string{"product_name", "sys_vendor", "board_vendor"} {
		if data, err := readFileString(path("/sys/class/dmi/id/"+f), maxVirtFile); err == nil {
			dmi = append(dmi, data)
		}
	}
	if virt := dmiVirtualization(dmi...); virt != "" {
		return envVM, virt
	}
	return envUnknown, ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// dmiVirtualization maps DMI product and vendor strings to a VM runtime.
// It returns "" when nothing matches; DMI cannot prove bare metal.
func dmiVirtualization(values ...string) string {
	s := strings.ToLower(strings.Join(values, "\n"))
	switch {
	case strings.Contains(s, "virtualbox"), strings.Contains(s, "innotek"):
		return "oracle"
	case strings.Contains(s, "vmware"):
		return "vmware"
	case strings.Contains(s, "kvm"):
		return "kvm"
	case strings.Contains(s, "qemu"), strings.Contains(s, "proxmox"), strings.Contains(s, "bochs"):
		return "qemu"
	case strings.Contains(s, "hyper-v"), strings.Contains(s, "microsoft corporation") && strings.Contains(s, "virtual machine"):
		return "microsoft"
	case strings.Contains(s, "xen"), strings.Contains(s, "hvm domu"):
		return "xen"
	case strings.Contains(s, "parallels"):
		return "parallels"
	case strings.Contains(s, "bhyve"):
		return "bhyve"
	case strings.Contains(s, "amazon ec2"):
		return "amazon"
	case strings.Contains(s, "google compute engine"), strings.Contains(s, "google"):
		return "google"
	}
	return ""
}

// runDetectVirt executes systemd-detect-virt with a short timeout.
// arg is "--container", "--vm", or "".
func runDetectVirt(ctx context.Context, arg string) virtProbe {
	bin := "/usr/bin/systemd-detect-virt"
	if _, err := os.Stat(bin); err != nil {
		p, lookErr := exec.LookPath("systemd-detect-virt")
		if lookErr != nil {
			return virtProbe{}
		}
		bin = p
	}
	ctx, cancel := context.WithTimeout(ctx, detectVirtTimeout)
	defer cancel()
	var cmd *exec.Cmd
	if arg == "" {
		cmd = exec.CommandContext(ctx, bin)
	} else {
		cmd = exec.CommandContext(ctx, bin, arg)
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	err := cmd.Run()
	if ctx.Err() != nil {
		return virtProbe{}
	}
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			return virtProbe{}
		}
		code = ee.ExitCode()
		if code < 0 {
			return virtProbe{}
		}
	}
	return virtProbe{Out: stdout.String(), Code: code, Ran: true}
}
