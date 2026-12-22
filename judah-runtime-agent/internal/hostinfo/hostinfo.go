// Package hostinfo identifies the host. The raw machine ID never leaves it:
// only its SHA-256 is reported.
package hostinfo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/procfs"
	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

// Root is the filesystem root to read from (tests point it at testdata).
var Root = "/"

func read(path string) string {
	data, err := os.ReadFile(filepath.Join(Root, path))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// Collect returns the host identity. It fails without a machine ID, because
// the host could not be told apart across reports.
func Collect() (report.Host, error) {
	machineID := read("etc/machine-id")
	if machineID == "" {
		machineID = read("var/lib/dbus/machine-id")
	}
	if machineID == "" {
		return report.Host{}, fmt.Errorf("no /etc/machine-id: cannot identify this host")
	}
	sum := sha256.Sum256([]byte(machineID))
	h := report.Host{HostID: hex.EncodeToString(sum[:]), IPs: ips(), OS: osRelease(), Kernel: read("proc/sys/kernel/osrelease")}
	h.Hostname, _ = os.Hostname()
	if id := cloudInstanceID(); id != "" {
		h.CloudInstanceID = &id
	}
	if aid := falconAID(); aid != "" {
		h.FalconAID = &aid
	}
	return h, nil
}

func ips() []string {
	out := []string{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if addr, ok := netipFrom(ipnet.IP); ok && procfs.Routable(addr) {
				out = append(out, addr.String())
			}
		}
	}
	sort.Strings(out)
	return out
}

func osRelease() string {
	var id, version string
	for _, line := range strings.Split(read("etc/os-release"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return strings.TrimSpace(id + " " + version)
}

var awsInstance = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

// cloudInstanceID reads the instance ID without calling a metadata service:
// AWS Nitro exposes it as the DMI asset tag, and cloud-init caches it.
func cloudInstanceID() string {
	if tag := read("sys/devices/virtual/dmi/id/board_asset_tag"); awsInstance.MatchString(tag) {
		return tag
	}
	return read("var/lib/cloud/data/instance-id")
}

var aidRE = regexp.MustCompile(`aid="?([0-9a-fA-F]{32})"?`)

// falconAID asks the local Falcon sensor for its agent ID, when installed.
func falconAID() string {
	ctl := filepath.Join(Root, "opt/CrowdStrike/falconctl")
	if _, err := os.Stat(ctl); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ctl, "-g", "--aid").Output()
	if err != nil {
		return ""
	}
	if m := aidRE.FindSubmatch(out); m != nil {
		return strings.ToLower(string(m[1]))
	}
	return ""
}

func netipFrom(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	return addr.Unmap(), ok
}
