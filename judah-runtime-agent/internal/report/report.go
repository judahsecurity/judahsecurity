// Package report holds the version 1 report schema (docs/RUNTIME_AGENT.md)
// and the window aggregator that builds it.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"
)

const SchemaVersion = 1

// Caps per list. A report over a cap is rejected, never truncated, so the
// backend never treats a partial list as complete.
var Caps = map[string]int{
	"packages":    50000,
	"processes":   5000,
	"libraries":   20000,
	"listeners":   5000,
	"connections": 10000,
}

type Report struct {
	SchemaVersion int          `json:"schema_version"`
	Agent         Agent        `json:"agent"`
	Host          Host         `json:"host"`
	Window        Window       `json:"window"`
	Packages      []Package    `json:"packages"`
	Processes     []Process    `json:"processes"`
	Libraries     []Library    `json:"libraries"`
	Listeners     []Listener   `json:"listeners"`
	Connections   []Connection `json:"connections"`
}

type Agent struct {
	Version string `json:"version"`
	Mode    string `json:"mode"` // "ebpf" or "proc"
}

type Host struct {
	HostID          string   `json:"host_id"`
	Hostname        string   `json:"hostname"`
	IPs             []string `json:"ips"`
	CloudInstanceID *string  `json:"cloud_instance_id"`
	FalconAID       *string  `json:"falcon_aid"`
	OS              string   `json:"os"`
	Kernel          string   `json:"kernel"`
}

type Window struct {
	StartedAt       time.Time  `json:"started_at"`
	EndedAt         time.Time  `json:"ended_at"`
	ContinuousSince *time.Time `json:"continuous_since"`
	LostEvents      uint64     `json:"lost_events"`
}

// PackageRef names the package that owns a file.
type PackageRef struct {
	Manager string `json:"manager"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Package is one inventory entry.
type Package struct {
	Manager       string  `json:"manager"`
	Name          string  `json:"name"`
	Version       string  `json:"version"`
	ContainerID   *string `json:"container_id"`
	HasNativeCode *bool   `json:"has_native_code"`
}

type Process struct {
	Key         string      `json:"key"`
	Exe         string      `json:"exe"`
	ContainerID *string     `json:"container_id"`
	Package     *PackageRef `json:"package"`
	Running     bool        `json:"running"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
}

type Library struct {
	Path        string      `json:"path"`
	ContainerID *string     `json:"container_id"`
	Package     *PackageRef `json:"package"`
	ProcessKeys []string    `json:"process_keys"`
	Running     bool        `json:"running"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
}

type Listener struct {
	Protocol   string  `json:"protocol"`
	Address    string  `json:"address"`
	Port       int     `json:"port"`
	ProcessKey *string `json:"process_key"`
}

type Connection struct {
	Protocol   string    `json:"protocol"`
	RemoteIP   string    `json:"remote_ip"`
	RemotePort int       `json:"remote_port"`
	ProcessKey *string   `json:"process_key"`
	Count      int       `json:"count"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// ProcessKey is stable for one executable in one container on one host.
func ProcessKey(hostID, containerID, exe string) string {
	sum := sha256.Sum256([]byte(containerID + "\x00" + exe + "\x00" + hostID))
	return "p:" + hex.EncodeToString(sum[:])
}

// Validate rejects a report whose lists exceed their caps.
func (r *Report) Validate() error {
	counts := map[string]int{
		"packages": len(r.Packages), "processes": len(r.Processes), "libraries": len(r.Libraries),
		"listeners": len(r.Listeners), "connections": len(r.Connections),
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if counts[name] > Caps[name] {
			return fmt.Errorf("report rejected: %d %s exceeds the cap of %d", counts[name], name, Caps[name])
		}
	}
	if r.Host.HostID == "" {
		return fmt.Errorf("report rejected: no host_id")
	}
	return nil
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
