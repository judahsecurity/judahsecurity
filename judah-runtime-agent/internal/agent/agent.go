// Package agent turns /proc snapshots and eBPF events into one report per
// window.
package agent

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/ebpf"
	"github.com/judahsecurity/judah-runtime-agent/internal/packages"
	"github.com/judahsecurity/judah-runtime-agent/internal/procfs"
	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

// Agent holds one window's state.
type Agent struct {
	FS       procfs.FS
	Resolver *packages.Resolver
	Agg      *report.Aggregator
	Host     report.Host
	Version  string

	mu      sync.Mutex
	procs   map[uint32]procInfo // per-window cache of event PIDs
	pending []pendingMmap
	// paths remembers where a file (mount namespace, device, inode) was
	// seen mapped, so a process that exits before its maps can be read is
	// still resolved when another process mapped the same file.
	paths map[[3]uint64]string
	// Unresolved counts mmap events whose path could not be found.
	Unresolved int
}

type procInfo struct {
	key, containerID string
	ns               uint64
	root             string
}

type pendingMmap struct {
	ev    ebpf.Event
	at    time.Time
	tries int
}

func New(fs procfs.FS, host report.Host, version string) *Agent {
	return &Agent{FS: fs, Resolver: packages.NewResolver(), Agg: report.NewAggregator(host.HostID),
		Host: host, Version: version, procs: map[uint32]procInfo{}, paths: map[[3]uint64]string{}}
}

// ApplySnapshot records the state at t as running.
func (a *Agent) ApplySnapshot(snap *procfs.Snapshot, t time.Time) {
	keys := map[int]string{}
	for _, p := range snap.Procs {
		root := a.FS.PIDRoot(p.PID)
		key := a.Agg.Process(p.ContainerID, p.Exe, a.Resolver.Resolve(p.MntNS, root, p.Exe), true, t)
		keys[p.PID] = key
		for _, m := range p.Maps {
			a.remember(p.MntNS, m.Dev, m.Ino, m.Path)
			a.Agg.Library(p.ContainerID, m.Path, a.Resolver.Resolve(p.MntNS, root, m.Path), key, true, t)
		}
	}
	for _, s := range snap.Listeners {
		a.Agg.Listen("tcp", s.Local.Addr().String(), int(s.Local.Port()), keys[s.PID])
	}
	for _, s := range snap.Outbound {
		a.Agg.Connect("tcp", s.Remote.Addr().String(), int(s.Remote.Port()), keys[s.PID], 1, t)
	}
}

// Inventory lists packages for the host and each container in the snapshot.
func (a *Agent) Inventory(snap *procfs.Snapshot) []report.Package {
	done := map[string]bool{}
	var out []report.Package
	for _, p := range snap.Procs {
		if done[p.ContainerID] {
			continue
		}
		done[p.ContainerID] = true
		out = append(out, a.Resolver.Inventory(p.MntNS, a.FS.PIDRoot(p.PID), p.ContainerID)...)
	}
	return out
}

func (a *Agent) info(pid uint32, t time.Time) (procInfo, bool) {
	a.mu.Lock()
	info, ok := a.procs[pid]
	a.mu.Unlock()
	if ok {
		return info, true
	}
	exe, err := a.FS.Exe(int(pid))
	if err != nil || exe == "" {
		return procInfo{}, false
	}
	info = procInfo{containerID: a.FS.ContainerID(int(pid)), ns: a.FS.NS(int(pid), "mnt"), root: a.FS.PIDRoot(int(pid))}
	info.key = a.Agg.Process(info.containerID, exe, a.Resolver.Resolve(info.ns, info.root, exe), false, t)
	a.mu.Lock()
	a.procs[pid] = info
	a.mu.Unlock()
	return info, true
}

// HandleEvent records one kernel event.
func (a *Agent) HandleEvent(ev ebpf.Event, t time.Time) {
	switch ev.Kind {
	case ebpf.Exec:
		a.mu.Lock()
		delete(a.procs, ev.PID) // a new program in this PID
		a.mu.Unlock()
		a.info(ev.PID, t)
	case ebpf.Mmap:
		if !a.recordMmap(ev, t) {
			a.mu.Lock()
			a.pending = append(a.pending, pendingMmap{ev: ev, at: t})
			a.mu.Unlock()
		}
	case ebpf.Connect:
		if !procfs.Routable(ev.Addr) {
			return
		}
		info, _ := a.info(ev.PID, t)
		a.Agg.Connect("tcp", ev.Addr.String(), int(ev.Port), info.key, 1, t)
	case ebpf.Listen:
		info, _ := a.info(ev.PID, t)
		addr := ev.Addr
		if !addr.IsValid() {
			addr = netip.IPv4Unspecified()
		}
		a.Agg.Listen("tcp", addr.String(), int(ev.Port), info.key)
	}
}

// recordMmap resolves the mapped file's path. Both mmap hooks fire before
// the mapping exists, so a miss is retried by RetryPending.
func (a *Agent) recordMmap(ev ebpf.Event, t time.Time) bool {
	info, ok := a.info(ev.PID, t)
	if !ok {
		return false
	}
	path := ev.Path
	if !ev.FullPath || !strings.HasPrefix(path, "/") {
		var found bool
		if path, found = a.FS.FindMapping(int(ev.PID), ev.Dev, ev.Ino); !found {
			a.mu.Lock()
			path, found = a.paths[[3]uint64{info.ns, uint64(ev.Dev), ev.Ino}]
			a.mu.Unlock()
			if !found {
				return false
			}
		}
	}
	a.remember(info.ns, ev.Dev, ev.Ino, path)
	a.Agg.Library(info.containerID, path, a.Resolver.Resolve(info.ns, info.root, path), info.key, false, t)
	return true
}

const maxRememberedPaths = 200000

func (a *Agent) remember(ns uint64, dev uint32, ino uint64, path string) {
	if ino == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.paths) >= maxRememberedPaths {
		a.paths = map[[3]uint64]string{}
	}
	a.paths[[3]uint64{ns, uint64(dev), ino}] = path
}

// RetryPending retries unresolved mmap events; after maxTries an event is
// counted as unresolved and dropped.
func (a *Agent) RetryPending(maxTries int) {
	a.mu.Lock()
	pending := a.pending
	a.pending = nil
	a.mu.Unlock()
	var keep []pendingMmap
	for _, p := range pending {
		if a.recordMmap(p.ev, p.at) {
			continue
		}
		if p.tries++; p.tries < maxTries {
			keep = append(keep, p)
		} else {
			a.mu.Lock()
			a.Unresolved++
			a.mu.Unlock()
		}
	}
	a.mu.Lock()
	a.pending = append(keep, a.pending...)
	a.mu.Unlock()
}

// Finish builds the window's report and starts the next window.
func (a *Agent) Finish(mode string, start, end time.Time, continuousSince *time.Time, lost uint64) *report.Report {
	r := a.Agg.Take(report.Agent{Version: a.Version, Mode: mode}, a.Host,
		report.Window{StartedAt: start, EndedAt: end, ContinuousSince: continuousSince, LostEvents: lost})
	a.mu.Lock()
	a.procs = map[uint32]procInfo{}
	a.mu.Unlock()
	return r
}
