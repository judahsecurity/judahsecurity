package report

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

// Aggregator collects one window of observations, deduplicated, from both
// the /proc snapshot and eBPF events. It is safe for concurrent use.
type Aggregator struct {
	mu       sync.Mutex
	hostID   string
	procs    map[string]*Process
	libs     map[[2]string]*Library
	libProcs map[[2]string]map[string]struct{}
	listens  map[Listener]struct{}
	conns    map[[4]string]*Connection
	pkgs     []Package
}

func NewAggregator(hostID string) *Aggregator {
	a := &Aggregator{hostID: hostID}
	a.Reset()
	return a
}

// Reset starts a new window.
func (a *Aggregator) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reset()
}

func (a *Aggregator) reset() {
	a.procs = map[string]*Process{}
	a.libs = map[[2]string]*Library{}
	a.libProcs = map[[2]string]map[string]struct{}{}
	a.listens = map[Listener]struct{}{}
	a.conns = map[[4]string]*Connection{}
	a.pkgs = nil
}

// Process records an executable and returns its key. running is true only
// for the end-of-window snapshot.
func (a *Aggregator) Process(containerID, exe string, pkg *PackageRef, running bool, t time.Time) string {
	key := ProcessKey(a.hostID, containerID, exe)
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.procs[key]
	if !ok {
		p = &Process{Key: key, Exe: exe, ContainerID: strPtr(containerID), FirstSeen: t, LastSeen: t}
		a.procs[key] = p
	}
	touch(&p.FirstSeen, &p.LastSeen, t)
	p.Running = p.Running || running
	if p.Package == nil {
		p.Package = pkg
	}
	return key
}

// Library records an executable mapping by a process.
func (a *Aggregator) Library(containerID, path string, pkg *PackageRef, procKey string, running bool, t time.Time) {
	k := [2]string{containerID, path}
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.libs[k]
	if !ok {
		l = &Library{Path: path, ContainerID: strPtr(containerID), FirstSeen: t, LastSeen: t}
		a.libs[k] = l
		a.libProcs[k] = map[string]struct{}{}
	}
	touch(&l.FirstSeen, &l.LastSeen, t)
	l.Running = l.Running || running
	if l.Package == nil {
		l.Package = pkg
	}
	if procKey != "" {
		a.libProcs[k][procKey] = struct{}{}
	}
}

// Listen records a listening socket.
func (a *Aggregator) Listen(protocol, address string, port int, procKey string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.listens[Listener{Protocol: protocol, Address: address, Port: port, ProcessKey: strPtr(procKey)}] = struct{}{}
}

// Connect records count outbound connections to one remote endpoint.
func (a *Aggregator) Connect(protocol, remoteIP string, remotePort int, procKey string, count int, t time.Time) {
	k := [4]string{protocol, remoteIP, strconv.Itoa(remotePort), procKey}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.conns[k]
	if !ok {
		c = &Connection{Protocol: protocol, RemoteIP: remoteIP, RemotePort: remotePort,
			ProcessKey: strPtr(procKey), FirstSeen: t, LastSeen: t}
		a.conns[k] = c
	}
	touch(&c.FirstSeen, &c.LastSeen, t)
	c.Count += count
}

// SetPackages replaces the window's inventory.
func (a *Aggregator) SetPackages(pkgs []Package) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pkgs = pkgs
}

// Take builds the report and starts the next window in one step, so no
// observation falls between the two.
func (a *Aggregator) Take(agent Agent, host Host, window Window) *Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.build(agent, host, window)
	a.reset()
	return r
}

// Build assembles the report in a stable order.
func (a *Aggregator) Build(agent Agent, host Host, window Window) *Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.build(agent, host, window)
}

func (a *Aggregator) build(agent Agent, host Host, window Window) *Report {
	r := &Report{SchemaVersion: SchemaVersion, Agent: agent, Host: host, Window: window,
		Packages: append([]Package{}, a.pkgs...), Processes: []Process{}, Libraries: []Library{},
		Listeners: []Listener{}, Connections: []Connection{}}
	for _, p := range a.procs {
		r.Processes = append(r.Processes, *p)
	}
	for k, l := range a.libs {
		lib := *l
		lib.ProcessKeys = []string{}
		for pk := range a.libProcs[k] {
			lib.ProcessKeys = append(lib.ProcessKeys, pk)
		}
		sort.Strings(lib.ProcessKeys)
		r.Libraries = append(r.Libraries, lib)
	}
	for l := range a.listens {
		r.Listeners = append(r.Listeners, l)
	}
	for _, c := range a.conns {
		r.Connections = append(r.Connections, *c)
	}
	sort.Slice(r.Packages, func(i, j int) bool {
		return deref(r.Packages[i].ContainerID)+r.Packages[i].Manager+"\x00"+r.Packages[i].Name <
			deref(r.Packages[j].ContainerID)+r.Packages[j].Manager+"\x00"+r.Packages[j].Name
	})
	sort.Slice(r.Processes, func(i, j int) bool { return r.Processes[i].Key < r.Processes[j].Key })
	sort.Slice(r.Libraries, func(i, j int) bool {
		return deref(r.Libraries[i].ContainerID)+r.Libraries[i].Path < deref(r.Libraries[j].ContainerID)+r.Libraries[j].Path
	})
	sort.Slice(r.Listeners, func(i, j int) bool {
		a, b := r.Listeners[i], r.Listeners[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address+deref(a.ProcessKey) < b.Address+deref(b.ProcessKey)
	})
	sort.Slice(r.Connections, func(i, j int) bool {
		a, b := r.Connections[i], r.Connections[j]
		return a.RemoteIP+":"+strconv.Itoa(a.RemotePort)+deref(a.ProcessKey) < b.RemoteIP+":"+strconv.Itoa(b.RemotePort)+deref(b.ProcessKey)
	})
	return r
}

func touch(first, last *time.Time, t time.Time) {
	if t.Before(*first) {
		*first = t
	}
	if t.After(*last) {
		*last = t
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
