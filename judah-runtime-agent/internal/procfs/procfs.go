// Package procfs takes a snapshot of processes, executable mappings and TCP
// sockets from a proc tree. It reads only links, maps, cgroup and socket
// tables: never cmdline, environ or file contents.
package procfs

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// FS is a proc tree, normally "/proc".
type FS struct{ Root string }

// Mapping is one executable file mapping.
type Mapping struct {
	Path string
	Dev  uint32 // kernel encoding: major<<20 | minor
	Ino  uint64
}

// Proc is one process.
type Proc struct {
	PID         int
	Exe         string
	ContainerID string
	MntNS       uint64
	NetNS       uint64
	Maps        []Mapping
}

// Socket is one TCP socket and its owning process (PID 0 when unknown).
type Socket struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
	PID    int
}

// Snapshot is the state of the host at one instant.
type Snapshot struct {
	Procs     []Proc
	Listeners []Socket
	Outbound  []Socket
}

var containerRE = regexp.MustCompile(`[0-9a-f]{64}`)

// PIDRoot is where a process's files are visible: through it, files inside a
// container resolve against the container's root.
func (fs FS) PIDRoot(pid int) string { return filepath.Join(fs.Root, strconv.Itoa(pid), "root") }

// Exe returns the executable path as the process sees it.
func (fs FS) Exe(pid int) (string, error) {
	exe, err := os.Readlink(filepath.Join(fs.Root, strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(exe, " (deleted)"), nil
}

// ContainerID returns the 64-hex container ID from the process's cgroup
// (Docker, containerd, CRI-O, Podman), or "" on the host.
func (fs FS) ContainerID(pid int) string {
	data, err := os.ReadFile(filepath.Join(fs.Root, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	ids := containerRE.FindAllString(string(data), -1)
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

// NS returns the inode of a namespace link such as "mnt" or "net".
func (fs FS) NS(pid int, kind string) uint64 {
	link, err := os.Readlink(filepath.Join(fs.Root, strconv.Itoa(pid), "ns", kind))
	if err != nil {
		return 0
	}
	start, end := strings.IndexByte(link, '['), strings.IndexByte(link, ']')
	if start < 0 || end <= start {
		return 0
	}
	n, _ := strconv.ParseUint(link[start+1:end], 10, 64)
	return n
}

// Maps returns the process's executable file mappings, excluding exe.
func (fs FS) Maps(pid int, exe string) []Mapping {
	f, err := os.Open(filepath.Join(fs.Root, strconv.Itoa(pid), "maps"))
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []Mapping
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		m, ok := parseMapsLine(sc.Text())
		if !ok || m.Path == exe || seen[m.Path] {
			continue
		}
		seen[m.Path] = true
		out = append(out, m)
	}
	return out
}

func parseMapsLine(line string) (Mapping, bool) {
	// address perms offset dev inode path (the path may contain spaces)
	fields := strings.SplitN(line, " ", 6)
	if len(fields) < 6 || len(fields[1]) < 3 || fields[1][2] != 'x' {
		return Mapping{}, false
	}
	path := strings.TrimSpace(fields[5])
	if !strings.HasPrefix(path, "/") {
		return Mapping{}, false
	}
	ino, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || ino == 0 {
		return Mapping{}, false
	}
	major, minor, ok := strings.Cut(fields[3], ":")
	if !ok {
		return Mapping{}, false
	}
	maj, err1 := strconv.ParseUint(major, 16, 32)
	min, err2 := strconv.ParseUint(minor, 16, 32)
	if err1 != nil || err2 != nil {
		return Mapping{}, false
	}
	return Mapping{Path: strings.TrimSuffix(path, " (deleted)"), Dev: uint32(maj<<20 | min), Ino: ino}, true
}

// FindMapping resolves an eBPF mmap event (inode and device) to a path.
func (fs FS) FindMapping(pid int, dev uint32, ino uint64) (string, bool) {
	for _, m := range fs.Maps(pid, "") {
		if m.Ino == ino && m.Dev == dev {
			return m.Path, true
		}
	}
	return "", false
}

// Snapshot reads every process and the TCP tables of each network namespace.
func (fs FS) Snapshot() (*Snapshot, error) {
	entries, err := os.ReadDir(fs.Root)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", fs.Root, err)
	}
	snap := &Snapshot{}
	sockOwner := map[uint64]int{}
	netnsPID := map[uint64]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		exe, err := fs.Exe(pid)
		if err != nil || exe == "" {
			continue // kernel thread, exited, or not readable
		}
		p := Proc{PID: pid, Exe: exe, ContainerID: fs.ContainerID(pid),
			MntNS: fs.NS(pid, "mnt"), NetNS: fs.NS(pid, "net")}
		p.Maps = fs.Maps(pid, exe)
		snap.Procs = append(snap.Procs, p)
		if _, ok := netnsPID[p.NetNS]; !ok {
			netnsPID[p.NetNS] = pid
		}
		fs.socketInodes(pid, sockOwner)
	}
	sort.Slice(snap.Procs, func(i, j int) bool { return snap.Procs[i].PID < snap.Procs[j].PID })

	namespaces := make([]uint64, 0, len(netnsPID))
	for ns := range netnsPID {
		namespaces = append(namespaces, ns)
	}
	sort.Slice(namespaces, func(i, j int) bool { return namespaces[i] < namespaces[j] })
	for _, ns := range namespaces {
		pid := netnsPID[ns]
		var socks []rawSocket
		for _, table := range []string{"tcp", "tcp6"} {
			socks = append(socks, readTCP(filepath.Join(fs.Root, strconv.Itoa(pid), "net", table))...)
		}
		listenPorts := map[uint16]bool{}
		for _, s := range socks {
			if s.state == stateListen {
				listenPorts[s.local.Port()] = true
				snap.Listeners = append(snap.Listeners, Socket{Local: s.local, PID: sockOwner[s.inode]})
			}
		}
		for _, s := range socks {
			if s.state != stateEstablished || listenPorts[s.local.Port()] || !Routable(s.remote.Addr()) {
				continue
			}
			snap.Outbound = append(snap.Outbound, Socket{Local: s.local, Remote: s.remote, PID: sockOwner[s.inode]})
		}
	}
	return snap, nil
}

// Routable is false for loopback, link-local and unspecified addresses,
// which the report never carries.
func Routable(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsUnspecified()
}

func (fs FS) socketInodes(pid int, owner map[uint64]int) {
	dir := filepath.Join(fs.Root, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"), 10, 64)
		if err == nil {
			if _, taken := owner[ino]; !taken {
				owner[ino] = pid
			}
		}
	}
}

const (
	stateEstablished = 0x01
	stateListen      = 0x0A
)

type rawSocket struct {
	local, remote netip.AddrPort
	state         int
	inode         uint64
}

func readTCP(path string) []rawSocket {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []rawSocket
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		local, err1 := parseAddrPort(fields[1])
		remote, err2 := parseAddrPort(fields[2])
		state, err3 := strconv.ParseInt(fields[3], 16, 32)
		inode, err4 := strconv.ParseUint(fields[9], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		out = append(out, rawSocket{local: local, remote: remote, state: int(state), inode: inode})
	}
	return out
}

// parseAddrPort decodes "0100007F:1F90": the address is stored as 32-bit
// words in host (little-endian) order, the port in hex.
func parseAddrPort(s string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), nil
}
