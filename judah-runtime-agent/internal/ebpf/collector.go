// Package ebpf attaches the agent's kernel programs and turns their ring
// buffer records into events.
package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Kind of a kernel event.
type Kind uint32

const (
	Exec    Kind = 1
	Mmap    Kind = 2
	Connect Kind = 3
	Listen  Kind = 4
)

// Event is one decoded kernel record.
type Event struct {
	Kind Kind
	PID  uint32
	// Exec: path passed to execve. Mmap: full path when FullPath, otherwise
	// the file's base name (resolve with Ino and Dev).
	Path     string
	FullPath bool
	Ino      uint64
	Dev      uint32 // kernel encoding: major<<20 | minor
	// Connect: remote address. Listen: local address.
	Addr netip.Addr
	Port uint16
}

// Collector owns the loaded programs and links.
type Collector struct {
	objs   agentObjects
	links  []link.Link
	reader *ringbuf.Reader
	// MmapHook names how executable mappings are traced: "fentry+d_path"
	// (the kernel resolves full paths), "fentry" or "sys_enter" (file name
	// plus inode and device, resolved from /proc/<pid>/maps).
	MmapHook string
}

// mmap hooks in order of preference: program name, attach.
var mmapHooks = []struct{ name, prog string }{
	{"fentry+d_path", "on_mmap_dpath"},
	{"fentry", "on_mmap"},
	{"sys_enter", "on_mmap_syscall"},
}

// Available reports whether this kernel exposes BTF, which every program
// here needs.
func Available() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("kernel BTF not available: %w", err)
	}
	return nil
}

// Start loads and attaches the programs.
func Start() (*Collector, error) {
	if err := Available(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	c := &Collector{}
	var errs []error
	var mmap *ebpf.Program
	for _, hook := range mmapHooks {
		prog, err := c.load(hook.prog)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.MmapHook, mmap = hook.name, prog
		break
	}
	if mmap == nil {
		return nil, errors.Join(errs...)
	}
	attachMmap := func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: mmap}) }
	attach := []struct {
		name string
		fn   func() (link.Link, error)
	}{
		{"exec", func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: c.objs.OnExec}) }},
		{"mmap", attachMmap},
		{"sock", func() (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: c.objs.OnSockState}) }},
	}
	for _, a := range attach {
		l, err := a.fn()
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("attach %s: %w", a.name, err)
		}
		c.links = append(c.links, l)
	}
	var err error
	c.reader, err = ringbuf.NewReader(c.objs.Events)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("ring buffer: %w", err)
	}
	return c, nil
}

// load loads the maps, the exec and socket programs, and one mmap program.
func (c *Collector) load(mmapProg string) (*ebpf.Program, error) {
	spec, err := loadAgent()
	if err != nil {
		return nil, err
	}
	for _, hook := range mmapHooks {
		if hook.prog != mmapProg {
			delete(spec.Programs, hook.prog)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load with %s: %w", mmapProg, err)
	}
	c.objs = agentObjects{
		agentPrograms: agentPrograms{
			OnExec:      coll.DetachProgram("on_exec"),
			OnSockState: coll.DetachProgram("on_sock_state"),
		},
		agentMaps: agentMaps{Events: coll.DetachMap("events"), Lost: coll.DetachMap("lost")},
	}
	prog := coll.DetachProgram(mmapProg)
	switch mmapProg {
	case "on_mmap_dpath":
		c.objs.OnMmapDpath = prog
	case "on_mmap":
		c.objs.OnMmap = prog
	default:
		c.objs.OnMmapSyscall = prog
	}
	coll.Close()
	return prog, nil
}

// Run reads events until ctx ends or the collector is closed.
func (c *Collector) Run(ctx context.Context, out chan<- Event) error {
	go func() {
		<-ctx.Done()
		c.reader.Close()
	}()
	for {
		rec, err := c.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return err
		}
		var raw agentEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		ev := decode(&raw)
		select {
		case out <- ev:
		case <-ctx.Done():
			return nil
		}
	}
}

// LostEvents is the number of records the kernel could not queue.
func (c *Collector) LostEvents() (uint64, error) {
	var perCPU []uint64
	if err := c.objs.Lost.Lookup(uint32(0), &perCPU); err != nil {
		return 0, err
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	return total, nil
}

// Close detaches everything.
func (c *Collector) Close() error {
	if c.reader != nil {
		c.reader.Close()
	}
	for _, l := range c.links {
		l.Close()
	}
	return c.objs.Close()
}

func decode(raw *agentEvent) Event {
	ev := Event{Kind: Kind(raw.Type), PID: raw.Pid, Ino: raw.Ino, Dev: raw.Dev, Port: raw.Port,
		FullPath: raw.PathIsFull == 1}
	buf := make([]byte, 0, len(raw.Path))
	for _, ch := range raw.Path {
		if ch == 0 {
			break
		}
		buf = append(buf, byte(ch))
	}
	ev.Path = string(buf)
	switch raw.Family {
	case 2:
		ev.Addr = netip.AddrFrom4([4]byte(raw.Addr[:4]))
	case 10:
		ev.Addr = netip.AddrFrom16(raw.Addr).Unmap()
	}
	return ev
}
