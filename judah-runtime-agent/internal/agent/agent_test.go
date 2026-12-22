package agent

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/ebpf"
	"github.com/judahsecurity/judah-runtime-agent/internal/procfs"
	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

func fakeProc(t *testing.T, pid int, maps string) procfs.FS {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/app", filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "maps"), []byte(maps), 0o644)
	os.Symlink("mnt:[1]", filepath.Join(dir, "ns", "mnt"))
	return procfs.FS{Root: root}
}

func TestMmapEventResolvedOnRetry(t *testing.T) {
	fs := fakeProc(t, 42, "")
	a := New(fs, report.Host{HostID: "h"}, "test")
	now := time.Now().UTC()
	a.HandleEvent(ebpf.Event{Kind: ebpf.Mmap, PID: 42, Path: "libz.so.1", Ino: 7, Dev: 0xfd<<20 | 1}, now)
	// The hook fires before the mapping exists; it appears afterwards.
	os.WriteFile(filepath.Join(fs.Root, "42", "maps"),
		[]byte("7f00-7f01 r-xp 00000000 fd:01 7 /usr/lib/libz.so.1\n"), 0o644)
	a.RetryPending(3)
	r := a.Finish("ebpf", now, now, &now, 0)
	if len(r.Libraries) != 1 || r.Libraries[0].Path != "/usr/lib/libz.so.1" || r.Libraries[0].Running {
		t.Fatalf("libraries: %+v", r.Libraries)
	}
	if len(r.Libraries[0].ProcessKeys) != 1 || r.Libraries[0].ProcessKeys[0] != r.Processes[0].Key {
		t.Errorf("library not tied to its process: %+v", r.Libraries[0])
	}
}

func TestExitedProcessResolvedFromEarlierMapping(t *testing.T) {
	fs := fakeProc(t, 42, "7f00-7f01 r-xp 00000000 fd:01 7 /usr/lib/libz.so.1\n")
	a := New(fs, report.Host{HostID: "h"}, "test")
	now := time.Now().UTC()
	snap, err := fs.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	a.ApplySnapshot(snap, now)
	a.Finish("ebpf", now, now, nil, 0)
	// A second process in the same mount namespace maps the same file and
	// exits before its maps are read.
	os.MkdirAll(filepath.Join(fs.Root, "43", "ns"), 0o755)
	os.Symlink("/usr/bin/tool", filepath.Join(fs.Root, "43", "exe"))
	os.Symlink("mnt:[1]", filepath.Join(fs.Root, "43", "ns", "mnt"))
	a.HandleEvent(ebpf.Event{Kind: ebpf.Mmap, PID: 43, Path: "libz.so.1", Ino: 7, Dev: 0xfd<<20 | 1}, now)
	r := a.Finish("ebpf", now, now, nil, 0)
	if len(r.Libraries) != 1 || r.Libraries[0].Path != "/usr/lib/libz.so.1" {
		t.Fatalf("libraries: %+v", r.Libraries)
	}
}

func TestUnresolvableMmapIsCountedNotGuessed(t *testing.T) {
	a := New(fakeProc(t, 42, ""), report.Host{HostID: "h"}, "test")
	now := time.Now().UTC()
	a.HandleEvent(ebpf.Event{Kind: ebpf.Mmap, PID: 42, Path: "libz.so.1", Ino: 7, Dev: 1}, now)
	for i := 0; i < 3; i++ {
		a.RetryPending(3)
	}
	if r := a.Finish("ebpf", now, now, nil, 0); len(r.Libraries) != 0 || a.Unresolved != 1 {
		t.Errorf("libraries=%d unresolved=%d", len(r.Libraries), a.Unresolved)
	}
}

func TestLoopbackConnectDropped(t *testing.T) {
	a := New(fakeProc(t, 42, ""), report.Host{HostID: "h"}, "test")
	now := time.Now().UTC()
	a.HandleEvent(ebpf.Event{Kind: ebpf.Connect, PID: 42, Addr: netip.MustParseAddr("127.0.0.1"), Port: 5432}, now)
	a.HandleEvent(ebpf.Event{Kind: ebpf.Connect, PID: 42, Addr: netip.MustParseAddr("10.1.2.3"), Port: 5432}, now)
	r := a.Finish("ebpf", now, now, nil, 0)
	if len(r.Connections) != 1 || r.Connections[0].RemoteIP != "10.1.2.3" || r.Connections[0].ProcessKey == nil {
		t.Errorf("connections: %+v", r.Connections)
	}
}

// End to end on this kernel: eBPF events through the agent into a report.
// A short-lived child loads a library and exits before any snapshot, which
// only eBPF can see. Needs root and kernel BTF.
func TestShortLivedProcessSeenOnlyByEBPF(t *testing.T) {
	if os.Geteuid() != 0 || ebpf.Available() != nil {
		t.Skip("needs root and /sys/kernel/btf/vmlinux")
	}
	// Needs an interpreter whose _ssl module is a separate shared object
	// (static builds compile it in).
	py := ""
	for _, candidate := range []string{"/usr/bin/python3", "python3"} {
		path, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		out, err := exec.Command(path, "-c", "import _ssl; print(_ssl.__file__)").Output()
		if err == nil && strings.HasSuffix(strings.TrimSpace(string(out)), ".so") {
			py = path
			break
		}
	}
	if py == "" {
		t.Skip("no python3 with a shared-object _ssl module")
	}
	col, err := ebpf.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer col.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	events := make(chan ebpf.Event, 8192)
	go col.Run(ctx, events)

	a := New(procfs.FS{Root: "/proc"}, report.Host{HostID: "h"}, "test")
	start := time.Now().UTC()
	// The child sleeps briefly after importing so its maps are readable
	// when the retry resolves the event, then exits.
	cmd := exec.Command(py, "-c", "import ssl, time; time.sleep(0.5)")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	exited := false
	for !exited {
		select {
		case ev := <-events:
			a.HandleEvent(ev, time.Now().UTC())
		case <-time.After(50 * time.Millisecond):
			a.RetryPending(10)
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			exited = true
		case <-ctx.Done():
			t.Fatal("timed out")
		}
	}
	a.RetryPending(10)
	r := a.Finish("ebpf", start, time.Now().UTC(), &start, 0)

	var sslLib *report.Library
	for i, l := range r.Libraries {
		if strings.Contains(filepath.Base(l.Path), "_ssl.") {
			sslLib = &r.Libraries[i]
			break
		}
	}
	if sslLib == nil {
		paths := []string{}
		for _, l := range r.Libraries {
			paths = append(paths, l.Path)
		}
		t.Fatalf("no ssl library among %d: %v (unresolved %d)", len(paths), paths, a.Unresolved)
	}
	if sslLib.Running || len(sslLib.ProcessKeys) == 0 || sslLib.Package == nil {
		t.Errorf("ssl library (want not running, tied to a process, package resolved): %+v", sslLib)
	}
	t.Logf("saw %s (package %+v) via %s; %d libraries, %d unresolved", sslLib.Path, sslLib.Package, col.MmapHook, len(r.Libraries), a.Unresolved)
}
