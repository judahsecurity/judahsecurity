package ebpf

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Loads the real programs. Needs root and kernel BTF; skipped otherwise.
func TestCollectorSeesExecMmapConnectListen(t *testing.T) {
	if os.Geteuid() != 0 || Available() != nil {
		t.Skip("needs root and /sys/kernel/btf/vmlinux")
	}
	c, err := Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer c.Close()
	t.Logf("mmap hook: %s", c.MmapHook)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	events := make(chan Event, 4096)
	go c.Run(ctx, events)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			conn.Close()
		}
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	// A child that maps shared libraries: any dynamically linked binary.
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	childPID := uint32(cmd.Process.Pid)

	var sawExec, sawMmap, sawConnect, sawListen bool
	for !(sawExec && sawMmap && sawConnect && sawListen) {
		select {
		case ev := <-events:
			switch {
			case ev.Kind == Exec && ev.PID == childPID && ev.Path == "/bin/sh":
				sawExec = true
			case ev.Kind == Mmap && ev.PID == childPID && strings.Contains(ev.Path, "libc"):
				sawMmap = true
				if ev.Ino == 0 || ev.Dev == 0 {
					t.Errorf("mmap event without inode/dev: %+v", ev)
				}
			case ev.Kind == Connect && ev.Port == port && ev.Addr.String() == "127.0.0.1":
				sawConnect = true
			case ev.Kind == Listen && ev.Port == port:
				sawListen = true
			}
		case <-ctx.Done():
			t.Fatalf("timed out: exec=%v mmap=%v connect=%v listen=%v", sawExec, sawMmap, sawConnect, sawListen)
		}
	}
	if lost, err := c.LostEvents(); err != nil || lost != 0 {
		t.Errorf("lost events: %d, %v", lost, err)
	}
}
