package procfs

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

const containerID = "8f3c4b2a1d0e9f8c7b6a5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"

type fakeProc struct {
	pid               int
	exe, cgroup, maps string
	mnt, net          string
	sockets           []string // socket inodes held as fds
	tcp, tcp6         string
}

// tcpHeader is the first line of /proc/net/tcp.
const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpLine(local, remote, state, inode string) string {
	return "   0: " + local + " " + remote + " " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
}

func buildTree(t *testing.T, procs []fakeProc) FS {
	t.Helper()
	root := t.TempDir()
	for _, p := range procs {
		dir := filepath.Join(root, strconv.Itoa(p.pid))
		for _, sub := range []string{"fd", "ns", "net"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		must(t, os.Symlink(p.exe, filepath.Join(dir, "exe")))
		must(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte(p.cgroup), 0o644))
		must(t, os.WriteFile(filepath.Join(dir, "maps"), []byte(p.maps), 0o644))
		must(t, os.Symlink("mnt:["+p.mnt+"]", filepath.Join(dir, "ns", "mnt")))
		must(t, os.Symlink("net:["+p.net+"]", filepath.Join(dir, "ns", "net")))
		for i, ino := range p.sockets {
			must(t, os.Symlink("socket:["+ino+"]", filepath.Join(dir, "fd", strconv.Itoa(10+i))))
		}
		must(t, os.Symlink("/dev/null", filepath.Join(dir, "fd", "0")))
		must(t, os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(tcpHeader+p.tcp), 0o644))
		must(t, os.WriteFile(filepath.Join(dir, "net", "tcp6"), []byte(tcpHeader+p.tcp6), 0o644))
	}
	// A kernel thread: no exe link.
	must(t, os.MkdirAll(filepath.Join(root, "2"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "self"), nil, 0o644))
	return FS{Root: root}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSnapshot(t *testing.T) {
	webMaps := "" +
		"55d0c0000000-55d0c0001000 r--p 00000000 fd:01 1001 /usr/local/bin/python3.12\n" +
		"55d0c0001000-55d0c0002000 r-xp 00001000 fd:01 1001 /usr/local/bin/python3.12\n" +
		"7f0000000000-7f0000001000 r-xp 00000000 fd:01 2002 /app/.venv/lib/python3.12/site-packages/PIL/_imaging.cpython-312-x86_64-linux-gnu.so\n" +
		"7f0000001000-7f0000002000 r--p 00001000 fd:01 2002 /app/.venv/lib/python3.12/site-packages/PIL/_imaging.cpython-312-x86_64-linux-gnu.so\n" +
		"7f0000002000-7f0000003000 r-xp 00000000 103:05 3003 /lib/x86_64-linux-gnu/libc.so.6\n" +
		"7f0000003000-7f0000004000 r-xp 00000000 fd:01 4004 /tmp/my lib.so (deleted)\n" +
		"7f0000004000-7f0000005000 rw-p 00000000 00:00 0 [heap]\n" +
		"7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0 [vdso]\n"
	// Container: listens on 0.0.0.0:8000 (inode 501), an inbound client on
	// that port (502), an outbound connection to 10.0.0.5:5432 (503), and one
	// to loopback (504) that must be dropped.
	containerTCP := "" +
		tcpLine("00000000:1F40", "00000000:0000", "0A", "501") +
		tcpLine("0C00000A:1F40", "6400000A:D431", "01", "502") +
		tcpLine("0C00000A:C350", "0500000A:1538", "01", "503") +
		tcpLine("0100007F:C351", "0100007F:1538", "01", "504")
	// Host netns: an IPv6 listener on [::]:22 owned by sshd, and an
	// outbound IPv6 connection to 2001:db8::1 port 443.
	hostTCP6 := "" +
		tcpLine("00000000000000000000000000000000:0016", "00000000000000000000000000000000:0000", "0A", "601") +
		tcpLine("B80D0120000000000000000002000000:D000", "B80D0120000000000000000001000000:01BB", "01", "602")

	fs := buildTree(t, []fakeProc{
		{pid: 100, exe: "/usr/local/bin/python3.12", cgroup: "0::/system.slice/docker-" + containerID + ".scope\n",
			maps: webMaps, mnt: "4026532001", net: "4026532100", sockets: []string{"501", "503", "504"}, tcp: containerTCP},
		{pid: 200, exe: "/usr/sbin/sshd (deleted)", cgroup: "0::/system.slice/ssh.service\n",
			maps: "", mnt: "4026531841", net: "4026531840", sockets: []string{"601", "602"}, tcp6: hostTCP6},
	})

	snap, err := fs.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Procs) != 2 {
		t.Fatalf("processes: %+v", snap.Procs)
	}
	web, sshd := snap.Procs[0], snap.Procs[1]
	if web.ContainerID != containerID || sshd.ContainerID != "" {
		t.Errorf("container ids: %q %q", web.ContainerID, sshd.ContainerID)
	}
	if sshd.Exe != "/usr/sbin/sshd" {
		t.Errorf("deleted suffix kept: %q", sshd.Exe)
	}
	if web.MntNS != 4026532001 || web.NetNS != 4026532100 {
		t.Errorf("namespaces: %d %d", web.MntNS, web.NetNS)
	}
	want := []Mapping{
		{Path: "/app/.venv/lib/python3.12/site-packages/PIL/_imaging.cpython-312-x86_64-linux-gnu.so", Dev: 0xfd<<20 | 1, Ino: 2002},
		{Path: "/lib/x86_64-linux-gnu/libc.so.6", Dev: 0x103<<20 | 5, Ino: 3003},
		{Path: "/tmp/my lib.so", Dev: 0xfd<<20 | 1, Ino: 4004},
	}
	if len(web.Maps) != len(want) {
		t.Fatalf("maps: %+v", web.Maps)
	}
	for i := range want {
		if web.Maps[i] != want[i] {
			t.Errorf("map %d: got %+v want %+v", i, web.Maps[i], want[i])
		}
	}

	listeners := map[string]int{}
	for _, l := range snap.Listeners {
		listeners[l.Local.String()] = l.PID
	}
	if len(listeners) != 2 || listeners["0.0.0.0:8000"] != 100 || listeners["[::]:22"] != 200 {
		t.Errorf("listeners: %v", listeners)
	}
	outbound := map[string]int{}
	for _, c := range snap.Outbound {
		outbound[c.Remote.String()] = c.PID
	}
	if len(outbound) != 2 || outbound["10.0.0.5:5432"] != 100 || outbound["[2001:db8::1]:443"] != 200 {
		t.Errorf("outbound (inbound client and loopback must be excluded): %v", outbound)
	}
}

func TestFindMapping(t *testing.T) {
	fs := buildTree(t, []fakeProc{{pid: 7, exe: "/bin/x", mnt: "1", net: "2",
		maps: "7f00-7f01 r-xp 00000000 fd:01 99 /usr/lib/libz.so.1\n"}})
	if p, ok := fs.FindMapping(7, 0xfd<<20|1, 99); !ok || p != "/usr/lib/libz.so.1" {
		t.Errorf("got %q %v", p, ok)
	}
	if _, ok := fs.FindMapping(7, 0xfd<<20|1, 100); ok {
		t.Error("matched the wrong inode")
	}
}
