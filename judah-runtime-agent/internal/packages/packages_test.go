package packages

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

var elf = []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}

func write(t *testing.T, root, path string, data []byte) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

const site = "/app/.venv/lib/python3.12/site-packages"

func fakeRoot(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/status", []byte(
		"Package: libc6\nStatus: install ok installed\nVersion: 2.39-0ubuntu8\n\n"+
			"Package: tzdata\nStatus: install ok installed\nVersion: 2024a\n\n"+
			"Package: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n"))
	write(t, root, "var/lib/dpkg/info/libc6:amd64.list", []byte("/.\n/lib\n/lib/x86_64-linux-gnu/libc.so.6\n"))
	write(t, root, "var/lib/dpkg/info/tzdata.list", []byte("/usr/share/zoneinfo/UTC\n"))
	write(t, root, "usr/lib/x86_64-linux-gnu/libc.so.6", elf) // merged /usr: the real file
	write(t, root, "lib/x86_64-linux-gnu/libc.so.6", elf)

	write(t, root, site+"/pillow-13.0.0.dist-info/METADATA", []byte("Metadata-Version: 2.1\nName: Pillow\nVersion: 13.0.0\n\nName: not-a-header\n"))
	write(t, root, site+"/pillow-13.0.0.dist-info/RECORD", []byte(
		"PIL/__init__.py,sha256=x,10\nPIL/_imaging.cpython-312-x86_64-linux-gnu.so,sha256=y,20\n../../../bin/evil,,\n"))
	write(t, root, site+"/PIL/_imaging.cpython-312-x86_64-linux-gnu.so", elf)
	write(t, root, site+"/requests-2.32.0.dist-info/METADATA", []byte("Name: requests\nVersion: 2.32.0\n"))
	write(t, root, site+"/requests-2.32.0.dist-info/RECORD", []byte("requests/__init__.py,,\n"))
	return root
}

func TestResolve(t *testing.T) {
	root := fakeRoot(t)
	r := NewResolver()
	cases := map[string]*report.PackageRef{
		site + "/PIL/_imaging.cpython-312-x86_64-linux-gnu.so": {Manager: "python", Name: "Pillow", Version: "13.0.0"},
		"/lib/x86_64-linux-gnu/libc.so.6":                      {Manager: "dpkg", Name: "libc6", Version: "2.39-0ubuntu8"},
		"/usr/lib/x86_64-linux-gnu/libc.so.6":                  {Manager: "dpkg", Name: "libc6", Version: "2.39-0ubuntu8"},
		"/opt/vendor/libfoo.so":                                nil,
	}
	for path, want := range cases {
		got := r.Resolve(1, root, path)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%s: got %+v want %+v", path, got, want)
		}
	}
}

func TestInventoryAndNativeCode(t *testing.T) {
	root := fakeRoot(t)
	r := NewResolver()
	pkgs := map[string]report.Package{}
	for _, p := range r.Inventory(1, root, "abc") {
		pkgs[p.Manager+"/"+p.Name] = p
	}
	if len(pkgs) != 4 {
		t.Fatalf("want libc6, tzdata, Pillow, requests (not removed-pkg): %+v", pkgs)
	}
	native := func(key string) any {
		if v := pkgs[key].HasNativeCode; v != nil {
			return *v
		}
		return nil
	}
	for key, want := range map[string]any{"dpkg/libc6": true, "dpkg/tzdata": false, "python/Pillow": true, "python/requests": false} {
		if got := native(key); got != want {
			t.Errorf("%s has_native_code = %v, want %v", key, got, want)
		}
	}
	if id := pkgs["python/Pillow"].ContainerID; id == nil || *id != "abc" {
		t.Errorf("container id: %v", id)
	}
	if pkgs["python/Pillow"].Version != "13.0.0" {
		t.Errorf("version: %+v", pkgs["python/Pillow"])
	}

	// Out of budget: undecided (null), never a guessed false.
	r2 := NewResolver()
	r2.Budget = 0
	for _, p := range r2.Inventory(2, root, "") {
		if p.Name == "libc6" && p.HasNativeCode != nil {
			t.Errorf("libc6 decided without budget: %v", *p.HasNativeCode)
		}
		if p.ContainerID != nil {
			t.Errorf("host package has a container id")
		}
	}
	// A file seen mapped decides it without reading anything.
	r2.Resolve(2, root, "/lib/x86_64-linux-gnu/libc.so.6")
	for _, p := range r2.Inventory(2, root, "") {
		if p.Name == "libc6" && (p.HasNativeCode == nil || !*p.HasNativeCode) {
			t.Errorf("observed package not marked native")
		}
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "target", elf)
	if err := os.Symlink(filepath.Join(root, "target"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if isELF(filepath.Join(root, "link")) {
		t.Error("followed a symlink")
	}
	if !isELF(filepath.Join(root, "target")) {
		t.Error("missed a real ELF file")
	}
}
