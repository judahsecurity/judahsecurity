// Package packages maps files to the package that installed them and lists
// installed packages, per mount namespace. It reads package-manager
// metadata (dpkg, rpm, Python dist-info) and, for has_native_code, only the
// first four bytes of a package's files. Names are reported as the package
// manager spells them; never inferred from a file name.
package packages

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

// DefaultBudget bounds how many files one Inventory call opens to decide
// has_native_code. Results are cached, so a large host completes over a few
// windows; until then the field is null.
const DefaultBudget = 20000

// Resolver caches package metadata per mount namespace.
type Resolver struct {
	Budget int
	mu     sync.Mutex
	roots  map[uint64]*rootIndex
}

func NewResolver() *Resolver { return &Resolver{Budget: DefaultBudget, roots: map[uint64]*rootIndex{}} }

type rootIndex struct {
	root          string // a live /proc/<pid>/root (or "/" on the host)
	dpkgLoaded    bool
	dpkgFiles     map[string]string // path → package name
	dpkgVersions  map[string]string // package name → version
	rpmCache      map[string]*report.PackageRef
	py            map[string]*pyIndex // site-packages dir → index
	native        map[string]*bool    // manager\x00name\x00version → has native code
	observedNativ map[string]bool     // owned a file seen mapped executable or run
}

type pyDist struct {
	ref   report.PackageRef
	files []string // RECORD paths relative to the site dir
}

type pyIndex struct {
	files map[string]report.PackageRef
	dists []pyDist
}

func (r *Resolver) index(ns uint64, root string) *rootIndex {
	idx, ok := r.roots[ns]
	if !ok {
		idx = &rootIndex{rpmCache: map[string]*report.PackageRef{}, py: map[string]*pyIndex{},
			native: map[string]*bool{}, observedNativ: map[string]bool{}}
		r.roots[ns] = idx
	}
	if root != "" {
		idx.root = root // the most recent live process in this namespace
	}
	return idx
}

func nativeKey(ref report.PackageRef) string {
	return ref.Manager + "\x00" + ref.Name + "\x00" + ref.Version
}

// Resolve returns the package owning path (as the process sees it), or nil.
// Every resolved file was mapped executable or executed, so its package is
// recorded as having native code.
func (r *Resolver) Resolve(ns uint64, root, path string) *report.PackageRef {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := r.index(ns, root)
	ref := idx.resolve(path)
	if ref != nil {
		idx.observedNativ[nativeKey(*ref)] = true
	}
	return ref
}

func (idx *rootIndex) resolve(path string) *report.PackageRef {
	if site, rel, ok := splitSite(path); ok {
		if ref, ok := idx.pyIndex(site).files[rel]; ok {
			return &ref
		}
	}
	idx.loadDpkg()
	for _, p := range usrAliases(path) {
		if name, ok := idx.dpkgFiles[p]; ok {
			return &report.PackageRef{Manager: "dpkg", Name: name, Version: idx.dpkgVersions[name]}
		}
	}
	return idx.rpmOwner(path)
}

// splitSite splits ".../site-packages/PIL/x.so" into the site dir and the
// path relative to it.
func splitSite(path string) (string, string, bool) {
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "site-packages" || parts[i] == "dist-packages" {
			return strings.Join(parts[:i+1], "/"), strings.Join(parts[i+1:], "/"), i+1 < len(parts)
		}
	}
	return "", "", false
}

// usrAliases covers merged-/usr systems, where dpkg lists /lib/... but a
// process maps /usr/lib/... (or the reverse).
func usrAliases(path string) []string {
	out := []string{path}
	for _, top := range []string{"/lib", "/lib64", "/bin", "/sbin"} {
		if strings.HasPrefix(path, "/usr"+top+"/") {
			out = append(out, strings.TrimPrefix(path, "/usr"))
		} else if strings.HasPrefix(path, top+"/") {
			out = append(out, "/usr"+path)
		}
	}
	return out
}

func (idx *rootIndex) pyIndex(site string) *pyIndex {
	if pi, ok := idx.py[site]; ok {
		return pi
	}
	pi := &pyIndex{files: map[string]report.PackageRef{}}
	idx.py[site] = pi
	dir := filepath.Join(idx.root, site)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".dist-info") {
			continue
		}
		name, version := readMetadata(filepath.Join(dir, e.Name(), "METADATA"))
		if name == "" {
			continue
		}
		dist := pyDist{ref: report.PackageRef{Manager: "python", Name: name, Version: version}}
		if f, err := os.Open(filepath.Join(dir, e.Name(), "RECORD")); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				rel, _, _ := strings.Cut(sc.Text(), ",")
				rel = filepath.Clean(rel)
				if rel == "." || strings.HasPrefix(rel, "..") {
					continue
				}
				dist.files = append(dist.files, rel)
				pi.files[rel] = dist.ref
			}
			f.Close()
		}
		pi.dists = append(pi.dists, dist)
	}
	return pi
}

func readMetadata(path string) (string, string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	var name, version string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // headers end at the first blank line
		}
		if v, ok := strings.CutPrefix(line, "Name: "); ok && name == "" {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Version: "); ok && version == "" {
			version = strings.TrimSpace(v)
		}
	}
	return name, version
}

func (idx *rootIndex) loadDpkg() {
	if idx.dpkgLoaded {
		return
	}
	idx.dpkgLoaded = true
	idx.dpkgFiles, idx.dpkgVersions = map[string]string{}, map[string]string{}
	for _, st := range dpkgStatus(filepath.Join(idx.root, "var/lib/dpkg/status")) {
		idx.dpkgVersions[st.Name] = st.Version
	}
	lists, _ := filepath.Glob(filepath.Join(idx.root, "var/lib/dpkg/info/*.list"))
	for _, list := range lists {
		name, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(list), ".list"), ":")
		for _, p := range readLines(list) {
			if _, taken := idx.dpkgFiles[p]; !taken {
				idx.dpkgFiles[p] = name
			}
		}
	}
}

func dpkgStatus(path string) []report.PackageRef {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []report.PackageRef
	for _, stanza := range bytes.Split(data, []byte("\n\n")) {
		var name, version, status string
		for _, line := range strings.Split(string(stanza), "\n") {
			switch {
			case strings.HasPrefix(line, "Package: "):
				name = strings.TrimPrefix(line, "Package: ")
			case strings.HasPrefix(line, "Version: "):
				version = strings.TrimPrefix(line, "Version: ")
			case strings.HasPrefix(line, "Status: "):
				status = strings.TrimPrefix(line, "Status: ")
			}
		}
		if name != "" && strings.HasSuffix(status, " installed") {
			out = append(out, report.PackageRef{Manager: "dpkg", Name: name, Version: version})
		}
	}
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "/." {
			out = append(out, l)
		}
	}
	return out
}

func (idx *rootIndex) rpmBinary() bool {
	for _, p := range []string{"usr/bin/rpm", "bin/rpm"} {
		if _, err := os.Stat(filepath.Join(idx.root, p)); err == nil {
			_, err := exec.LookPath("rpm")
			return err == nil // the host's rpm reads the root's database
		}
	}
	return false
}

const rpmFormat = "%{NAME}\t%{VERSION}-%{RELEASE}\n"

func (idx *rootIndex) rpm(args ...string) []report.PackageRef {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "rpm", append([]string{"--root", idx.root, "--queryformat", rpmFormat}, args...)...).Output()
	if err != nil {
		return nil
	}
	var refs []report.PackageRef
	for _, line := range strings.Split(string(out), "\n") {
		name, version, ok := strings.Cut(line, "\t")
		if ok && name != "" {
			refs = append(refs, report.PackageRef{Manager: "rpm", Name: name, Version: version})
		}
	}
	return refs
}

func (idx *rootIndex) rpmOwner(path string) *report.PackageRef {
	if ref, ok := idx.rpmCache[path]; ok {
		return ref
	}
	var ref *report.PackageRef
	if idx.rpmBinary() {
		if refs := idx.rpm("-qf", path); len(refs) == 1 {
			ref = &refs[0]
		}
	}
	idx.rpmCache[path] = ref
	return ref
}

// Standard Python install locations, relative to the root.
var sitePatterns = []string{
	"usr/lib/python3*/site-packages", "usr/lib/python3*/dist-packages", "usr/lib/python3/dist-packages",
	"usr/lib64/python3*/site-packages", "usr/local/lib/python3*/site-packages",
	"usr/local/lib/python3*/dist-packages", "opt/*/lib/python3*/site-packages",
	"app/.venv/lib/python3*/site-packages", "opt/venv/lib/python3*/site-packages",
}

// Inventory lists installed packages in one mount namespace. containerID is
// "" for the host.
func (r *Resolver) Inventory(ns uint64, root, containerID string) []report.Package {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := r.index(ns, root)
	left := r.Budget

	var refs []report.PackageRef
	refs = append(refs, dpkgStatus(filepath.Join(idx.root, "var/lib/dpkg/status"))...)
	if idx.rpmBinary() {
		refs = append(refs, idx.rpm("-qa")...)
	}
	sites := map[string]bool{}
	for site := range idx.py {
		sites[site] = true
	}
	for _, pattern := range sitePatterns {
		matches, _ := filepath.Glob(filepath.Join(idx.root, pattern))
		for _, m := range matches {
			sites["/"+strings.TrimPrefix(strings.TrimPrefix(m, idx.root), "/")] = true
		}
	}
	siteList := make([]string, 0, len(sites))
	for s := range sites {
		siteList = append(siteList, s)
	}
	sort.Strings(siteList)
	pyFiles := map[string][]string{}
	for _, site := range siteList {
		for _, d := range idx.pyIndex(site).dists {
			refs = append(refs, d.ref)
			for _, f := range d.files {
				pyFiles[nativeKey(d.ref)] = append(pyFiles[nativeKey(d.ref)], filepath.Join(site, f))
			}
		}
	}

	seen := map[string]bool{}
	var out []report.Package
	for _, ref := range refs {
		key := nativeKey(ref)
		if seen[key] {
			continue
		}
		seen[key] = true
		pkg := report.Package{Manager: ref.Manager, Name: ref.Name, Version: ref.Version}
		if containerID != "" {
			id := containerID
			pkg.ContainerID = &id
		}
		pkg.HasNativeCode = idx.hasNative(ref, pyFiles[key], &left)
		out = append(out, pkg)
	}
	return out
}

// hasNative decides whether a package owns an ELF file: true if one of its
// files was seen mapped or run, else by reading file headers within the
// budget. nil when undecided (rpm, or out of budget).
func (idx *rootIndex) hasNative(ref report.PackageRef, pyFiles []string, left *int) *bool {
	key := nativeKey(ref)
	if idx.observedNativ[key] {
		t := true
		return &t
	}
	if v, ok := idx.native[key]; ok {
		return v
	}
	var candidates []string
	switch ref.Manager {
	case "python":
		for _, f := range pyFiles {
			if isSharedObject(f) {
				candidates = append(candidates, f)
			}
		}
	case "dpkg":
		info := filepath.Join(idx.root, "var/lib/dpkg/info")
		lists, _ := filepath.Glob(filepath.Join(info, ref.Name+":*.list"))
		for _, list := range append(lists, filepath.Join(info, ref.Name+".list")) {
			for _, p := range readLines(list) {
				if nativeLocation(p) {
					candidates = append(candidates, p)
				}
			}
		}
	default:
		return nil
	}
	if len(candidates) > *left {
		return nil // decide on a later window
	}
	result := false
	for _, p := range candidates {
		*left--
		if isELF(filepath.Join(idx.root, p)) {
			result = true
			break
		}
	}
	idx.native[key] = &result
	return &result
}

func isSharedObject(p string) bool {
	base := filepath.Base(p)
	return strings.HasSuffix(base, ".so") || strings.Contains(base, ".so.")
}

func nativeLocation(p string) bool {
	if isSharedObject(p) {
		return true
	}
	for _, dir := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/local/bin/", "/usr/lib/", "/lib/", "/lib64/", "/usr/lib64/"} {
		if strings.HasPrefix(p, dir) && !strings.Contains(filepath.Base(p), ".") {
			return true
		}
	}
	return false
}

// isELF reads the first four bytes of a regular file. Symlinks are skipped:
// inside a container root an absolute link would resolve against the host.
func isELF(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return false
	}
	return magic == [4]byte{0x7f, 'E', 'L', 'F'}
}
