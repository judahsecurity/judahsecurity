package report

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The JSON field names are the contract with the backend (docs/RUNTIME_AGENT.md).
func TestJSONShape(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a := NewAggregator("host1")
	pkg := &PackageRef{Manager: "python", Name: "Pillow", Version: "13.0.0"}
	pk := a.Process("ctr", "/usr/bin/python3", nil, true, t0)
	a.Library("ctr", "/site-packages/PIL/_imaging.so", pkg, pk, true, t0)
	a.Listen("tcp", "0.0.0.0", 8000, pk)
	a.Connect("tcp", "10.0.0.5", 5432, pk, 2, t0)
	native := true
	a.SetPackages([]Package{{Manager: "python", Name: "Pillow", Version: "13.0.0", HasNativeCode: &native}})
	r := a.Take(Agent{Version: "0.1.0", Mode: "ebpf"}, Host{HostID: "h"}, Window{StartedAt: t0, EndedAt: t0})

	raw, _ := json.Marshal(r)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"":            {"agent", "connections", "host", "libraries", "listeners", "packages", "processes", "schema_version", "window"},
		"agent":       {"mode", "version"},
		"host":        {"cloud_instance_id", "falcon_aid", "host_id", "hostname", "ips", "kernel", "os"},
		"window":      {"continuous_since", "ended_at", "lost_events", "started_at"},
		"packages":    {"container_id", "has_native_code", "manager", "name", "version"},
		"processes":   {"container_id", "exe", "first_seen", "key", "last_seen", "package", "running"},
		"libraries":   {"container_id", "first_seen", "last_seen", "package", "path", "process_keys", "running"},
		"listeners":   {"address", "port", "process_key", "protocol"},
		"connections": {"count", "first_seen", "last_seen", "process_key", "protocol", "remote_ip", "remote_port"},
	}
	for section, fields := range want {
		obj := m
		if section != "" {
			switch v := m[section].(type) {
			case map[string]any:
				obj = v
			case []any:
				obj = v[0].(map[string]any)
			}
		}
		if got := keys(obj); !reflect.DeepEqual(got, fields) {
			t.Errorf("%q fields: got %v want %v", section, got, fields)
		}
	}
	if m["schema_version"].(float64) != 1 {
		t.Error("schema_version")
	}
	if m["processes"].([]any)[0].(map[string]any)["package"] != nil {
		t.Error("an unresolved package must be null")
	}
	if !strings.HasPrefix(r.Processes[0].Key, "p:") || len(r.Processes[0].Key) != 66 {
		t.Errorf("process key: %q", r.Processes[0].Key)
	}
	// Take started a new window.
	if r2 := a.Build(Agent{}, Host{HostID: "h"}, Window{}); len(r2.Processes) != 0 {
		t.Error("window not reset")
	}
}

func TestProcessKeyIsStableAndScoped(t *testing.T) {
	k := ProcessKey("h1", "c1", "/bin/x")
	if k != ProcessKey("h1", "c1", "/bin/x") {
		t.Error("not stable")
	}
	for _, other := range []string{ProcessKey("h2", "c1", "/bin/x"), ProcessKey("h1", "c2", "/bin/x"), ProcessKey("h1", "", "/bin/x")} {
		if other == k {
			t.Error("key does not separate host or container")
		}
	}
}

func TestAggregationDedupesAndMerges(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Minute)
	a := NewAggregator("h")
	p1 := a.Process("", "/usr/bin/app", nil, false, t1) // seen via eBPF first
	p2 := a.Process("", "/usr/bin/app", &PackageRef{Manager: "dpkg", Name: "app"}, true, t0)
	if p1 != p2 {
		t.Fatal("same executable got two keys")
	}
	a.Connect("tcp", "10.0.0.5", 443, p1, 1, t0)
	a.Connect("tcp", "10.0.0.5", 443, p1, 3, t1)
	a.Library("", "/lib/libz.so.1", nil, p1, false, t0)
	a.Library("", "/lib/libz.so.1", nil, p1, true, t1)
	r := a.Build(Agent{}, Host{HostID: "h"}, Window{})
	if len(r.Processes) != 1 || !r.Processes[0].Running || r.Processes[0].Package == nil ||
		!r.Processes[0].FirstSeen.Equal(t0) || !r.Processes[0].LastSeen.Equal(t1) {
		t.Errorf("process merge: %+v", r.Processes)
	}
	if len(r.Connections) != 1 || r.Connections[0].Count != 4 {
		t.Errorf("connections: %+v", r.Connections)
	}
	if len(r.Libraries) != 1 || !r.Libraries[0].Running || len(r.Libraries[0].ProcessKeys) != 1 {
		t.Errorf("libraries: %+v", r.Libraries)
	}
}

func TestCapsRejectInsteadOfTruncating(t *testing.T) {
	r := &Report{Host: Host{HostID: "h"}, Listeners: make([]Listener, Caps["listeners"]+1)}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "listeners") {
		t.Fatalf("over-cap report accepted: %v", err)
	}
	if len(r.Listeners) != Caps["listeners"]+1 {
		t.Error("report was truncated")
	}
	r.Listeners = r.Listeners[:1]
	if err := r.Validate(); err != nil {
		t.Errorf("valid report rejected: %v", err)
	}
	if err := (&Report{}).Validate(); err == nil {
		t.Error("report without host_id accepted")
	}
}
