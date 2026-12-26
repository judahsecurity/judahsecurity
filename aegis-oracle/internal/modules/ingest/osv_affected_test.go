package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

func osvServer(t *testing.T, records map[string]string, hits *[]string) *OSVClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/")
		*hits = append(*hits, id)
		body, ok := records[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &OSVClient{httpClient: srv.Client(), baseURL: srv.URL}
}

var pillowRecords = map[string]string{
	// The CVE record only has commit ranges; the package data is on the aliases.
	"CVE-2026-0001": `{"id":"CVE-2026-0001","aliases":["GHSA-aaaa-bbbb-cccc","PYSEC-2026-1"],
		"affected":[{"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]}]}]}`,
	"GHSA-aaaa-bbbb-cccc": `{"id":"GHSA-aaaa-bbbb-cccc","affected":[
		{"package":{"ecosystem":"PyPI","name":"pillow"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"}]}]}]}`,
	"PYSEC-2026-1": `{"id":"PYSEC-2026-1","affected":[
		{"package":{"ecosystem":"PyPI","name":"pillow"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.5.1"},{"introduced":"10.0.0"}]}]},
		{"package":{"ecosystem":"Debian:12","name":"pillow"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.4.0-1+deb12u1"}]}]}]}`,
}

func TestFetchAffectedFollowsAliasesAndKeepsOpenRanges(t *testing.T) {
	var hits []string
	c := osvServer(t, pillowRecords, &hits)

	pkgs, found, err := c.FetchAffected(context.Background(), "cve-2026-0001")

	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("want PyPI and Debian entries, got %+v", pkgs)
	}
	pypi := pkgs[0]
	if pypi.Ecosystem != "PyPI" || !pypi.Unfixed || len(pypi.Fixed) != 1 || pypi.Fixed[0] != "9.5.1" {
		t.Fatalf("PyPI pillow: %+v", pypi)
	}
	if pypi.Source != "GHSA-aaaa-bbbb-cccc,PYSEC-2026-1" {
		t.Fatalf("sources: %q", pypi.Source)
	}
	if deb := pkgs[1]; deb.Unfixed || deb.Fixed[0] != "9.4.0-1+deb12u1" {
		t.Fatalf("Debian pillow: %+v", deb)
	}
	if strings.Join(hits, " ") != "CVE-2026-0001 GHSA-aaaa-bbbb-cccc PYSEC-2026-1" {
		t.Fatalf("requests: %v", hits)
	}
}

func TestFetchAffectedUnknownCVE(t *testing.T) {
	var hits []string
	pkgs, found, err := osvServer(t, nil, &hits).FetchAffected(context.Background(), "CVE-2026-9999")
	if err != nil || found || pkgs != nil {
		t.Fatalf("pkgs=%v found=%v err=%v", pkgs, found, err)
	}
}

func TestLastAffectedClosesTheRange(t *testing.T) {
	rec := osvRecord{ID: "GHSA-x", Affected: []osvAff{{
		Package: osvPkg{Ecosystem: "npm", Name: "left-pad"},
		Ranges:  []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {LastAffected: "1.3.0"}}}},
	}}}
	got := rec.affectedPackages()
	if len(got) != 1 || got[0].Unfixed || got[0].LastAffected[0] != "1.3.0" || len(got[0].Fixed) != 0 {
		t.Fatalf("%+v", got)
	}
}

type affectedFakeStore struct {
	*fakeStore
	set []string
}

func (f *affectedFakeStore) SetAffectedPackages(_ context.Context, id string, pkgs []schema.AffectedPackage, at time.Time) error {
	f.set = append(f.set, id)
	return nil
}

func TestEnsureCVERefreshesAffectedOnCacheHitAtMostWeekly(t *testing.T) {
	var hits []string
	store := &affectedFakeStore{fakeStore: newFakeStore()}
	recent := time.Now().Add(-time.Hour)
	store.cves["CVE-2026-0001"] = &schema.CVE{ID: "CVE-2026-0001"}
	store.cves["CVE-2026-0002"] = &schema.CVE{ID: "CVE-2026-0002", AffectedCheckedAt: &recent}
	ing := &Ingester{store: store, osv: osvServer(t, pillowRecords, &hits)}

	cve, fetched, err := ing.EnsureCVE(context.Background(), "CVE-2026-0001")
	if err != nil || fetched {
		t.Fatalf("fetched=%v err=%v", fetched, err)
	}
	if len(cve.AffectedPackages) != 2 || cve.AffectedCheckedAt == nil || len(store.set) != 1 {
		t.Fatalf("not refreshed: %+v set=%v", cve.AffectedPackages, store.set)
	}

	hits = nil
	if _, _, err := ing.EnsureCVE(context.Background(), "CVE-2026-0002"); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 || len(store.set) != 1 {
		t.Fatalf("checked an hour ago, must not ask OSV again: hits=%v", hits)
	}
}

func TestStoreWithoutAffectedSupportIsLeftAlone(t *testing.T) {
	var hits []string
	store := newFakeStore()
	store.cves["CVE-2026-0001"] = &schema.CVE{ID: "CVE-2026-0001"}
	ing := &Ingester{store: store, osv: osvServer(t, pillowRecords, &hits)}
	if _, _, err := ing.EnsureCVE(context.Background(), "CVE-2026-0001"); err != nil || len(hits) != 0 {
		t.Fatalf("hits=%v err=%v", hits, err)
	}
}

func TestAffectedSymbolsFromGoRustAndPlainLists(t *testing.T) {
	cases := map[string][]schema.AffectedSymbol{
		`{"imports":[{"path":"golang.org/x/text/language","symbols":["MatchStrings","ParseAcceptLanguage"]},{"path":"golang.org/x/text/x","symbols":[]}]}`: {
			{Path: "golang.org/x/text/language", Symbols: []string{"MatchStrings", "ParseAcceptLanguage"}}},
		`{"affects":{"functions":["hyper::proto::h1::decode"]}}`: {{Symbols: []string{"hyper::proto::h1::decode"}}},
		`{"affected_functions":["yaml.load"]}`:                   {{Symbols: []string{"yaml.load"}}},
		`{"severity":"HIGH"}`:                                    nil,
	}
	for raw, want := range cases {
		got := affectedSymbols([]byte(raw))
		if len(got) != len(want) {
			t.Fatalf("%s: got %+v", raw, got)
		}
		for i := range want {
			if got[i].Path != want[i].Path || strings.Join(got[i].Symbols, ",") != strings.Join(want[i].Symbols, ",") {
				t.Fatalf("%s: got %+v", raw, got)
			}
		}
	}
}
