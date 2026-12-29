package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

// Ecosystem advisories worth following from a CVE record's aliases. The CVE
// record itself often carries only GIT commit ranges; the ecosystem
// advisories carry package names and fixed versions.
var osvAliasPrefixes = []string{"GHSA-", "PYSEC-", "GO-", "RUSTSEC-", "RSEC-", "MAL-", "DSA-", "USN-", "UBUNTU-", "DEBIAN-", "ALSA-", "RHSA-"}

const maxOSVAliases = 6

// FetchAffected returns the ecosystem packages a CVE affects and their fixed
// versions, from the CVE's OSV record and its ecosystem aliases. found is
// false when OSV does not know the CVE. Partial results are returned with
// the error of the first alias that failed.
func (c *OSVClient) FetchAffected(ctx context.Context, cveID string) (pkgs []schema.AffectedPackage, found bool, err error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	root, err := c.fetchRecord(ctx, cveID)
	if err != nil || root == nil {
		return nil, false, err
	}
	pkgs = append(pkgs, c.withDerived(ctx, root, root.affectedPackages())...)
	followed := 0
	for _, alias := range append(root.Aliases, root.Related...) {
		if followed >= maxOSVAliases || !hasAnyPrefix(alias, osvAliasPrefixes) {
			continue
		}
		followed++
		rec, aliasErr := c.fetchRecord(ctx, alias)
		if aliasErr != nil {
			if err == nil {
				err = aliasErr
			}
			continue
		}
		if rec != nil {
			pkgs = append(pkgs, c.withDerived(ctx, rec, rec.affectedPackages())...)
		}
	}
	merged := mergeAffected(pkgs)
	// Prose and fix commits of the CVE record itself apply to every package.
	if derived := c.derivedFor(ctx, root); len(derived) > 0 {
		for i := range merged {
			merged[i].Symbols = append(merged[i].Symbols, derived...)
		}
	}
	return merged, true, err
}

// withDerived adds names from a record's prose and fix commits to the
// packages that record lists, unless the database already lists functions.
func (c *OSVClient) withDerived(ctx context.Context, rec *osvRecord, pkgs []schema.AffectedPackage) []schema.AffectedPackage {
	if len(pkgs) == 0 || c.noDerived {
		return pkgs
	}
	var derived []schema.AffectedSymbol
	for i := range pkgs {
		if len(pkgs[i].Symbols) > 0 {
			continue // a curated list is authoritative
		}
		if derived == nil {
			derived = c.derivedSymbols(ctx, rec)
		}
		pkgs[i].Symbols = append(pkgs[i].Symbols, derived...)
	}
	return pkgs
}

// derivedFor is derivedSymbols for the CVE record when it lists no packages.
func (c *OSVClient) derivedFor(ctx context.Context, root *osvRecord) []schema.AffectedSymbol {
	if c.noDerived || len(root.affectedPackages()) > 0 {
		return nil
	}
	return c.derivedSymbols(ctx, root)
}

func (c *OSVClient) fetchRecord(ctx context.Context, id string) (*osvRecord, error) {
	base := c.baseURL
	if base == "" {
		base = osvAPIBase
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("osv: build request: %w", err)
	}
	req.Header.Set("User-Agent", "aegis-oracle/1.0")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv: http %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("osv: %s status %d: %s", id, resp.StatusCode, string(body))
	}
	var rec osvRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rec); err != nil {
		return nil, fmt.Errorf("osv: unmarshal %s: %w", id, err)
	}
	return &rec, nil
}

// affectedPackages keeps entries with a package ecosystem and name; ranges of
// type GIT describe commits, not releases, and are skipped.
func (r *osvRecord) affectedPackages() []schema.AffectedPackage {
	var out []schema.AffectedPackage
	for _, aff := range r.Affected {
		if aff.Package.Ecosystem == "" || aff.Package.Name == "" {
			continue
		}
		pkg := schema.AffectedPackage{Source: r.ID, Ecosystem: aff.Package.Ecosystem, Name: aff.Package.Name}
		sawRange := false
		for _, rg := range aff.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			sawRange = true
			open := false
			for _, ev := range rg.Events {
				switch {
				case ev.Introduced != "":
					open = true
				case ev.Fixed != "":
					open = false
					pkg.Fixed = appendUnique(pkg.Fixed, ev.Fixed)
				case ev.LastAffected != "":
					open = false
					pkg.LastAffected = appendUnique(pkg.LastAffected, ev.LastAffected)
				}
			}
			if open {
				pkg.Unfixed = true
			}
		}
		pkg.Symbols = affectedSymbols(aff.EcosystemSpecific)
		if sawRange {
			out = append(out, pkg)
		}
	}
	return out
}

// affectedSymbols reads the vulnerable functions an advisory lists, in the
// shapes OSV databases use: Go {"imports":[{"path","symbols"}]}, RustSec
// {"affects":{"functions":[...]}}, and a plain {"affected_functions":[...]}.
func affectedSymbols(raw json.RawMessage) []schema.AffectedSymbol {
	if len(raw) == 0 {
		return nil
	}
	var es struct {
		Imports []struct {
			Path    string   `json:"path"`
			Symbols []string `json:"symbols"`
		} `json:"imports"`
		Affects struct {
			Functions []string `json:"functions"`
		} `json:"affects"`
		AffectedFunctions []string `json:"affected_functions"`
	}
	if err := json.Unmarshal(raw, &es); err != nil {
		return nil
	}
	var out []schema.AffectedSymbol
	for _, imp := range es.Imports {
		if len(imp.Symbols) > 0 {
			out = append(out, schema.AffectedSymbol{Path: imp.Path, Symbols: imp.Symbols, Source: "osv"})
		}
	}
	if fns := append(es.Affects.Functions, es.AffectedFunctions...); len(fns) > 0 {
		out = append(out, schema.AffectedSymbol{Symbols: fns, Source: "osv"})
	}
	return out
}

// mergeAffected joins entries for the same ecosystem package from several
// advisories. A package stays Unfixed only if no advisory lists a fix.
func mergeAffected(in []schema.AffectedPackage) []schema.AffectedPackage {
	out := []schema.AffectedPackage{}
	index := map[string]int{}
	for _, p := range in {
		key := strings.ToLower(p.Ecosystem + "\x00" + p.Name)
		i, ok := index[key]
		if !ok {
			index[key] = len(out)
			out = append(out, p)
			continue
		}
		m := &out[i]
		for _, v := range p.Fixed {
			m.Fixed = appendUnique(m.Fixed, v)
		}
		for _, v := range p.LastAffected {
			m.LastAffected = appendUnique(m.LastAffected, v)
		}
		m.Unfixed = m.Unfixed || p.Unfixed
		for _, sym := range p.Symbols {
			dup := false
			for _, have := range m.Symbols {
				if have.Path == sym.Path && strings.Join(have.Symbols, ",") == strings.Join(sym.Symbols, ",") {
					dup = true
					break
				}
			}
			if !dup {
				m.Symbols = append(m.Symbols, sym)
			}
		}
		if !strings.Contains(m.Source, p.Source) {
			m.Source += "," + p.Source
		}
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
