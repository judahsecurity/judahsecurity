package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

// Store is the persistence surface required by the on-demand ingester.
// Implemented by *store/pg.Store in production; small interface so callers
// can pass test fakes.
type Store interface {
	GetCVE(ctx context.Context, cveID string) (*schema.CVE, error)
	UpsertCVE(ctx context.Context, c *schema.CVE) error
}

// Ingester orchestrates on-demand CVE ingestion. EnsureCVE returns a
// canonical record either from the store (cache hit) or by fetching from
// vulnx (preferred), NVD (second fallback), or OSV.dev (third fallback),
// upserting, and returning the fresh row.
//
// Concurrency: safe for concurrent EnsureCVE calls; vulnx/NVD/OSV calls are
// stateless, and the store handles its own locking on upsert. We do not
// deduplicate in-flight fetches for the same CVE in the same process —
// the upstream APIs cache aggressively and a duplicate call is harmless.
type Ingester struct {
	store Store
	vulnx *VulnxClient
	nvd   *NVDClient
	osv   *OSVClient
}

// New constructs an Ingester. pdcpKey is the optional ProjectDiscovery
// Cloud Platform key for vulnx; nvdKey is the optional NVD API key.
// The OSV.dev client requires no credentials.
func New(store Store, pdcpKey, nvdKey string) *Ingester {
	if nvdKey == "" {
		nvdKey = os.Getenv("NVD_API_KEY")
	}
	return &Ingester{
		store: store,
		vulnx: NewVulnxClient(pdcpKey),
		nvd:   NewNVDClient(nvdKey),
		osv:   NewOSVClient(),
	}
}

// EnsureCVE returns the canonical CVE record, fetching it from upstream
// when not in the store. The boolean indicates whether ingestion ran
// (false = cache hit). When upstream sources don't know the CVE, returns
// (nil, false, nil) — callers should treat that as "not found".
//
// Idempotent: callers should call EnsureCVE liberally before any analysis;
// it does the right thing whether the row exists or not.
func (i *Ingester) EnsureCVE(ctx context.Context, cveID string) (*schema.CVE, bool, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if cveID == "" {
		return nil, false, fmt.Errorf("ingest: empty cve id")
	}

	existing, err := i.store.GetCVE(ctx, cveID)
	if err != nil {
		return nil, false, fmt.Errorf("ingest: store get: %w", err)
	}
	if existing != nil {
		i.refreshAffected(ctx, existing)
		return existing, false, nil
	}

	cve, source, err := i.fetch(ctx, cveID)
	if err != nil {
		return nil, false, err
	}
	if cve == nil {
		return nil, false, nil
	}

	if err := i.store.UpsertCVE(ctx, cve); err != nil {
		// Upsert failure is a real error (DB down, schema drift). We
		// still return the fetched record so the daemon can serve a
		// degraded response, but log the failure prominently.
		slog.Error("cve upsert failed", "cve", cveID, "source", source, "error", err)
		return cve, true, fmt.Errorf("ingest: upsert: %w", err)
	}
	slog.Info("cve ingested on demand", "cve", cveID, "source", source,
		"cwes", len(cve.CWEs), "refs", len(cve.References),
		"cvss_vectors", len(cve.CVSSVectors))
	i.refreshAffected(ctx, cve)
	return cve, true, nil
}

// affectedStore is implemented by stores that keep OSV package data.
type affectedStore interface {
	SetAffectedPackages(ctx context.Context, cveID string, pkgs []schema.AffectedPackage, checkedAt time.Time) error
}

// AffectedRefreshInterval is how long OSV package and fix data is trusted
// before EnsureCVE asks again; new fixes appear without a new CVE record.
const AffectedRefreshInterval = 7 * 24 * time.Hour

// refreshAffected records which packages a CVE affects and their fixed
// versions, from OSV, whatever source supplied the rest of the record.
// Best effort: a failure leaves the previous data and is retried next time.
func (i *Ingester) refreshAffected(ctx context.Context, cve *schema.CVE) {
	store, ok := i.store.(affectedStore)
	if !ok || i.osv == nil || cve == nil {
		return
	}
	now := time.Now().UTC()
	if cve.AffectedCheckedAt != nil && now.Sub(*cve.AffectedCheckedAt) < AffectedRefreshInterval {
		return
	}
	pkgs, found, err := i.osv.FetchAffected(ctx, cve.ID)
	if err != nil && !found {
		slog.Warn("osv affected packages unavailable", "cve", cve.ID, "error", err)
		return
	}
	if err != nil {
		slog.Warn("osv affected packages partial", "cve", cve.ID, "error", err)
	}
	if !found {
		pkgs = []schema.AffectedPackage{}
	}
	if err := store.SetAffectedPackages(ctx, cve.ID, pkgs, now); err != nil {
		slog.Warn("store affected packages failed", "cve", cve.ID, "error", err)
		return
	}
	cve.AffectedPackages, cve.AffectedCheckedAt = pkgs, &now
}

// fetch tries sources in priority order: vulnx → NVD → OSV.dev.
//
// Rationale for the ordering:
//   - vulnx: richest merged payload (CVSS from multiple sources, EPSS, KEV,
//     PoC count, Nuclei template). Preferred whenever available.
//   - NVD 2.0: official NIST record; usually available within hours of
//     CVE assignment. Leaner than vulnx but more authoritative for base
//     CVSS and CPE data.
//   - OSV.dev: covers day-zero CVEs that NVD has not yet indexed, by
//     resolving the underlying GHSA advisory directly. Returns alias and
//     related advisory IDs which the patch-bypass enricher uses to detect
//     predecessor CVEs.
//
// Errors from one source do not abort the chain; we only return an error if
// all three sources fail with a non-nil error.
func (i *Ingester) fetch(ctx context.Context, cveID string) (*schema.CVE, string, error) {
	var errs []error

	if i.vulnx != nil {
		cve, err := i.vulnx.FetchCVE(ctx, cveID)
		if err == nil && cve != nil {
			return cve, "vulnx", nil
		}
		if err != nil {
			errs = append(errs, err)
			slog.Warn("vulnx fetch failed; trying nvd",
				"cve", cveID, "error", err)
		}
	}

	if i.nvd != nil {
		cve, err := i.nvd.FetchCVE(ctx, cveID)
		if err == nil && cve != nil {
			return cve, "nvd", nil
		}
		if err != nil {
			errs = append(errs, err)
			slog.Warn("nvd fetch failed; trying osv",
				"cve", cveID, "error", err)
		}
	}

	if i.osv != nil {
		cve, err := i.osv.FetchCVE(ctx, cveID)
		if err == nil && cve != nil {
			return cve, "osv", nil
		}
		if err != nil {
			errs = append(errs, err)
			slog.Warn("osv fetch failed; all sources exhausted",
				"cve", cveID, "error", err)
		}
	}

	if len(errs) > 0 {
		return nil, "", errors.Join(errs...)
	}
	return nil, "", nil
}
