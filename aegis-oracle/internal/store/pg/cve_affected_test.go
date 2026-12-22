package pg

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

// Runs against a throwaway Postgres: ORACLE_TEST_PG_DSN=postgres://... go test ./internal/store/pg
// The schema is created from the migrations that own oracle.cves.
func TestAffectedPackagesRoundTrip(t *testing.T) {
	dsn := os.Getenv("ORACLE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ORACLE_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	s, err := New(ctx, Config{DSN: dsn, OracleSchema: "oracle_affected_test"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.pool.Close()
	for _, q := range []string{
		`DROP SCHEMA IF EXISTS oracle_affected_test CASCADE`,
		`CREATE SCHEMA oracle_affected_test`,
		`CREATE TABLE oracle_affected_test.cves (
			cve_id text PRIMARY KEY, published_at timestamptz NOT NULL DEFAULT now(),
			modified_at timestamptz NOT NULL DEFAULT now(), description text NOT NULL DEFAULT '',
			cwes text[] NOT NULL DEFAULT '{}', cpes jsonb NOT NULL DEFAULT '[]',
			cvss_vectors jsonb NOT NULL DEFAULT '[]', reference_urls text[] NOT NULL DEFAULT '{}',
			epss_score numeric(5,4), epss_percentile numeric(5,4), in_kev boolean NOT NULL DEFAULT false,
			kev_added_on date, nuclei_template text, poc_count int NOT NULL DEFAULT 0,
			primary_source text NOT NULL DEFAULT 'cve.org', updated_at timestamptz NOT NULL DEFAULT now())`,
		// migrations/0004_cve_affected_packages.sql
		`ALTER TABLE oracle_affected_test.cves ADD COLUMN IF NOT EXISTS affected_packages jsonb,
			ADD COLUMN IF NOT EXISTS affected_checked_at timestamptz`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	defer s.pool.Exec(ctx, `DROP SCHEMA oracle_affected_test CASCADE`)

	if err := s.UpsertCVE(ctx, &schema.CVE{ID: "CVE-2026-0001", Description: "x"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCVE(ctx, "CVE-2026-0001")
	if err != nil || got.AffectedPackages != nil || got.AffectedCheckedAt != nil {
		t.Fatalf("never asked OSV must read as nil: %+v err=%v", got, err)
	}

	at := time.Now().UTC().Truncate(time.Second)
	pkgs := []schema.AffectedPackage{{Source: "GHSA-a", Ecosystem: "PyPI", Name: "pillow", Unfixed: true}}
	if err := s.SetAffectedPackages(ctx, "CVE-2026-0001", pkgs, at); err != nil {
		t.Fatal(err)
	}
	// A later upsert from another source must not wipe the OSV data.
	if err := s.UpsertCVE(ctx, &schema.CVE{ID: "CVE-2026-0001", Description: "updated"}); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetCVE(ctx, "CVE-2026-0001")
	if err != nil || len(got.AffectedPackages) != 1 || !got.AffectedPackages[0].Unfixed ||
		got.AffectedCheckedAt == nil || !got.AffectedCheckedAt.Equal(at) || got.Description != "updated" {
		t.Fatalf("%+v err=%v", got, err)
	}

	if err := s.SetAffectedPackages(ctx, "CVE-2026-0001", nil, at); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetCVE(ctx, "CVE-2026-0001")
	if got.AffectedPackages == nil || len(got.AffectedPackages) != 0 {
		t.Fatalf("OSV asked, no packages: want empty, not nil: %#v", got.AffectedPackages)
	}
}
