package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

type twoTenantStore struct{ ToolStore }

func (twoTenantStore) GetAsset(_ context.Context, id string) (*schema.Asset, error) {
	return &schema.Asset{ID: id, Hostname: "host-" + id}, nil
}

func (twoTenantStore) GetOpenFindings(context.Context, string, string) ([]*schema.Finding, error) {
	return []*schema.Finding{{AssetID: "asm-1"}, {AssetID: "asm-2"}}, nil
}

func TestAssetScopeHidesOtherTenants(t *testing.T) {
	cases := []struct {
		name    string
		allowed []string
		want    int
		seesTwo bool
	}{
		{"unlimited", nil, 2, true},
		{"own asset only", []string{"asm-1"}, 1, false},
		{"no assets", []string{}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithAssetScope(context.Background(), tc.allowed)

			out, err := (&getOpenFindingsTool{store: twoTenantStore{}}).Run(ctx, map[string]any{})
			if err != nil {
				t.Fatal(err)
			}
			var got struct{ Count int }
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatal(err)
			}
			if got.Count != tc.want {
				t.Errorf("findings: got %d, want %d", got.Count, tc.want)
			}

			out, err = (&getAssetTool{store: twoTenantStore{}}).Run(ctx, map[string]any{"asset_id": "asm-2"})
			if err != nil {
				t.Fatal(err)
			}
			if sees := strings.Contains(out, "host-asm-2"); sees != tc.seesTwo {
				t.Errorf("get_asset(asm-2) visible = %v, want %v", sees, tc.seesTwo)
			}

			if !tc.seesTwo {
				if _, err := (&runAnalysisTool{}).Run(ctx, map[string]any{
					"cve_id": "CVE-2024-0001", "asset_id": "asm-2",
				}); err == nil {
					t.Error("run_analysis accepted another tenant's asset")
				}
			}
		})
	}
}
