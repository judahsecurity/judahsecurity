package contextual

import (
	"testing"
	"time"

	"github.com/your-org/aegis-oracle/pkg/schema"
)

func codeAsset(cve, verdict string) *schema.Asset {
	return &schema.Asset{ID: "asset-1", Signals: schema.AssetSignals{CodeReachability: &schema.CodeReachability{
		CVEID: cve, Verdict: verdict, Package: "golang.org/x/text", Evidence: "cmd/api/lang.go:14",
		Source: "judah_code_reachability", ObservedAt: schema.FlexTime{Time: time.Now()},
	}}}
}

func analysisFor(cve string) *schema.IntrinsicAnalysis {
	return &schema.IntrinsicAnalysis{CVEID: cve, Preconditions: []schema.Precondition{{
		ID: "internet", VerificationSignal: "network.internet_facing", MatchKind: "equals", MatchValue: "true",
		Severity: schema.PreconditionBlocker,
	}}}
}

func TestCodeReachabilityBecomesAContributingCondition(t *testing.T) {
	for verdict, want := range map[string]schema.PreconditionStatus{
		schema.CodeCalled:        schema.PreconditionSatisfied,
		schema.CodeNotReachable:  schema.PreconditionUnsatisfied,
		schema.CodeNotApplicable: schema.PreconditionUnsatisfied,
		schema.CodeImported:      schema.PreconditionUnknown,
	} {
		got := Assess(analysisFor("CVE-2022-32149"), codeAsset("cve-2022-32149", verdict), time.Now())
		last := got.Preconditions[len(got.Preconditions)-1]
		if last.Precondition.ID != CodeReachabilityPreconditionID || last.Status != want {
			t.Fatalf("%s: got %s %s", verdict, last.Precondition.ID, last.Status)
		}
		if last.Precondition.Severity != schema.PreconditionContributing {
			t.Fatalf("%s: must never be a blocker", verdict)
		}
	}
}

func TestCodeReachabilityNeverBlocksADocumentedPath(t *testing.T) {
	got := Assess(analysisFor("CVE-2022-32149"), codeAsset("CVE-2022-32149", schema.CodeNotApplicable), time.Now())
	for _, p := range got.Paths {
		for _, id := range p.Path.PreconditionIDs {
			if id == CodeReachabilityPreconditionID {
				t.Fatalf("code condition joined path %s", p.Path.ID)
			}
		}
		if p.BlockingCondition == CodeReachabilityPreconditionID {
			t.Fatalf("path %s blocked by static analysis", p.Path.ID)
		}
	}
}

func TestCodeReachabilityForAnotherCVEIsIgnored(t *testing.T) {
	got := Assess(analysisFor("CVE-2022-32149"), codeAsset("CVE-2021-1", schema.CodeCalled), time.Now())
	if n := len(got.Preconditions); n != 1 {
		t.Fatalf("want only the intrinsic condition, got %d", n)
	}
}
