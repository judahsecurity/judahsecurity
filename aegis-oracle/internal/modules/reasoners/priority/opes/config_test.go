package opes

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConfigYAMLHonorsZeroCriticalityWeight(t *testing.T) {
	src := `
weights:
  X: 0.29
  P: 0.24
  R: 0.18
  E: 0.18
  C: 0
  T: 0.11
`
	var c Config
	if err := yaml.Unmarshal([]byte(src), &c); err != nil {
		t.Fatal(err)
	}
	got := c.WithDefaults()
	want := Weights{X: 0.29, P: 0.24, R: 0.18, E: 0.18, C: 0, T: 0.11}
	if got.Weights != want {
		t.Fatalf("weights = %+v, want %+v (C: 0 must not trigger defaults)", got.Weights, want)
	}
	// Sections left out of the YAML fall back to defaults.
	d := DefaultConfig()
	if got.Dampeners != d.Dampeners || got.Bucketing != d.Bucketing {
		t.Fatalf("unset sections not defaulted: %+v", got)
	}
}

func TestConfigYAMLBucketingAndDampenerKeys(t *testing.T) {
	src := `
dampeners:
  unknown_blocker_cap: 5.0
  kev_floor_threshold: 8.0
  kev_floor_score: 9.0
bucketing:
  P0: 9.0
  P1: 7.5
  P2: 5.5
  P3: 2.5
`
	var c Config
	if err := yaml.Unmarshal([]byte(src), &c); err != nil {
		t.Fatal(err)
	}
	if want := (Dampeners{UnknownBlockerCap: 5.0, KEVFloorThreshold: 8.0, KEVFloorScore: 9.0}); c.Dampeners != want {
		t.Fatalf("dampeners = %+v, want %+v", c.Dampeners, want)
	}
	if want := (Bucketing{Critical: 9.0, High: 7.5, Medium: 5.5, Low: 2.5}); c.Bucketing != want {
		t.Fatalf("bucketing = %+v, want %+v", c.Bucketing, want)
	}
	if c.WithDefaults().Weights != DefaultConfig().Weights {
		t.Fatal("omitted weights should fall back to defaults")
	}
}
