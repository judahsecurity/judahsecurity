package main

import (
	"bytes"
	"os"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/your-org/aegis-oracle/internal/modules/reasoners/priority/opes"
)

// TestShippedConfigOPESMatchesDefaults loads the config.yaml that the
// Dockerfile bakes into the image and checks that its opes: section
// decodes to exactly DefaultConfig(). It fails if a key stops matching a
// yaml tag (values would silently decode as 0 and WithDefaults would mask
// it) or if the file and DefaultConfig drift apart.
func TestShippedConfigOPESMatchesDefaults(t *testing.T) {
	cfg, err := loadConfig("config.yaml")
	if err != nil {
		t.Fatalf("loadConfig(config.yaml): %v", err)
	}
	if got, want := cfg.OPES, opes.DefaultConfig(); got != want {
		t.Fatalf("config.yaml opes section = %+v\nwant DefaultConfig() = %+v", got, want)
	}
}

// TestShippedConfigOPESHasNoUnknownKeys decodes the opes: section strictly,
// so a misspelled or untagged key is an error instead of a silent zero.
func TestShippedConfigOPESHasNoUnknownKeys(t *testing.T) {
	raw, err := os.ReadFile("config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]yaml.Node
	if err := yaml.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	node, ok := top["opes"]
	if !ok {
		t.Fatal("config.yaml has no opes: section")
	}
	section, err := yaml.Marshal(&node)
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(section))
	dec.KnownFields(true)
	var c opes.Config
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("strict decode of opes section: %v", err)
	}
}
