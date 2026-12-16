package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Datasance/license-gen/npm"
	"github.com/Datasance/license-gen/sbom"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sbom.json")
	writeFile(t, p, `{"subject":{"name":"a","purl":"pkg:npm/a"},"namespace":"https://x/","npm":[{}],"extra":1}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Fatalf("unknown field: %v", err)
	}
}

func TestLoadValidates(t *testing.T) {
	cases := map[string]string{
		"no name":      `{"subject":{"purl":"pkg:npm/a"},"namespace":"https://x/","npm":[{}]}`,
		"no namespace": `{"subject":{"name":"a","purl":"pkg:npm/a"},"npm":[{}]}`,
		"no sets":      `{"subject":{"name":"a","purl":"pkg:npm/a"},"namespace":"https://x/"}`,
		"no closures":  `{"subject":{"name":"a","purl":"pkg:golang/a"},"namespace":"https://x/","go":[{"dir":""}]}`,
		"bad scope":    `{"subject":{"name":"a","purl":"pkg:npm/a"},"namespace":"https://x/","npm":[{}],"components":[{"name":"c","purl":"pkg:generic/c@1","license":"MIT","scope":"maybe"}]}`,
	}
	for name, body := range cases {
		p := filepath.Join(t.TempDir(), "sbom.json")
		writeFile(t, p, body)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBuildWithExtraComponent(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "package-lock.json"), `{"lockfileVersion":3,"packages":{"":{"name":"a"},"node_modules/sqlite3":{"version":"6.0.1","license":"BSD-3-Clause"}}}`)
	writeFile(t, filepath.Join(repo, "node_modules/sqlite3/LICENSE"), "Redistribution and use in source and binary forms\nNeither the name\n")
	writeFile(t, filepath.Join(repo, "notices/sqlite.txt"), "SQLite Is Public Domain\r\n")
	writeFile(t, filepath.Join(repo, "sbom.json"), `{
  "subject": {"name": "a", "purl": "pkg:npm/a", "license": "EPL-2.0"},
  "namespace": "https://example.com/a/sbom/",
  "propPrefix": "a:",
  "npm": [{"dir": ""}],
  "components": [{
    "name": "SQLite", "version": "3.50.0", "purl": "pkg:generic/sqlite@3.50.0",
    "license": "LicenseRef-SQLite-PublicDomain", "notice": "notices/sqlite.txt",
    "containedBy": "pkg:npm/sqlite3@6.0.1"
  }]
}`)
	cfg, err := Load(filepath.Join(repo, "sbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := cfg.Build(repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("components: %+v", doc.Components)
	}
	var sqlite sbom.Component
	for _, c := range doc.Components {
		if c.Name == "SQLite" {
			sqlite = c
		}
	}
	if sqlite.PropValue("a:contained-by") != "pkg:npm/sqlite3@6.0.1" || sqlite.LicenseText != "SQLite Is Public Domain\n" || sqlite.Relation != sbom.RelContains {
		t.Fatalf("sqlite: %+v", sqlite)
	}
	files, err := sbom.RootDocuments(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(files[sbom.FileCDX]), `"pkg:generic/sqlite@3.50.0"`) {
		t.Fatal("extra component missing from CycloneDX")
	}
}

func TestBuildRejectsDuplicates(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "package-lock.json"), `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","license":"MIT","optional":true}}}`)
	cfg := Config{
		Subject:    Subject{Name: "a", PURL: "pkg:npm/a"},
		Namespace:  "https://example.com/",
		NPM:        []npm.Set{{}},
		Components: []Extra{{Name: "x", Version: "1.0.0", PURL: "pkg:npm/x@1.0.0", License: "MIT"}},
	}
	if _, err := cfg.Build(repo); err == nil {
		t.Fatal("expected a duplicate component error")
	}
}
