package gomod

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Datasance/license-gen/sbom"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCollect builds a module with local replace targets, so it needs no network.
func TestCollect(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"app/go.mod": `module example.com/app

go 1.22

require (
	example.com/dep v1.0.0
	example.com/tdep v1.0.0
	example.com/unused v1.0.0
)

replace (
	example.com/dep => ../dep
	example.com/tdep => ../tdep
	example.com/unused => ../unused
)
`,
		"app/main.go":      "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n",
		"app/main_test.go": "package main\n\nimport (\n\t\"testing\"\n\n\t_ \"example.com/tdep\"\n)\n\nfunc TestX(t *testing.T) {}\n",
		"dep/go.mod":       "module example.com/dep\n\ngo 1.22\n",
		"dep/dep.go":       "package dep\n",
		"dep/LICENSE":      "Permission is hereby granted, free of charge\n",
		"tdep/go.mod":      "module example.com/tdep\n\ngo 1.22\n",
		"tdep/tdep.go":     "package tdep\n",
		"tdep/LICENSE":     "ISC License\n",
		"unused/go.mod":    "module example.com/unused\n\ngo 1.22\n",
		"unused/unused.go": "package unused\n",
		"app/go.sum":       "",
	})
	sum := filepath.Join(root, "app", "go.sum")
	comps, err := Collect(root, []Set{{
		Dir:      "app",
		Required: []Closure{{Name: "linux", Env: []string{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"}, Pkgs: []string{"."}}},
		Tests:    []Closure{{Name: "test", Env: []string{"GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"}, Pkgs: []string{"./..."}, Test: true, AllowErrors: true}},
	}}, Options{PropPrefix: "app:"})
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]string{}
	for _, c := range comps {
		scopes[c.Name] = c.Scope
		if c.Name == "example.com/dep" && c.License != "MIT" {
			t.Errorf("dep license: %s", c.License)
		}
	}
	want := map[string]string{
		"example.com/dep":    sbom.ScopeRequired,
		"example.com/tdep":   sbom.ScopeOptional,
		"example.com/unused": sbom.ScopeExcluded,
	}
	for name, scope := range want {
		if scopes[name] != scope {
			t.Errorf("%s scope = %q, want %q", name, scopes[name], scope)
		}
	}
	if body, err := os.ReadFile(sum); err != nil || len(body) != 0 {
		t.Errorf("go.sum not restored: %q %v", body, err)
	}
}

func TestPURL(t *testing.T) {
	if got := PURL("example.com/m", "v1.0.0+incompatible"); got != "pkg:golang/example.com/m@v1.0.0%2Bincompatible" {
		t.Fatal(got)
	}
}
