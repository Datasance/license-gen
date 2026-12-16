package npm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Datasance/license-gen/sbom"
)

const lock = `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left": {"version": "1.0.0", "integrity": "sha512-AAAA", "license": "MIT"},
    "node_modules/@scope/pkg": {"version": "2.0.0", "license": "(MIT OR Apache-2.0)"},
    "node_modules/devonly": {"version": "3.0.0", "dev": true, "license": "ISC"},
    "node_modules/native-darwin": {"version": "4.0.0", "optional": true, "os": ["darwin"], "license": "MIT"},
    "node_modules/nolicense": {"version": "5.0.0"},
    "node_modules/left/node_modules/@scope/pkg": {"version": "2.0.0", "integrity": "sha512-AAAA", "license": "(MIT OR Apache-2.0)"},
    "packages/linked": {"version": "0.0.1"},
    "node_modules/linked": {"resolved": "packages/linked", "link": true}
  }
}`

func writeFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"node_modules/left/LICENSE":                         "Permission is hereby granted, free of charge\n",
		"node_modules/@scope/pkg/LICENSE":                   "Apache License\nVersion 2.0\n",
		"node_modules/left/node_modules/@scope/pkg/LICENSE": "Apache License\nVersion 2.0\n",
		"node_modules/devonly/LICENSE":                      "ISC License\n",
		"node_modules/nolicense/README.md":                  "Permission is hereby granted, free of charge\n",
	}
	for p, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCollect(t *testing.T) {
	dir := writeFixture(t)
	comps, err := Collect(dir, []Set{{}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]sbom.Component{}
	for _, c := range comps {
		got[c.Ref] = c
	}
	if len(got) != 5 {
		t.Fatalf("components: %d %v", len(got), comps)
	}
	left := got["pkg:npm/left@1.0.0"]
	if left.Scope != sbom.ScopeRequired || left.License != "MIT" || left.LicenseText == "" || len(left.Hashes) != 1 || left.Hashes[0].Alg != "SHA-512" {
		t.Errorf("left: %+v", left)
	}
	scoped := got["pkg:npm/%40scope/pkg@2.0.0"]
	if scoped.License != "MIT OR Apache-2.0" || len(scoped.Hashes) != 1 {
		t.Errorf("scoped pkg merge: %+v", scoped)
	}
	if dev := got["pkg:npm/devonly@3.0.0"]; dev.Scope != sbom.ScopeOptional {
		t.Errorf("devonly scope: %s", dev.Scope)
	}
	native := got["pkg:npm/native-darwin@4.0.0"]
	if native.LicenseText != "" || native.License != "MIT" {
		t.Errorf("platform package must use the field only: %+v", native)
	}
	if nl := got["pkg:npm/nolicense@5.0.0"]; nl.License != "MIT" {
		t.Errorf("readme fallback: %+v", nl)
	}
	again, err := Collect(dir, []Set{{}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range comps {
		if comps[i].Ref != again[i].Ref || comps[i].LicenseText != again[i].LicenseText {
			t.Fatalf("not deterministic at %d", i)
		}
	}
}

func TestCollectNeedsInstall(t *testing.T) {
	dir := writeFixture(t)
	if err := os.RemoveAll(filepath.Join(dir, "node_modules", "left")); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(dir, []Set{{}}); err == nil {
		t.Fatal("expected an error for a package that is not installed")
	}
}

func TestOldLockfile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":1,"dependencies":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(dir, []Set{{}}); err == nil {
		t.Fatal("expected an error for lockfileVersion 1")
	}
}

func TestPURL(t *testing.T) {
	if got := PURL("@types/node", "24.0.0"); got != "pkg:npm/%40types/node@24.0.0" {
		t.Fatal(got)
	}
}
