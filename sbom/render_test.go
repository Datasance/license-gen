package sbom

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func testDoc() Doc {
	return Doc{
		Subject: Component{Ref: "pkg:golang/example.com/app", Type: "application", Name: "app", Version: "NOASSERTION", PURL: "pkg:golang/example.com/app", License: "EPL-2.0"},
		Components: []Component{
			{Ref: "pkg:golang/keep@v1.0.0", Type: "library", Name: "keep", Version: "v1.0.0", PURL: "pkg:golang/keep@v1.0.0", Scope: ScopeRequired, Relation: RelDepends, License: "MIT", LicenseText: "Permission is hereby granted, free of charge\n", Closures: []string{"linux"}},
			{Ref: "pkg:generic/inner@1", Type: "library", Name: "inner", Version: "1", PURL: "pkg:generic/inner@1", Scope: ScopeRequired, Relation: RelContains, License: "LicenseRef-Inner", LicenseText: "inner terms\n", Props: []Prop{P("x:contained-by", "pkg:golang/keep@v1.0.0")}},
			{Ref: "pkg:golang/testonly@v1.2.3", Type: "library", Name: "testonly", Version: "v1.2.3", PURL: "pkg:golang/testonly@v1.2.3", Scope: ScopeOptional, Relation: RelTest, License: "BSD-2-Clause"},
			{Ref: "pkg:golang/unused@v1.2.3", Type: "library", Name: "unused", Version: "v1.2.3", PURL: "pkg:golang/unused@v1.2.3", Scope: ScopeExcluded, Relation: RelExcluded, License: "MIT"},
			{Ref: "pkg:generic/noversion", Type: "library", Name: "noversion", PURL: "pkg:generic/noversion", Scope: ScopeRequired, License: "GPL-2.0-only"},
		},
		Tool:       Tool{Name: "license-gen", Version: "test"},
		Namespace:  "https://example.com/sbom/",
		PropPrefix: "x:",
	}
}

func TestRootDocumentsDeterministic(t *testing.T) {
	a, err := RootDocuments(testDoc())
	if err != nil {
		t.Fatal(err)
	}
	b, err := RootDocuments(testDoc())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range RootFiles {
		if string(a[name]) != string(b[name]) {
			t.Fatalf("%s differs between runs", name)
		}
	}
}

func TestPublishedOmitsExcludedAndVersionless(t *testing.T) {
	files, err := RootDocuments(testDoc())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileCDX, FileSPDX} {
		body := string(files[name])
		for _, hidden := range []string{"pkg:golang/unused@v1.2.3", "noversion"} {
			if strings.Contains(body, hidden) {
				t.Errorf("%s contains %q", name, hidden)
			}
		}
		for _, shown := range []string{"pkg:golang/keep@v1.0.0", "pkg:golang/testonly@v1.2.3"} {
			if !strings.Contains(body, shown) {
				t.Errorf("%s is missing %q", name, shown)
			}
		}
	}
	md := string(files[FileMarkdown])
	for _, shown := range []string{"unused", "noversion", "Required 3, optional 1, excluded 1."} {
		if !strings.Contains(md, shown) {
			t.Errorf("SBOM.md is missing %q", shown)
		}
	}
}

func TestCDXAndSPDXShape(t *testing.T) {
	d := testDoc()
	cdx, err := RenderCDX(d)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(cdx, &c); err != nil {
		t.Fatal(err)
	}
	if c.SpecVersion != "1.6" || !strings.HasPrefix(c.SerialNumber, "urn:uuid:") || strings.Contains(c.SerialNumber, "00000000-0000") {
		t.Fatalf("cdx header: %+v", c)
	}
	var contained bool
	for _, dep := range c.Dependencies {
		if dep.Ref == "pkg:golang/keep@v1.0.0" && len(dep.DependsOn) == 1 && dep.DependsOn[0] == "pkg:generic/inner@1" {
			contained = true
		}
	}
	if !contained {
		t.Fatalf("contained-by dependency missing: %+v", c.Dependencies)
	}
	spdx, err := RenderSPDX(d)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		SPDXVersion       string `json:"spdxVersion"`
		Name              string `json:"name"`
		DocumentNamespace string `json:"documentNamespace"`
		Extracted         []struct {
			LicenseID string `json:"licenseId"`
		} `json:"hasExtractedLicensingInfos"`
	}
	if err := json.Unmarshal(spdx, &s); err != nil {
		t.Fatal(err)
	}
	if s.SPDXVersion != "SPDX-2.3" || s.Name != "app" || !strings.HasPrefix(s.DocumentNamespace, "https://example.com/sbom/") {
		t.Fatalf("spdx header: %+v", s)
	}
	if len(s.Extracted) != 1 || s.Extracted[0].LicenseID != "LicenseRef-Inner" {
		t.Fatalf("extracted licenses: %+v", s.Extracted)
	}
}

func TestHashAlgorithmNames(t *testing.T) {
	cases := []struct{ alg, spdx string }{
		{"SHA-1", "SHA1"},
		{"SHA-256", "SHA256"},
		{"SHA-384", "SHA384"},
		{"SHA-512", "SHA512"},
		{"SHA3-256", "SHA3-256"},
	}
	for _, tc := range cases {
		d := Doc{
			Subject:    Component{Ref: "pkg:generic/app", Name: "app"},
			Components: []Component{{Ref: "pkg:generic/lib@1", Name: "lib", Version: "1", Scope: ScopeRequired, Hashes: []Hash{{Alg: tc.alg, Content: "00"}}}},
		}
		cdx, err := RenderCDX(d)
		if err != nil {
			t.Fatal(err)
		}
		if want := `"alg": "` + tc.alg + `"`; !strings.Contains(string(cdx), want) {
			t.Errorf("CycloneDX has no %s", want)
		}
		spdx, err := RenderSPDX(d)
		if err != nil {
			t.Fatal(err)
		}
		if want := `"algorithm": "` + tc.spdx + `"`; !strings.Contains(string(spdx), want) {
			t.Errorf("SPDX has no %s", want)
		}
	}
}

func TestSPDXLicenseTexts(t *testing.T) {
	spdx, err := RenderSPDX(Doc{
		Subject:    Component{Ref: "pkg:generic/app", Name: "app"},
		Components: []Component{{Ref: "pkg:generic/lib@1", Name: "lib", Version: "1", Scope: ScopeRequired, License: "LicenseRef-Lib", LicenseText: "Use it."}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Infos []struct{ LicenseID, ExtractedText string } `json:"hasExtractedLicensingInfos"`
	}
	if err := json.Unmarshal(spdx, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Infos) != 1 || s.Infos[0].LicenseID != "LicenseRef-Lib" || s.Infos[0].ExtractedText != "Use it." {
		t.Fatalf("license texts: %+v", s.Infos)
	}
}

func TestSPDXIDCollision(t *testing.T) {
	d := testDoc()
	d.Components = []Component{
		{Ref: "pkg:a/b@1", Name: "b", Version: "1"},
		{Ref: "pkg:a-b@1", Name: "b2", Version: "1"},
	}
	if _, err := RenderSPDX(d); err == nil {
		t.Fatal("expected an SPDX ID collision error")
	}
}

func TestCheckFiles(t *testing.T) {
	dir := t.TempDir()
	files, err := RootDocuments(testDoc())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFiles(dir, files); err != nil {
		t.Fatal(err)
	}
	if err := CheckFiles(dir, files); err != nil {
		t.Fatalf("fresh files: %v", err)
	}
	if err := os.WriteFile(dir+"/"+FileMarkdown, []byte("# stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = CheckFiles(dir, files)
	if err == nil || !strings.Contains(err.Error(), "run make sbom") || !strings.Contains(err.Error(), FileMarkdown) {
		t.Fatalf("stale check: %v", err)
	}
}

func TestDefaultsText(t *testing.T) {
	d := testDoc()
	md := string(RenderMarkdown(d))
	if !strings.Contains(md, "Generated by `license-gen`") || !strings.Contains(md, "| required | Shipped in a released artifact |") {
		t.Fatalf("default text missing:\n%s", md)
	}
}
