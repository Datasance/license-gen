// Package npm collects SBOM components from an npm lockfile (lockfileVersion 2
// or 3) and the license files in node_modules.
package npm

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Datasance/license-gen/sbom"
)

// Set is one npm project directory.
type Set struct {
	// Dir is relative to the repository root. Empty means the root.
	Dir string `json:"dir"`
	// Name labels the components in the Where column. Default: "npm".
	Name string `json:"name,omitempty"`
}

type lockfile struct {
	LockfileVersion int                  `json:"lockfileVersion"`
	Packages        map[string]lockEntry `json:"packages"`
}

type lockEntry struct {
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Integrity   string          `json:"integrity"`
	License     json.RawMessage `json:"license"`
	Dev         bool            `json:"dev"`
	Optional    bool            `json:"optional"`
	DevOptional bool            `json:"devOptional"`
	Link        bool            `json:"link"`
	OS          json.RawMessage `json:"os"`
	CPU         json.RawMessage `json:"cpu"`
	Libc        json.RawMessage `json:"libc"`
}

// Collect returns one component per package version in each set's
// package-lock.json. Packages that only development installs need are
// optional; all others are required.
//
// License texts are read from node_modules, so run npm ci --ignore-scripts
// first. Optional packages and packages limited to an OS, CPU or libc use the
// lockfile license field only, so the output does not depend on the machine
// that generates it.
func Collect(repo string, sets []Set) ([]sbom.Component, error) {
	byRef := map[string]*sbom.Component{}
	var order []string
	for _, set := range sets {
		dir := filepath.Join(repo, set.Dir)
		label := set.Name
		if label == "" {
			label = "npm"
		}
		raw, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) // #nosec G304 -- paths are inside the repository the operator points the tool at
		if err != nil {
			return nil, err
		}
		var lf lockfile
		if err := json.Unmarshal(raw, &lf); err != nil {
			return nil, fmt.Errorf("%s/package-lock.json: %w", set.Dir, err)
		}
		if lf.LockfileVersion < 2 {
			return nil, fmt.Errorf("%s/package-lock.json: lockfileVersion %d is not supported; use npm 7 or later", set.Dir, lf.LockfileVersion)
		}
		// Lockfile order is not kept by the JSON decoder; sorted keys make the
		// merge of duplicate name@version entries the same on every run.
		keys := make([]string, 0, len(lf.Packages))
		for key := range lf.Packages {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			e := lf.Packages[key]
			if key == "" || e.Link || !strings.Contains(key, "node_modules/") {
				continue
			}
			c, err := component(dir, key, e)
			if err != nil {
				return nil, err
			}
			c.Closures = []string{label}
			if prev, ok := byRef[c.Ref]; ok {
				prev.Closures = sbom.UniqueStrings(append(prev.Closures, c.Closures...))
				if c.Scope == sbom.ScopeRequired {
					prev.Scope, prev.Relation = c.Scope, c.Relation
				}
				if len(prev.Hashes) == 0 {
					prev.Hashes = c.Hashes
				}
				if prev.LicenseText == "" && c.LicenseText != "" {
					prev.License, prev.LicenseText = c.License, c.LicenseText
				}
				continue
			}
			cp := c
			byRef[c.Ref] = &cp
			order = append(order, c.Ref)
		}
	}
	comps := make([]sbom.Component, 0, len(order))
	for _, ref := range order {
		comps = append(comps, *byRef[ref])
	}
	sbom.Sort(comps)
	return comps, nil
}

func component(dir, key string, e lockEntry) (sbom.Component, error) {
	name := e.Name
	if name == "" {
		name = key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
	}
	if e.Version == "" {
		return sbom.Component{}, fmt.Errorf("%s has no version in package-lock.json", key)
	}
	ref := PURL(name, e.Version)
	c := sbom.Component{
		Ref:      ref,
		Type:     "library",
		Name:     name,
		Version:  e.Version,
		PURL:     ref,
		Scope:    sbom.ScopeRequired,
		Relation: sbom.RelDepends,
	}
	if e.Dev || e.DevOptional {
		c.Scope = sbom.ScopeOptional
		c.Relation = sbom.RelTest
	}
	if h, ok := integrityHash(e.Integrity); ok {
		c.Hashes = []sbom.Hash{h}
	}
	declared := declaredLicense(e.License)
	// Optional and platform-specific packages are installed on some machines
	// only. Their texts are left out so every machine renders the same bytes.
	fieldOnly := e.Optional || e.DevOptional || len(e.OS) > 0 || len(e.CPU) > 0 || len(e.Libc) > 0
	text := ""
	if !fieldOnly {
		t, err := sbom.ReadLicenseText(filepath.Join(dir, filepath.FromSlash(key)))
		switch {
		case err == nil:
			text = t
		case os.IsNotExist(err):
			return sbom.Component{}, fmt.Errorf("%s is not installed; run npm ci --ignore-scripts first", key)
		default:
			return sbom.Component{}, err
		}
	}
	switch {
	case declared != "":
		c.License = declared
	case strings.TrimSpace(text) != "":
		c.License = sbom.DetectLicense(text)
	default:
		c.License = "NOASSERTION"
	}
	c.LicenseText = text
	return c, nil
}

// declaredLicense returns the lockfile license field when it is a valid SPDX
// expression. Old object and array forms are read too.
func declaredLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return sbom.CleanExpression(s)
	}
	var obj struct{ Type string }
	if json.Unmarshal(raw, &obj) == nil && obj.Type != "" {
		return sbom.CleanExpression(obj.Type)
	}
	var arr []struct{ Type string }
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		parts := make([]string, 0, len(arr))
		for _, a := range arr {
			id := sbom.CleanExpression(a.Type)
			if id == "" {
				return ""
			}
			parts = append(parts, id)
		}
		return strings.Join(sbom.UniqueStrings(parts), " OR ")
	}
	return ""
}

func integrityHash(sri string) (sbom.Hash, bool) {
	// An SRI string may hold several hashes; the first is used.
	first := strings.Fields(sri)
	if len(first) == 0 {
		return sbom.Hash{}, false
	}
	alg, b64, ok := strings.Cut(first[0], "-")
	if !ok {
		return sbom.Hash{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return sbom.Hash{}, false
	}
	names := map[string]string{"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}
	name, ok := names[alg]
	if !ok {
		return sbom.Hash{}, false
	}
	return sbom.Hash{Alg: name, Content: hex.EncodeToString(raw)}, true
}

// PURL is the package URL of an npm package version.
func PURL(name, version string) string {
	return "pkg:npm/" + strings.ReplaceAll(name, "@", "%40") + "@" + version
}
