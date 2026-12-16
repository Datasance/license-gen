// Package gomod collects SBOM components from Go modules: the build list from
// go list -m, and the scope of each module from go list -deps over named
// build closures.
package gomod

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Datasance/license-gen/sbom"
)

// Module is one entry of the build list, after replace directives.
type Module struct {
	ImportPath string
	Path       string
	Version    string
	Dir        string
}

// Closure is one build: an environment and a package set. A module that a
// required closure compiles is required; one that only a test closure
// compiles is optional.
type Closure struct {
	Name string   `json:"name"`
	Env  []string `json:"env,omitempty"`
	Pkgs []string `json:"pkgs"`
	// Test adds test packages (go list -test).
	Test bool `json:"test,omitempty"`
	// AllowErrors passes -e, so package errors do not fail the listing.
	AllowErrors bool `json:"allowErrors,omitempty"`
}

// Set is one Go module directory and its closures.
type Set struct {
	// Dir is relative to the repository root. Empty means the root.
	Dir      string    `json:"dir"`
	Required []Closure `json:"required"`
	Tests    []Closure `json:"tests,omitempty"`
}

// Options control Collect.
type Options struct {
	// PropPrefix prefixes the import-path property, for example "edgelet:".
	PropPrefix string
	// Skip lists module paths left out of the inventory, such as the
	// repository's own modules when one requires another.
	Skip []string
}

// Collect returns one component per module in the build lists of sets.
// A module in several sets keeps its widest scope and all its closures.
// go.sum files are restored afterwards: go mod download records sums for
// modules no package imports.
func Collect(repo string, sets []Set, opts Options) (comps []sbom.Component, err error) {
	sums := snapshotSums(repo, sets)
	defer func() {
		if rerr := restoreSums(sums); rerr != nil && err == nil {
			err = rerr
		}
	}()
	skip := map[string]bool{}
	for _, p := range opts.Skip {
		skip[p] = true
	}
	byRef := map[string]*sbom.Component{}
	var order []string
	add := func(c sbom.Component) {
		if prev, ok := byRef[c.Ref]; ok {
			prev.Closures = sbom.UniqueStrings(append(prev.Closures, c.Closures...))
			if scopeRank(c.Scope) > scopeRank(prev.Scope) {
				prev.Scope = c.Scope
				prev.Relation = c.Relation
			}
			return
		}
		cp := c
		byRef[c.Ref] = &cp
		order = append(order, c.Ref)
	}
	for _, set := range sets {
		dir := filepath.Join(repo, set.Dir)
		if err := Download(dir); err != nil {
			return nil, err
		}
		mods, err := List(dir)
		if err != nil {
			return nil, err
		}
		required, err := closureModules(dir, set.Required)
		if err != nil {
			return nil, err
		}
		tested, err := closureModules(dir, set.Tests)
		if err != nil {
			return nil, err
		}
		for importPath, mod := range mods {
			if skip[importPath] || skip[mod.Path] {
				continue
			}
			comp, err := Component(mod, opts.PropPrefix)
			if err != nil {
				return nil, err
			}
			switch {
			case len(required[importPath]) > 0:
				comp.Scope = sbom.ScopeRequired
				comp.Relation = sbom.RelDepends
				comp.Closures = sbom.UniqueStrings(required[importPath])
			case len(tested[importPath]) > 0:
				comp.Scope = sbom.ScopeOptional
				comp.Relation = sbom.RelTest
				comp.Closures = sbom.UniqueStrings(tested[importPath])
			default:
				comp.Scope = sbom.ScopeExcluded
				comp.Relation = sbom.RelExcluded
			}
			add(comp)
		}
	}
	comps = make([]sbom.Component, 0, len(order))
	for _, ref := range order {
		comps = append(comps, *byRef[ref])
	}
	sbom.Sort(comps)
	return comps, nil
}

func closureModules(dir string, closures []Closure) (map[string][]string, error) {
	out := map[string][]string{}
	for _, c := range closures {
		paths, err := Packages(dir, c)
		if err != nil {
			return nil, err
		}
		for p := range paths {
			out[p] = append(out[p], c.Name)
		}
	}
	return out, nil
}

func scopeRank(scope string) int {
	switch scope {
	case sbom.ScopeRequired:
		return 3
	case sbom.ScopeOptional:
		return 2
	case sbom.ScopeExcluded:
		return 1
	}
	return 0
}

// Component builds the SBOM entry of one module, with its license text.
func Component(mod Module, propPrefix string) (sbom.Component, error) {
	text, err := sbom.ReadLicenseText(mod.Dir)
	if err != nil {
		return sbom.Component{}, fmt.Errorf("license files in %s: %w", mod.Path, err)
	}
	license := "NOASSERTION"
	if strings.TrimSpace(text) != "" {
		license = sbom.DetectLicense(text)
	}
	ref := PURL(mod.Path, mod.Version)
	c := sbom.Component{
		Ref:         ref,
		Type:        "library",
		Name:        mod.Path,
		Version:     mod.Version,
		PURL:        ref,
		License:     license,
		LicenseText: text,
	}
	if mod.ImportPath != mod.Path {
		c.Props = append(c.Props, sbom.P(propPrefix+"import-path", mod.ImportPath))
	}
	return c, nil
}

// PURL is the package URL of a Go module version.
func PURL(path, version string) string {
	return "pkg:golang/" + path + "@" + strings.ReplaceAll(version, "+", "%2B")
}

// Download runs go mod download all in dir.
func Download(dir string) error {
	cmd := exec.Command("go", "mod", "download", "all")
	cmd.Dir = dir
	cmd.Env = filteredEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go mod download in %s: %w\n%s", dir, err, stderr.String())
	}
	return nil
}

// List returns the build list of the module in dir, keyed by import path.
// The main module is left out.
func List(dir string) (map[string]Module, error) {
	raw, err := runGo(dir, nil, "list", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	out := map[string]Module{}
	for dec.More() {
		var row struct {
			Path    string
			Version string
			Dir     string
			Main    bool
			Replace *struct {
				Path    string
				Version string
				Dir     string
			}
		}
		if err := dec.Decode(&row); err != nil {
			return nil, err
		}
		if row.Main {
			continue
		}
		mod := Module{ImportPath: row.Path, Path: row.Path, Version: row.Version, Dir: row.Dir}
		if row.Replace != nil && row.Replace.Path != "" {
			// A directory replace has no version; the module keeps its own path.
			if row.Replace.Version != "" {
				mod.Path = row.Replace.Path
				mod.Version = row.Replace.Version
			}
			if row.Replace.Dir != "" {
				mod.Dir = row.Replace.Dir
			}
		}
		if mod.Dir == "" {
			return nil, fmt.Errorf("module %s has no downloaded dir", row.Path)
		}
		out[row.Path] = mod
	}
	return out, nil
}

// Packages returns the module paths that closure c compiles in dir.
func Packages(dir string, c Closure) (map[string]struct{}, error) {
	args := []string{"list"}
	if c.AllowErrors {
		args = append(args, "-e")
	}
	args = append(args, "-deps", "-f", "{{if .Module}}{{.Module.Path}}{{end}}")
	if c.Test {
		args = append(args, "-test")
	}
	args = append(args, c.Pkgs...)
	raw, err := runGo(dir, c.Env, args...)
	if err != nil {
		return nil, fmt.Errorf("closure %s: %w", c.Name, err)
	}
	out := map[string]struct{}{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out[line] = struct{}{}
		}
	}
	return out, nil
}

func runGo(dir string, extra []string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...) // #nosec G204 -- runs the go tool; arguments are package patterns from the repository config
	cmd.Dir = dir
	cmd.Env = append(filteredEnv(), "GOFLAGS=-mod=readonly")
	cmd.Env = append(cmd.Env, extra...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.Bytes(), nil
}

// filteredEnv drops variables that would change the closures.
func filteredEnv() []string {
	var out []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "GOFLAGS=") || strings.HasPrefix(e, "GOOS=") || strings.HasPrefix(e, "GOARCH=") || strings.HasPrefix(e, "CGO_ENABLED=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

func snapshotSums(repo string, sets []Set) map[string][]byte {
	out := map[string][]byte{}
	for _, s := range sets {
		p := filepath.Join(repo, s.Dir, "go.sum")
		body, err := os.ReadFile(p) // #nosec G304 -- paths are inside the repository the operator points the tool at
		if err == nil {
			out[p] = body
		}
	}
	return out
}

func restoreSums(before map[string][]byte) error {
	var err error
	for p, body := range before {
		werr := os.WriteFile(p, body, 0o644) // #nosec G306 -- go.sum is committed and must stay world-readable
		if werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

// Dir returns the module cache directory of path@version, downloading it if needed.
func Dir(repo, path, version string) (string, error) {
	raw, err := runGo(repo, nil, "mod", "download", "-json", path+"@"+version)
	if err != nil {
		return "", err
	}
	var row struct{ Dir string }
	if err := json.Unmarshal(raw, &row); err != nil {
		return "", err
	}
	if row.Dir == "" {
		return "", fmt.Errorf("module %s@%s has no downloaded dir", path, version)
	}
	return row.Dir, nil
}
