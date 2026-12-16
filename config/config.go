// Package config reads sbom.json, the per-repository input of the license-gen CLI.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Datasance/license-gen/gomod"
	"github.com/Datasance/license-gen/npm"
	"github.com/Datasance/license-gen/sbom"
)

// Config is the content of sbom.json.
type Config struct {
	Subject Subject `json:"subject"`
	// Namespace is the SPDX documentNamespace prefix, ending in "/".
	Namespace string `json:"namespace"`
	// PropPrefix prefixes property names, for example "potctl:".
	PropPrefix string `json:"propPrefix,omitempty"`
	// Go lists the Go module directories and their build closures.
	Go []gomod.Set `json:"go,omitempty"`
	// GoSkip lists module paths to leave out, such as sibling modules of this repo.
	GoSkip []string `json:"goSkip,omitempty"`
	// NPM lists the npm project directories.
	NPM []npm.Set `json:"npm,omitempty"`
	// Components are added as written: toolchains, native code bundled in a
	// package, and other inputs no package manager reports.
	Components []Extra `json:"components,omitempty"`
	Text       Text    `json:"text,omitempty"`
}

// Subject describes the repository the SBOM is about.
type Subject struct {
	Name    string `json:"name"`
	PURL    string `json:"purl"`
	License string `json:"license"`
	Note    string `json:"note,omitempty"`
}

// Extra is one component written in the config.
type Extra struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	Type    string `json:"type,omitempty"`
	Scope   string `json:"scope,omitempty"`
	License string `json:"license"`
	// Notice is a file, relative to the repository root, with the license text.
	Notice   string   `json:"notice,omitempty"`
	Closures []string `json:"closures,omitempty"`
	Note     string   `json:"note,omitempty"`
	// ContainedBy is the bom-ref of the component this one is built into.
	ContainedBy string `json:"containedBy,omitempty"`
}

// Text is the prose around the generated tables. Every field is optional.
type Text struct {
	Intro        []string          `json:"intro,omitempty"`
	Scopes       map[string]string `json:"scopes,omitempty"`
	Sections     []sbom.Section    `json:"sections,omitempty"`
	NotClaimed   []string          `json:"notClaimed,omitempty"`
	NoticesIntro []string          `json:"noticesIntro,omitempty"`
}

// Load reads and validates a config file. Unknown fields are errors.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- paths are inside the repository the operator points the tool at
	if err != nil {
		return Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.validate()
}

func (c Config) validate() error {
	switch {
	case c.Subject.Name == "":
		return fmt.Errorf("subject.name is required")
	case c.Subject.PURL == "":
		return fmt.Errorf("subject.purl is required")
	case c.Namespace == "":
		return fmt.Errorf("namespace is required")
	case len(c.Go) == 0 && len(c.NPM) == 0:
		return fmt.Errorf("at least one go or npm set is required")
	}
	for _, s := range c.Go {
		if len(s.Required) == 0 {
			return fmt.Errorf("go set %q has no required closures", s.Dir)
		}
	}
	for _, e := range c.Components {
		if e.Name == "" || e.PURL == "" || e.License == "" {
			return fmt.Errorf("component %q needs name, purl and license", e.Name)
		}
		switch e.Scope {
		case "", sbom.ScopeRequired, sbom.ScopeOptional, sbom.ScopeExcluded:
		default:
			return fmt.Errorf("component %q: unknown scope %q", e.Name, e.Scope)
		}
	}
	return nil
}

// Build collects the inventory and returns the SBOM document.
func (c Config) Build(repo string) (sbom.Doc, error) {
	var comps []sbom.Component
	if len(c.Go) > 0 {
		got, err := gomod.Collect(repo, c.Go, gomod.Options{PropPrefix: c.PropPrefix, Skip: c.GoSkip})
		if err != nil {
			return sbom.Doc{}, err
		}
		comps = append(comps, got...)
	}
	if len(c.NPM) > 0 {
		got, err := npm.Collect(repo, c.NPM)
		if err != nil {
			return sbom.Doc{}, err
		}
		comps = append(comps, got...)
	}
	for _, e := range c.Components {
		comp, err := e.component(repo, c.PropPrefix)
		if err != nil {
			return sbom.Doc{}, err
		}
		comps = append(comps, comp)
	}
	seen := map[string]bool{}
	for _, comp := range comps {
		if seen[comp.Ref] {
			return sbom.Doc{}, fmt.Errorf("component %s appears twice", comp.Ref)
		}
		seen[comp.Ref] = true
	}
	sbom.Sort(comps)
	return sbom.Doc{
		Subject: sbom.Component{
			Ref:     c.Subject.PURL,
			Type:    "application",
			Name:    c.Subject.Name,
			Version: "NOASSERTION",
			PURL:    c.Subject.PURL,
			Scope:   sbom.ScopeRequired,
			License: c.Subject.License,
			Note:    c.Subject.Note,
		},
		Components: comps,
		Namespace:  c.Namespace,
		PropPrefix: c.PropPrefix,
		Text:       c.text(),
	}, nil
}

func (e Extra) component(repo, propPrefix string) (sbom.Component, error) {
	comp := sbom.Component{
		Ref:      e.PURL,
		Type:     e.Type,
		Name:     e.Name,
		Version:  e.Version,
		PURL:     e.PURL,
		Scope:    e.Scope,
		License:  e.License,
		Closures: e.Closures,
		Note:     e.Note,
		Relation: sbom.RelDepends,
	}
	if comp.Type == "" {
		comp.Type = "library"
	}
	if comp.Scope == "" {
		comp.Scope = sbom.ScopeRequired
	}
	switch comp.Scope {
	case sbom.ScopeOptional:
		comp.Relation = sbom.RelTest
	case sbom.ScopeExcluded:
		comp.Relation = sbom.RelExcluded
	}
	if e.ContainedBy != "" {
		comp.Relation = sbom.RelContains
		comp.ContainedBy = e.ContainedBy
		comp.Props = []sbom.Prop{sbom.P(propPrefix+"contained-by", e.ContainedBy)}
	}
	if e.Notice != "" {
		raw, err := os.ReadFile(filepath.Join(repo, e.Notice)) // #nosec G304 -- paths are inside the repository the operator points the tool at
		if err != nil {
			return sbom.Component{}, fmt.Errorf("component %s: %w", e.Name, err)
		}
		comp.LicenseText = sbom.NormalizeNewlines(string(raw))
	}
	return comp, nil
}

func (c Config) text() sbom.Text {
	t := sbom.Text{
		Intro:        c.Text.Intro,
		Scopes:       c.Text.Scopes,
		Sections:     c.Text.Sections,
		NotClaimed:   c.Text.NotClaimed,
		NoticesIntro: c.Text.NoticesIntro,
	}
	if len(t.Intro) == 0 {
		t.Intro = []string{
			"This file describes the **source tree**: which components this commit builds on, at which versions, under which licenses. It is not the SBOM of a built artifact. Container images carry their own SBOM attestation.",
			"`sbom.cdx.json` and `sbom.spdx.json` list required and optional components that have a version. They omit excluded components, which nothing here builds. Those stay in the inventory below.",
		}
	}
	if len(t.NotClaimed) == 0 {
		t.NotClaimed = []string{
			"No hash of a built artifact. That hash is on the release SBOM or the image attestation.",
			"No file-level analysis of package contents. SPDX `filesAnalyzed` is false.",
			"The subject version is `NOASSERTION` because this file describes the tree, not a release tag.",
			"Timestamps are the Unix epoch so a regeneration of an unchanged tree is byte-identical.",
		}
	}
	if len(t.NoticesIntro) == 0 {
		t.NoticesIntro = []string{"This file is the license text for components in `SBOM.md`."}
	}
	return t
}
