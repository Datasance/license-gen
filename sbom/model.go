// Package sbom holds the component model and renders the four SBOM documents:
// SBOM.md, LICENSE-3RD-PARTY.md, sbom.cdx.json (CycloneDX 1.6) and
// sbom.spdx.json (SPDX 2.3). Output is deterministic: the same inventory
// always renders the same bytes.
package sbom

import "strings"

// Scopes.
const (
	ScopeRequired = "required"
	ScopeOptional = "optional"
	ScopeExcluded = "excluded"
)

// Relations to the subject.
const (
	RelDepends  = "depends"
	RelContains = "contains"
	RelTest     = "test"
	RelExcluded = "excluded"
)

// Component is one SBOM entry. Ref is the CycloneDX bom-ref and must be unique.
type Component struct {
	Ref         string
	Type        string
	Name        string
	Version     string
	PURL        string
	Scope       string
	License     string
	LicenseText string
	Closures    []string
	Hashes      []Hash
	Props       []Prop
	Note        string
	Relation    string
	ContainedBy string
}

// Hash is one checksum of a component.
type Hash struct {
	Alg     string
	Content string
}

// Prop is one CycloneDX property.
type Prop struct {
	Name  string
	Value string
}

// SPDXID is the SPDX element ID derived from Ref.
func (c Component) SPDXID() string {
	var b strings.Builder
	b.WriteString("SPDXRef-")
	for _, r := range c.Ref {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// P builds a Prop.
func P(name, value string) Prop {
	return Prop{Name: name, Value: value}
}

// PropValue returns the first value of the named property, or "".
func (c Component) PropValue(name string) string {
	for _, p := range c.Props {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}
