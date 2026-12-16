package sbom

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// File names of the root documents.
const (
	FileMarkdown = "SBOM.md"
	FileNotices  = "LICENSE-3RD-PARTY.md"
	FileCDX      = "sbom.cdx.json"
	FileSPDX     = "sbom.spdx.json"
)

// RootFiles lists the root documents in check order.
var RootFiles = []string{FileMarkdown, FileNotices, FileCDX, FileSPDX}

// RootDocuments renders the four root documents. SBOM.md and the notices keep
// the full inventory; the JSON documents carry only Published components.
func RootDocuments(d Doc) (map[string][]byte, error) {
	pub := d
	pub.Components = Published(d.Components)
	cdx, err := RenderCDX(pub)
	if err != nil {
		return nil, err
	}
	spdx, err := RenderSPDX(pub)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		FileMarkdown: RenderMarkdown(d),
		FileNotices:  RenderNotices(d),
		FileCDX:      cdx,
		FileSPDX:     spdx,
	}, nil
}

// WriteFiles writes files into dir.
func WriteFiles(dir string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		err := os.WriteFile(filepath.Join(dir, name), files[name], 0o644) // #nosec G306 -- generated files are committed and must stay world-readable
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckFiles fails when a committed file in dir differs from files.
// The error names each stale file and its first differing line.
func CheckFiles(dir string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var mismatched []string
	for _, name := range names {
		have, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- paths are inside the repository the operator points the tool at
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !bytes.Equal(have, files[name]) {
			mismatched = append(mismatched, fmt.Sprintf("%s\n%s", name, firstDiff(have, files[name])))
		}
	}
	if len(mismatched) == 0 {
		return nil
	}
	return fmt.Errorf("generated SBOM documents are stale; run make sbom\n%s", strings.Join(mismatched, "\n"))
}

func firstDiff(have, want []byte) string {
	h := bytes.Split(have, []byte("\n"))
	w := bytes.Split(want, []byte("\n"))
	n := min(len(h), len(w))
	for i := 0; i < n; i++ {
		if !bytes.Equal(h[i], w[i]) {
			return fmt.Sprintf("line %d\n committed: %s\n generated: %s", i+1, trunc(h[i]), trunc(w[i]))
		}
	}
	return fmt.Sprintf("length committed %d generated %d", len(have), len(want))
}

func trunc(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

func sortSlice[T any](s []T, less func(a, b T) bool) {
	sort.SliceStable(s, func(i, j int) bool { return less(s[i], s[j]) })
}
