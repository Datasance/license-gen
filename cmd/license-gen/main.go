// Command license-gen writes or checks a repository's SBOM documents:
// SBOM.md, LICENSE-3RD-PARTY.md, sbom.cdx.json and sbom.spdx.json.
//
//	license-gen -root . -config sbom.json          write the four files
//	license-gen -root . -config sbom.json -check   fail if they are stale
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Datasance/license-gen/config"
	"github.com/Datasance/license-gen/sbom"
)

func main() {
	root := flag.String("root", ".", "repository root")
	cfgPath := flag.String("config", "sbom.json", "config file, relative to the root")
	check := flag.Bool("check", false, "fail if the committed documents differ from a fresh render")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *version {
		t := sbom.DefaultTool()
		fmt.Println(t.Name, t.Version)
		return
	}
	repo, err := filepath.Abs(*root)
	if err != nil {
		fail(err)
	}
	cfg, err := config.Load(filepath.Join(repo, *cfgPath))
	if err != nil {
		fail(err)
	}
	doc, err := cfg.Build(repo)
	if err != nil {
		fail(err)
	}
	files, err := sbom.RootDocuments(doc)
	if err != nil {
		fail(err)
	}
	if *check {
		if err := sbom.CheckFiles(repo, files); err != nil {
			fail(err)
		}
		fmt.Println("sbom check passed")
		return
	}
	if err := sbom.WriteFiles(repo, files); err != nil {
		fail(err)
	}
	fmt.Println("wrote SBOM.md, LICENSE-3RD-PARTY.md, sbom.cdx.json, sbom.spdx.json")
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "license-gen: %v\n", err)
	os.Exit(1)
}
