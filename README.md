# license-gen

license-gen writes a repository's software bill of materials and third-party notices, and checks in CI that they are up to date.

It writes four files at the repository root:

| File | Content |
| --- | --- |
| `SBOM.md` | The full inventory by scope, for people |
| `LICENSE-3RD-PARTY.md` | One section per distinct license text |
| `sbom.cdx.json` | CycloneDX 1.6, required and optional components with a version |
| `sbom.spdx.json` | SPDX 2.3, the same components |

The output is byte-identical for an unchanged tree, so a plain byte comparison can fail CI when a dependency changes and the files were not regenerated.

It reads Go modules and npm lockfiles. It has no dependencies outside the Go standard library.

## Use it in a repository

Add `sbom.json` at the repository root and two Make targets:

```make
LICENSEGEN_VERSION ?= v1.0.0
LICENSEGEN = go run github.com/Datasance/license-gen/cmd/license-gen@$(LICENSEGEN_VERSION)

sbom: ## Regenerate the SBOM documents
	$(LICENSEGEN) -config sbom.json

sbom-check: ## Fail if the committed SBOM documents are stale
	$(LICENSEGEN) -config sbom.json -check
```

For npm projects, run `npm ci --ignore-scripts` first: license texts are read from `node_modules`.

### `sbom.json` for a Go repository

```json
{
  "subject": {"name": "app", "purl": "pkg:golang/example.com/app", "license": "Apache-2.0"},
  "namespace": "https://github.com/example/app/sbom/",
  "propPrefix": "app:",
  "go": [{
    "dir": "",
    "required": [
      {"name": "linux", "env": ["GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"], "pkgs": ["./cmd/app"]}
    ],
    "tests": [
      {"name": "test", "env": ["GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0"], "pkgs": ["./..."], "test": true, "allowErrors": true}
    ]
  }]
}
```

A module that a `required` closure compiles is `required`. One that only a `tests` closure compiles is `optional`. Everything else in `go list -m all` is `excluded`: it stays in `SBOM.md` and is left out of the JSON files, so vulnerability scanners do not report modules that nothing builds.

### `sbom.json` for an npm repository

```json
{
  "subject": {"name": "web", "purl": "pkg:npm/web", "license": "MIT"},
  "namespace": "https://github.com/example/web/sbom/",
  "npm": [{"dir": ""}]
}
```

Development dependencies are `optional`; all others are `required`. Optional and platform-specific packages use the lockfile `license` field only, so the output does not depend on which packages a machine installed.

### Other fields

- `goSkip`: module paths to leave out, such as sibling modules of the same repository.
- `components`: entries no package manager reports, such as a toolchain or C code bundled in a package. Each has `name`, `version`, `purl`, `license`, and optionally `notice` (a license text file in the repository), `scope`, `closures`, `note` and `containedBy` (the bom-ref of the component it is built into).
- `text`: the prose of `SBOM.md` and `LICENSE-3RD-PARTY.md`: `intro`, `scopes`, `sections`, `notClaimed`, `noticesIntro`.

## Use it as a library

Repositories with inputs beyond Go and npm, such as pinned binaries or a staged image root, keep a small program of their own. It collects with `gomod.Collect` or `npm.Collect`, adds its own `sbom.Component` values, and renders with `sbom.RootDocuments`, `sbom.RenderCDX` and `sbom.RenderSPDX`.

## Development

`make quality` runs the full gate: format, vet, golangci-lint, gosec, govulncheck and the tests.

## License

[Eclipse Public License 2.0](LICENSE)
