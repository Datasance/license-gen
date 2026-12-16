# license-gen

A Go library and CLI that generate a repository's software bill of materials: `SBOM.md`, `LICENSE-3RD-PARTY.md`, `sbom.cdx.json` (CycloneDX 1.6) and `sbom.spdx.json` (SPDX 2.3). Module path: `github.com/Datasance/license-gen`.

## Layout

```
sbom/              component model, license detection, rendering, drift check
gomod/             Go collector: build list, closures, license texts
npm/               npm collector: package-lock.json and node_modules
config/            sbom.json schema and Build
cmd/license-gen/   the CLI
```

## Build and test

- Go version: the one in `go.mod`.
- `make test` for unit tests; `make quality` for the full gate (format, vet, golangci-lint, gosec, govulncheck, tests).

## Rules

- Branch from `develop`; pull requests target `develop`.
- No third-party dependencies. The module uses the standard library only, so every repository that runs it pulls in nothing else.
- Output must stay deterministic: sort everything, no timestamps, no machine-dependent input. A change that alters output for an unchanged tree is a breaking change for every caller's drift check: say so in the changelog.
- Exported names are used by callers that embed the library; keep them backward compatible within a major version.
- User-facing changes get a `CHANGELOG.md` entry under `[Unreleased]`.

## Security

Report vulnerabilities as described in `SECURITY.md`. Never commit tokens or credentials, including in test fixtures.
