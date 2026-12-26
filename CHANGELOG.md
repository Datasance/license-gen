# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed

- **License detection:** the Unlicense text is identified as `Unlicense` instead of a `LicenseRef-` hash. This changes the output for a tree that contains an Unlicense module or package, so its next `-check` fails until the files are regenerated.
- **SPDX checksums:** `sbom.spdx.json` names the algorithms as SPDX 2.3 requires, for example `SHA256` or `SHA512`. Before, it used the CycloneDX names, such as `SHA-256`, and strict SPDX tools rejected the file.
- **SPDX license texts:** the texts of licenses outside the SPDX list are under `hasExtractedLicensingInfos`, the name that SPDX 2.3 defines. Before, the name was `extractedLicensingInfos`, so SPDX tools did not find the texts and reported unknown license references.
- Both SPDX fixes change `sbom.spdx.json` for every tree, so the next `-check` fails until the files are regenerated.

## [1.0.0]

### Changed

- **Build:** Go 1.27.5, the minimum Go version for callers that import the library. golangci-lint v2.16.0, gosec v2.30.0 and govulncheck v1.11.0, because the earlier pins fail on Go 1.27 modules. Output is unchanged.

### Added

- **Library:** packages `sbom`, `gomod`, `npm` and `config` that collect a repository's components and render `SBOM.md`, `LICENSE-3RD-PARTY.md`, `sbom.cdx.json` (CycloneDX 1.6) and `sbom.spdx.json` (SPDX 2.3). Output is byte-identical for an unchanged tree.
- **CLI:** `license-gen -config sbom.json` writes the four documents; `-check` fails with the first differing line when they are stale.
- **Go:** scopes from build closures (`required`, `optional` for test-only, `excluded`), license texts from the module cache, `go.sum` restored after `go mod download`.
- **npm:** reads `package-lock.json` (lockfile version 2 or 3) and license files in `node_modules`. Development dependencies are `optional`. Optional and platform-specific packages use the lockfile license field only, so every machine renders the same bytes.
- **Config:** extra components with a license notice file, for toolchains and native code that no package manager reports.
