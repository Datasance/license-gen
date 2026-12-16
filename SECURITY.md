# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Report it privately through [GitHub security advisories](https://github.com/Datasance/license-gen/security/advisories/new) for this repository.

Include a description, the affected version or commit, and steps to reproduce. We aim to acknowledge reports within 5 business days.

## Gates

`make quality` runs gosec and govulncheck with the other gates. CI blocks on them.
