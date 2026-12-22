# Roadmap

ScopeProof 1.0.0 delivers the complete single-host loop. The items below are ordered by impact for real use and for the portfolio story.

## Near term (1.1)

- **Nmap XML import** — `scopeproof import scan.xml` to assess an existing Nmap/Nessus export through the same correlation and reporting pipeline. This makes the tool useful alongside an analyst's existing workflow and is the single most requested kind of integration.
- **More fingerprint parsers** — Redis, MongoDB, TLS certificate subject/SAN, Docker API, SNMP `sysDescr`, Elasticsearch, and generic JSON error banners.
- **Richer proof modules** — support additional benign canary channels (DNS and TCP callbacks) and per-platform callback commands, still check-gated and no shell.
- **CVE detail in the GUI** — inline references, rejection reasons, and configuration tree view in the drawer.
- **Scan profiles** — saved combinations of ports, timeout, OS hint, and offline mode.

## Mid term

- **Authenticated discovery** — optional SSH/WinRM read-only inventory (installed package versions) to feed the asset stack with authoritative versions instead of banners.
- **Batch mode with explicit scope files** — a signed/confirmed scope file listing multiple hosts, keeping the single-host rule for ad-hoc runs while enabling engagements.
- **Findings diff** — compare two reports for the same host to show what changed after remediation.
- **SARIF / CSV export** — for ticketing and pipeline integration.
- **Catalog refresh command** — `scopeproof catalog update` to pull the latest NVD/KEV/EPSS snapshots without rebuilding from `_tmp`.

## Longer term

- **Plugin API for intelligence sources** — third-party feeds (vendor advisories, GitHub Security Advisories, OSV) loaded through a small interface.
- **Expanded NVD configuration coverage** — hardware-only configurations, `AND` trees with mixed criteria, and update/edition semantics.
- **Multi-analyst GUI** — optional read-only sharing of reports, still local-first.
- **Fuzzing and property tests** for CPE parsing and version comparison.

## Explicit non-goals

- **Post-exploitation, lateral movement, or persistence.** ScopeProof proves a finding and stops.
- **Unattended mass scanning.** The single-target, authorized design is intentional.
- **Bundling exploit code.** Only metadata and references are shipped; live proof uses an existing Metasploit installation under explicit operator control.

## How to contribute to the roadmap

Pick an item, open an issue describing your approach, and follow `CONTRIBUTING.md`. Nmap XML import and new fingerprint parsers are well-scoped starting points.
