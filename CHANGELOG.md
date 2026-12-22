# Changelog

All notable changes to ScopeProof are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- See `docs/ROADMAP.md`.

## [1.0.0] — 2026-12-22

First public release.

### Added
- **Five-stage pipeline** (`discover → fingerprint → correlate → assess → prove`) for a single authorized host.
- **Discovery**: TCP connect scan with presets (`top100`, `top1000`, `all`, `web`, `db`, `remote`, `common`) and custom port lists/ranges.
- **Fingerprinting**: HTTP/HTTPS, SSH, FTP, SMTP, MySQL, SMB2, and RDP probes with product/version extraction and evidence capture.
- **Asset-stack model**: CPEs tagged by role (`service`, `os`, `stack`) and provenance (`fingerprint`, `os_hint`, `inference`), including narrow .NET Framework inference for IIS 10.0 on Windows Server 2025/2022.
- **CPE 2.3 engine**: parsing (with escaped-colon handling), version comparison including alpha suffixes (`8.2p1`), version ranges, and full NVD configuration evaluation (`AND`/`OR`, `negate`).
- **Applicability assessment**: `confirmed` / `potential` / `not_applicable` verdicts with human-readable reasons; rejected CVEs retained for detected products with relevance ordering.
- **Exploit-module matching**: Metasploit metadata scored into `applicable` / `likely` / `review` / `unlikely` / `auxiliary` using port/service filters, platform, product keywords, and `check()` availability.
- **Priority scoring**: `min(100, CVSS×6 + 8 + EPSS×10 + 14×KEV + 10×module)` with critical/high/medium/low labels.
- **Multi-source intelligence**: NVD 2.0 API, CISA KEV, FIRST EPSS, Metasploit metadata, and Exploit-DB index; bundled offline catalog (1,038 CVEs, 1,861 KEV, 54 EPSS, 3,551 modules, 32,961 Exploit-DB entries).
- **Check-gated proof of execution**: explicit `--exploit --exploit-cve`, `check()`-must-pass gate, benign canary callback, lab-only target restriction; simulated proof mode for demos.
- **Reports**: structured JSON (`schema_version: "1.0"`), Markdown, and standalone interactive HTML.
- **CLI**: `demo`, `scan`, `serve`, `sources`.
- **Web GUI**: local single-page app with bundled demo scenarios, live discovery/correlation, CVE detail drawer, pipeline view, source provenance, and exploit panel.
- **Demo scenarios**: `nemesiis` (IIS 10.0 on Windows Server 2025 Datacenter) and `linux_web` (Apache 2.4.49 + OpenSSH 8.2p1 on Ubuntu 20.04), with checked-in example reports.
- **Tests**: 67 `unittest` cases covering CPE evaluation, matching, target validation, fingerprint parsers, proof gating, pipeline/reporting, and the GUI API.
- **Documentation**: README, architecture, roadmap, demo script, security policy, contributing guide, MIT license.
