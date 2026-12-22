# ScopeProof

**Authorized single-host recon → multi-source CVE correlation → stack-aware applicability → check-gated proof of execution.**

ScopeProof is a self-contained reconnaissance and vulnerability-matching tool that takes **one host or IP address** and walks a complete, auditable five-step workflow: discover open ports, fingerprint each service, correlate it against five intelligence sources, decide which CVEs and exploit modules *actually apply* to the detected software stack, and (optionally) prove code execution with a benign canary callback.

It ships with **zero runtime dependencies** (Python 3.10+ standard library only), a bundled offline intelligence catalog (~2.4 MB compressed), three report formats (JSON, Markdown, standalone HTML), and a local web GUI for demos.

```text
  ┌────────────┐   ┌───────────────┐   ┌─────────────┐   ┌──────────────┐   ┌──────────────────┐
  │  DISCOVER  │ → │  FINGERPRINT  │ → │  CORRELATE  │ → │    ASSESS    │ → │      PROVE       │
  │ TCP ports  │   │ service + ver │   │ NVD · KEV   │   │ CPE stack +  │   │ check() gate +   │
  │            │   │ + OS hint     │   │ EPSS · MSF  │   │ module match │   │ canary callback  │
  │            │   │               │   │ Exploit-DB  │   │ confirmed?   │   │ (opt-in, lab)    │
  └────────────┘   └───────────────┘   └─────────────┘   └──────────────┘   └──────────────────┘
```

![ScopeProof GUI](docs/assets/gui.png)

## Why this exists

Most "scanner + CVE" tools stop at *"this product appears in these 40 CVEs"*. That is noise, not a finding. ScopeProof focuses on the step most tools skip: **applicability**.

- **Stack-aware, not product-aware.** Every service becomes an ordered asset stack — the fingerprinted `service` CPE, the `os` CPE (from an operator hint or banner), and narrowly inferred `stack` CPEs (e.g. .NET Framework 4.8.1 when IIS 10.0 runs on Windows Server 2025). CVEs are evaluated against that stack using full NVD 2.0 configuration trees (`AND`/`OR`, `negate`, version ranges).
- **Three honest verdicts.** Each CVE is `confirmed` (a version-specific NVD configuration is satisfied), `potential` (partial context match, e.g. OS-only or version-unknown), or `not_applicable` (rejected, with a reason). Rejected CVEs are still listed when they concern the detected product, so you can see *why* they were excluded.
- **Exploit modules are matched, not dumped.** Metasploit modules are scored on port/service filters, platform, product keywords, and `check()` support into `applicable` / `likely` / `review` / `unlikely` / `auxiliary`.
- **Proof, not exploitation.** Live proof requires an explicit CVE, runs the module's `check()` first, aborts unless the target reports vulnerable, and only demonstrates code execution by making the target issue a **benign HTTP callback** to a local canary listener. No reverse shells, no payload delivery, no persistence, no post-exploitation.

## Highlights

| Capability | Detail |
|---|---|
| Single-host workflow | 5 stages: discover → fingerprint → correlate → assess → prove |
| Fingerprinting | TCP connect scan; HTTP/TLS probes, SSH/FTP/SMTP banners, MySQL handshake, SMB2 negotiate, RDP X.224 negotiation |
| Intelligence sources | NVD 2.0 API, CISA KEV, FIRST EPSS, Metasploit `modules_metadata_base.json`, Exploit-DB `files_exploits.csv` |
| Offline catalog | 1,038 CVEs · 1,861 KEV entries · 54 EPSS scores · 3,551 Metasploit modules (3,237 CVEs) · 32,961 Exploit-DB entries (28,160 CVEs) |
| Prioritisation | `min(100, CVSS×6 + 8 + EPSS×10 + 14×KEV + 10×applicable_module)` |
| Reports | Structured JSON (`schema_version: "1.0"`), Markdown, standalone interactive HTML |
| GUI | Local single-page app (`scopeproof serve`): demo scenarios, live discovery/correlation, CVE drawer, pipeline view, exploit panel |
| Safety | `--authorized` attestation, strict single-target validation, lab-only live proof, check-gated canary proof |
| Footprint | Python ≥ 3.10, **no third-party runtime dependencies**, 67 unit/integration tests |

## Quickstart

```bash
# 1. Install (editable) — no runtime dependencies
pip install -e .

# 2. Run the flagship portfolio demo (no network, simulated proof clearly labelled)
scopeproof demo --scenario nemesiis --out examples/nemesiis

# 3. Launch the web GUI and open http://127.0.0.1:8765
scopeproof serve --port 8765
```

No install required — `python -m scopeproof` works from the repository root.

### Demo output

```text
ScopeProof v1.0.0 — SIMULATED report
Scan ID : demo-20261222T035328Z-a1a3c5
Target  : lab-win2025.corp.test (192.0.2.10)  OS hint: Windows Server 2025 Datacenter
Risk    : 100.0/100 (CRITICAL)
Open    : 4 ports | CVEs 12 (confirmed 11, potential 1)
Intel   : KEV 2 | modules matched 1 | applicable/likely 1
Proof   : 1/1 succeeded (simulated)
Top CVE : CVE-2026-142748  CVSS 9.8  priority 100.0/100  confirmed
  -    80/tcp  http       Microsoft IIS 10.0                     risk 100.0  CVEs 12
  -   445/tcp  smb        Microsoft SMB                          risk   0.0  CVEs 0
  -  3389/tcp  rdp        Microsoft RDP                          risk   0.0  CVEs 0
  -  5985/tcp  winrm      Microsoft HTTPAPI (http.sys) 2.0       risk   0.0  CVEs 0
```

Two bundled scenarios ship with the repo:

| Scenario | Target | What it demonstrates | Result |
|---|---|---|---|
| `nemesiis` | `lab-win2025.corp.test` (192.0.2.10), IIS 10.0 on Windows Server 2025 Datacenter | Stack inference (.NET 4.8.1), 1 applicable Metasploit module, simulated proof | 4 ports · 12 CVEs (11 confirmed, 1 potential) · 2 KEV · 1 module · proof 1/1 |
| `linux_web` | OpenSSH 8.2p1 + Apache 2.4.49 on Ubuntu 20.04 | Mixed results: Apache path-traversal RCE confirmed, OpenSSH musl bypass correctly downgraded to `potential`/`review` | 2 ports · 31 CVEs (30 confirmed, 1 potential) · 5 KEV · 3 modules matched · 1 applicable |

Rendered examples are checked in under [`examples/nemesiis/`](examples/nemesiis) and [`examples/linux_web/`](examples/linux_web) — open the `report.html` files directly in a browser.

### Live scan

```bash
# Authorized discovery + correlation against a lab host (offline catalog, no outbound requests)
scopeproof scan 127.0.0.1 --authorized --ports 8000,8080 --offline --os-hint "Ubuntu 20.04"

# With live NVD/KEV/EPSS enrichment (cached, rate-limited, degrades gracefully)
scopeproof scan 10.10.10.5 --authorized --ports top1000 --os-hint "Windows Server 2022 Standard"

# Opt-in, check-gated proof of execution (lab/private targets only unless overridden)
scopeproof scan 10.10.10.5 --authorized --exploit --exploit-cve CVE-2021-41773
```

Typical terminal summary for a live scan:

```text
ScopeProof v1.0.0 — LIVE report
Target  : 10.10.10.5 (lab-web-01)
Risk    : 100.0/100 (CRITICAL)
Open    : 2 ports | CVEs 31 (confirmed 30, potential 1)
Intel   : KEV 5 | modules matched 3 | applicable/likely 1
Proof   : not requested
```

## How it works

### 1. Discover
TCP connect scan over a preset (`top100`, `top1000`, `all`, `web`, `db`, `remote`, `common`) or an explicit list/range (`22,80,443,8000-8100`), with configurable timeout and concurrency.

### 2. Fingerprint
Each open port receives protocol-appropriate probes:

| Protocol | Probe | Extracted |
|---|---|---|
| HTTP/HTTPS | `GET /` (and TLS handshake) | `Server`, `X-Powered-By`, title, status → product + version |
| SSH | banner | `SSH-2.0-OpenSSH_8.2p1 Ubuntu-…` |
| FTP / SMTP | banner | product, version, banner |
| MySQL | handshake packet | server version |
| SMB | SMB2 negotiate | dialect / signing hints |
| RDP | X.224 connection request | RDP negotiation response |
| Any | operator `--os-hint` | OS CPE (with provenance `os_hint`) |

Fingerprinting emits an **asset stack** per service. Every CPE carries a role and provenance:

- `service` — directly fingerprinted (e.g. `cpe:2.3:a:microsoft:internet_information_services:10.0`)
- `os` — from `--os-hint` or an unambiguous banner (e.g. `cpe:2.3:o:microsoft:windows_server_2025`)
- `stack` — narrowly inferred runtime (e.g. `.net_framework:4.8.1` for IIS 10.0 on Server 2025/2022), always annotated as inference

### 3. Correlate
The detected CPEs and product keywords are matched against the bundled catalog and (optionally) live APIs:

| Source | Role | Live | Offline snapshot |
|---|---|---|---|
| NVD 2.0 | CVE definitions, CVSS, CPE configuration trees | Yes (cached, rate-limited) | Yes |
| CISA KEV | Known-exploited flag + due date | Yes | Yes |
| FIRST EPSS | Exploitation probability | Yes | Yes |
| Metasploit | Module metadata: name, rank, platform, ports, CVE refs | — | Yes |
| Exploit-DB | Public exploit references | — | Yes |

Offline lookups never touch the network. Live enrichment is best-effort: a failed source is recorded in `sources[].status` and the scan continues.

### 4. Assess
For each candidate CVE, the NVD configuration tree is evaluated against the service's asset stack:

- **`confirmed`** — at least one configuration is satisfied by version-specific CPE criteria belonging to the service or its inferred stack.
- **`potential`** — only partial context matches (e.g. OS-level CPE, or a version-range match on an asset whose version is unknown).
- **`not_applicable`** — configuration not satisfied; the record keeps a human-readable rejection reason.

Services without a `service`/`stack` CPE (e.g. bare SMB or RDP with no product version) are **not** force-matched; they are reported with zero CVEs and an explanatory note instead of inheriting OS-wide CVEs.

**Priority score**

```text
priority = min(100, CVSS × 6 + 8 + EPSS × 10 + 14 × KEV + 10 × has_applicable_or_likely_module)
label    = critical ≥ 80 · high ≥ 60 · medium ≥ 40 · low otherwise
```

A CVSS 9.8 CVE with no KEV, low EPSS, and no module scores 66.8; the same CVE on the KEV list with an applicable module and high EPSS reaches 100. The score is a triage aid, not a substitute for analyst judgement.

**Module applicability**

| Status | Meaning |
|---|---|
| `applicable` | Port/service filter matches, platform compatible, product keyword matches, and the module has a `check()` |
| `likely` | Strong match on port/platform/product without a reliable `check()` |
| `review` | Same product family or generic service match; needs manual review |
| `unlikely` | Weak or conflicting evidence |
| `auxiliary` | Auxiliary/scanner module (not an exploit) |

### 5. Prove (opt-in, check-gated)
Live proof is never automatic. It requires `--exploit --exploit-cve <ID>` on `scopeproof scan`, and:

1. The target must be loopback/private/lab (`--allow-public-exploit` is an explicit override for authorized public engagements).
2. `msfconsole` must be available.
3. A matching module with `check()` is selected for that CVE and service.
4. The module's `check()` must report **vulnerable**; otherwise the attempt stops with `blocked` and the reason.
5. The proof payload only makes the target issue a single HTTP `GET` to a local canary listener (`--canary-host`, `--canary-port`). Receiving the token-bearing callback is the evidence of code execution.
6. No reverse shell, persistence, credential access, or post-exploitation is performed.

Demo scenarios use an explicitly labelled **simulated proof** (`"simulated": true`, `mode: "simulated-proof"`); no packets are sent.

## Web GUI

```bash
scopeproof serve --port 8765            # opens http://127.0.0.1:8765
scopeproof serve --port 0 --no-browser  # pick a free port
```

- **Demo scenarios** — one click loads `nemesiis` or `linux_web` with the full interactive report.
- **Live scan** — enter one authorized host, port preset, optional OS hint, offline toggle. Live scans perform discovery + correlation only; proof stays CLI-only by design.
- **Report workspace** — risk hero, stat tiles, service cards, filterable CVE table, CVE detail drawer with NVD/KEV/EPSS/module evidence, pipeline strip, intelligence-source table, and an exploit-proof panel.
- **Standalone HTML reports** — `report.html` embeds the same CSS/JS and the report JSON, so a single file works offline in any browser.

![Exploit panel](docs/assets/exploit.png)

## CLI reference

| Command | Purpose |
|---|---|
| `scopeproof demo [--scenario nemesiis\|linux_web] [--no-exploit] [--out DIR] [--formats json,md,html] [--json]` | Bundled no-network demo |
| `scopeproof scan TARGET --authorized [options]` | Full workflow against one authorized host |
| `scopeproof serve [--host 127.0.0.1] [--port 8765] [--no-browser]` | Local web GUI |
| `scopeproof sources [--json]` | Bundled catalog statistics and provenance |

Key `scan` options: `--ports`, `--os-hint`, `--offline`, `--timeout`, `--workers`, `--exploit`, `--exploit-cve`, `--canary-host`, `--canary-port`, `--allow-public-exploit`, `--msfconsole`, `--out`, `--formats`, `--json`, `--quiet`.

## Report schema

Every run produces a single JSON document (`schema_version: "1.0"`):

```text
schema_version, tool, scan_id, generated_at, mode ("live" | "simulated")
legal_notice, authorization, target
host:
  hostname, ip, os_hint, platform
  services[]:
    port, protocol, service, product, version, banner, confidence, evidence[]
    cpes[]                 # role, cpe, source (fingerprint | os_hint | inference)
    cves[]                 # id, cvss, applicability, reason, priority_score, kev, epss,
                           # exploit_modules[], rejection, references[]
    exploit_modules[]      # fullname, name, rank, applicability, reasons[], check
    risk_score, risk_label
summary:                   # open_ports, cves_*, kev_count, exploit_modules, applicable_modules,
                           # proofs_*, risk_score, risk_label, top_cve
exploitation:              # requested, attempted, simulated, status, attempts[]
sources[]                  # name, status, detail
warnings[], audit[], pipeline[]
```

Markdown and HTML reports are rendered from the same document, so the three formats never disagree.

## Project layout

```text
scopeproof/
  cli.py           # demo | scan | serve | sources
  pipeline.py      # 5-stage orchestration + report assembly
  targets.py       # single-target validation, authorization gate, lab classification
  discovery.py     # TCP connect discovery
  fingerprint.py   # protocol probes, parsers, asset-stack construction
  cpe.py           # CPE 2.3 parsing, version comparison, NVD configuration evaluation
  catalog.py       # normalization, offline catalog, live NVD/KEV/EPSS enrichment
  matching.py      # CVE assessment, module applicability, priority scoring
  exploit.py       # proof target selection, msf resource generation, check gate, canary listener
  scenarios.py     # bundled demo fixtures
  reporting.py     # JSON / Markdown / standalone HTML
  gui/             # local server + single-page app
  data/            # seed CVEs, demo intel, offline_catalog.json.gz
scripts/build_catalog.py   # rebuilds the offline catalog from source snapshots
tests/             # 67 unittest cases
docs/              # architecture, roadmap, demo script, screenshots
examples/          # generated reports for both scenarios
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module boundaries, data flow, and extension points.

## Testing

```bash
python -m unittest discover -s tests -t .
```

67 tests cover CPE parsing and version comparison (including `8.2p1`-style suffixes and escaped colons), NVD configuration evaluation, matching/rejection logic, target validation and authorization, fingerprint parsers against local fixture servers, proof gating (check-failure and patched-target blocks), pipeline/report schema, and the GUI HTTP API.

## Safety and legal use

ScopeProof is for **authorized security testing only**.

- `scan` refuses to run without `--authorized`, and accepts exactly one hostname or IP — no URLs, CIDRs, or target lists.
- Live proof is restricted to loopback/private/lab ranges unless `--allow-public-exploit` is explicitly passed.
- Proof is check-gated and canary-only; it never opens a shell, installs persistence, or performs post-exploitation.
- You are responsible for having written permission to test the target. See [`SECURITY.md`](SECURITY.md) and the in-tool legal notice.

## Portfolio notes

- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — a 3-minute walkthrough, resume bullet points, and likely interview questions with answers.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design decisions and trade-offs.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — planned work (more protocols, authenticated scanning, Nmap XML import, richer proof modules).

## Contributing

Issues and pull requests are welcome. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md); good first contributions are new banner parsers, CPE edge cases, and additional offline catalog snapshots.

## License

MIT — see [`LICENSE`](LICENSE).

## Acknowledgements

Intelligence formats and data come from NVD (NIST), CISA KEV, FIRST EPSS, Rapid7 Metasploit, and Exploit-DB. ScopeProof is an independent project and is not affiliated with or endorsed by these organizations.
