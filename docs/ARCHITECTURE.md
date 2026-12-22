# Architecture

ScopeProof is a single Python package with no runtime dependencies. The design goal is a straight, inspectable data path: **network facts become an asset stack, the asset stack is evaluated against intelligence, and only a passing check can trigger a proof.**

## Data flow

```text
                       ┌──────────────────────────────────────────────┐
                       │              intelligence sources            │
                       │  NVD 2.0 · CISA KEV · FIRST EPSS · MSF · EDB │
                       └──────────────────────┬───────────────────────┘
                                              │ normalize
                                              ▼
  target ──► targets.py ──► discovery.py ──► fingerprint.py ──► cpe.py ◄──► catalog.py
 (validate,   (ports)      (service,          (asset stack:      (CPE 2.3,
  authorize)                banner,            role + source)     NVD config
                            evidence)                             evaluation)
                                                                      │
                                                                      ▼
                                                               matching.py
                                                    (CVE verdict, module status, priority)
                                                                      │
                                              ┌───────────────────────┼───────────────────────┐
                                              ▼                       ▼                       ▼
                                        reporting.py            exploit.py               gui/server.py
                                   (JSON → MD → HTML)     (check gate + canary)     (demo + live scan)
```

Orchestration lives in `pipeline.py`; every other module is a pure-ish unit that can be tested without sockets.

## Module responsibilities

| Module | Responsibility | Key design choices |
|---|---|---|
| `targets.py` | Parse and validate a single target; enforce `--authorized`; classify loopback/private/lab | Rejects URLs, CIDRs, ranges, and lists before any socket is opened. Scope classification is shared by CLI and proof gate. |
| `discovery.py` | TCP connect scan | Thread pool with bounded workers; deterministic sorted results. |
| `fingerprint.py` | Protocol probes → `Service` record + asset stack | Probes are short, read-only, and bounded by timeout. Each parser is a separate function so fixtures can test it directly. |
| `cpe.py` | CPE 2.3 parsing, version comparison, NVD configuration evaluation | Handles escaped colons, `ANY`/`NA`, alpha suffixes (`8.2p1`), `versionStart*`/`versionEnd*` ranges, `AND`/`OR` nodes, and `negate`. Returns both the verdict and the exact matching configuration/criteria for the report. |
| `catalog.py` | Normalize each source into one `IntelCatalog`; offline loading; live enrichment | One normalized shape (`cves`, `kev`, `epss`, `modules`, `exploitdb`) regardless of source. Live fetches are cached under the user cache dir, rate-limited, and never fatal. |
| `matching.py` | CVE assessment per service, module applicability, priority score, summary | Separates *service-scope* CVEs (need a `service`/`stack` CPE) from context-only matches. Rejected CVEs are kept for detected products and ranked by relevance so exclusions are explainable. |
| `exploit.py` | Proof target selection, msf resource generation, `check()` parsing, canary listener, live/simulated proof | The gate is a pure function of (CVE, service, module, check output), which makes it unit-testable without Metasploit. |
| `scenarios.py` | Bundled demo fixtures | Same report shape as live scans; `mode: "simulated"` and `"simulated": true` on every proof. |
| `pipeline.py` | Stage orchestration, report assembly, audit log, pipeline strip | `_base_report` defines the stable top-level schema. |
| `reporting.py` | Render Markdown and standalone HTML from the JSON report | HTML inlines CSS/JS and embeds `window.__SCOPEPROOF_REPORT__`; no server needed. |
| `gui/server.py` | `ThreadingHTTPServer` app | Serves the SPA, `/api/scenarios`, `/api/demo`, `/api/scan`, `/api/sources`, `/api/health`. Live scans are discovery + correlation only. |
| `cli.py` | Argument parsing and terminal summary | Thin wrapper over `pipeline.py`; no business logic. |

## The asset-stack model

The core idea is that a service is not a single CPE. For `80/tcp` on the flagship demo, the stack is:

```text
role      source        cpe
service   fingerprint   cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*
os        os_hint       cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*
stack     inference     cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*
```

Assessment rules:

1. A CVE can be `confirmed` only if the satisfied configuration contains **version-specific** criteria matched by a `service` or `stack` asset. This prevents an OS-only match from confirming an application CVE.
2. An `os`-role match alone yields `potential` when it is the only evidence, and OS-only CVEs are not attributed to unrelated services.
3. A service with no `service`/`stack` CPE (bare SMB, RDP, WinRM without a product version) is reported with zero CVEs and an explanatory note. The tool says "I don't know" instead of guessing.
4. Inferred assets are always tagged `inference` and surface a note on the service so the analyst can see what was assumed.

The Windows Server 2025 → .NET Framework 4.8.1 inference is deliberately narrow (IIS 10.0 on Server 2025/2022 only). It exists to demonstrate stack reasoning; it is not a general rule engine.

## Module applicability

A Metasploit module is scored against a service on independent signals:

- **Port/service**: `rport`, `autofilter_ports`, `autofilter_services`.
- **Platform**: module platform vs. service platform (`windows`, `linux`, `unix`, `multi`).
- **Product**: module name/description/path keywords vs. detected product and CVE description.
- **Verification**: whether the module exposes a `check()` method.

Statuses (`applicable`, `likely`, `review`, `unlikely`, `auxiliary`) are ordered by evidence strength, and each carries a list of reasons. A module is never marked `applicable` on a port match alone.

## Proof gate

Live proof is a state machine with explicit stop conditions:

```text
requested (--exploit --exploit-cve)
   │
   ├─ target not lab/private and no --allow-public-exploit ──► blocked
   ├─ no matching module with check() for this CVE/service ──► blocked
   ├─ msfconsole missing ────────────────────────────────────► blocked
   ├─ check() says not vulnerable / unknown ─────────────────► blocked
   └─ check() says vulnerable ──► run canary-only proof ──► succeeded | failed
```

The proof resource runs the module with a payload that issues one HTTP GET to the local `CanaryListener`. Success requires the listener to receive the token. Every attempt records the check output excerpt, command, exit code, and status in `exploitation.attempts[]`.

## Offline catalog

`scripts/build_catalog.py` converts raw snapshots into `scopeproof/data/offline_catalog.json.gz`:

| Source | Normalized fields |
|---|---|
| NVD 2.0 | id, description, CVSS, configurations (CPE match criteria), references |
| CISA KEV | CVE id, date added, due date, ransomware flag |
| FIRST EPSS | CVE id, score, percentile |
| Metasploit | fullname, name, type, rank, platform, arch, ports, service filters, CVE refs, check support |
| Exploit-DB | id, CVE refs, platform, type, title |

Only metadata is stored; no exploit code is bundled. The catalog is loaded once per process and merged with the seed set at runtime.

## GUI architecture

- `ThreadingHTTPServer` from the standard library, bound to `127.0.0.1` by default.
- `index.html` is a shell; `app.js` renders from the report JSON; `styles.css` holds the design system.
- Demo endpoints return the same JSON schema as `scopeproof scan`, so the GUI, Markdown, and HTML report all exercise one renderer.
- The report drawer, filters, and exploit panel are pure DOM functions over the report object; there is no client-side framework or build step.

## Extension points

| To add… | Touch |
|---|---|
| A protocol probe/parser | `fingerprint.py` (add probe + parser + CPE mapping) and a fixture test |
| A CPE/version rule | `cpe.py` with tests in `test_cpe.py` |
| An intelligence source | `catalog.py` (normalizer + loader/enricher) and `sources` reporting |
| A demo scenario | `scenarios.py` + `scopeproof/data/demo/<name>_intel.json` |
| A report field | `pipeline.py` (`_base_report`), `matching.py`, `reporting.py`, GUI renderer, schema tests |

## Known limitations

- Fingerprinting is banner-based, not active version probing; heavily customized servers may be misidentified or left versionless.
- The offline catalog is a curated slice (IIS, Apache, OpenSSH, Samba, .NET Framework, and seed CVEs), not the full NVD. Live mode queries NVD for detected CPEs.
- NVD configuration evaluation supports the common CPE-match structures but is not a complete implementation of every NVD edge case (e.g. hardware-only configurations).
- Live proof depends on Metasploit being installed and on the module's `check()` being reliable; it is intentionally limited to lab targets by default.
- Discovery is TCP connect only (no SYN/half-open scanning), by design to avoid raw-socket privileges.
