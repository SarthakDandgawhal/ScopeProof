# Demo script and resume talking points

A 3-minute walkthrough for interviews, plus bullets and answers to likely questions.

## Before the demo

```bash
pip install -e .
scopeproof demo --scenario nemesiis --out examples/nemesiis
scopeproof serve --port 8765
```

Open `http://127.0.0.1:8765` and keep a terminal ready. The demo sends no network traffic; the proof stage is clearly labelled **SIMULATED**.

## The 3-minute walkthrough

1. **Problem (20s).** "A scanner that says 'IIS 10.0 → 12 CVEs' isn't actionable. Half of those CVEs are for different versions or different stacks. I built ScopeProof to answer a narrower question: which CVEs and exploit modules actually apply to this exact host, and can I prove it safely?"

2. **Pipeline (20s).** Point at the pipeline strip: Discover → Fingerprint → Correlate → Assess → Prove. "One host in, one report out. Every stage is visible in the report so the reasoning is auditable."

3. **Asset stack (40s).** Select the `nemesiis` scenario. Open `80/tcp` (Microsoft IIS 10.0). Point at the three CPE chips: service (`internet_information_services:10.0`, fingerprinted), OS (`windows_server_2025`, operator hint), stack (`.net_framework:4.8.1`, inferred). "This is why the top CVE is confirmed: the NVD configuration is satisfied by the inferred runtime stack, not just by 'IIS'."

4. **Applicability, not noise (40s).** Point at the CVE table: 12 matched, 11 confirmed, 1 potential, and a separate rejected list. "The one potential is OS-level only, so it's marked potential rather than confirmed. The rejected CVEs for IIS are still shown with reasons — the tool explains its exclusions."

5. **Module matching and priority (30s).** Point at the applicable module `exploit/windows/iis/iis_nemesiis` and the priority 100.0. "CVSS 9.8 alone would score 66.8. KEV, high EPSS, and an applicable module push it to 100. Priority is a transparent formula, not a black box."

6. **Proof, safely (30s).** Open the exploit panel. "Live proof needs an explicit CVE, runs the module's `check()` first, refuses unless the target says vulnerable, and only makes the target call back to a local canary. No shell, no persistence. For the demo this is simulated and labelled in the report."

7. **Second scenario (20s).** Switch to `linux_web`. "Apache 2.4.49 path traversal is confirmed with an applicable module. OpenSSH 8.2p1's musl CVE is correctly downgraded to potential and the module to review, because the target is Ubuntu, not musl."

8. **Close (10s).** "Python standard library only, bundled offline catalog of about 39k records, 67 tests, JSON/Markdown/HTML output, and a local GUI. Roadmap is Nmap XML import and authenticated inventory."

## Resume bullets

- Built **ScopeProof**, a zero-dependency Python reconnaissance and vulnerability-correlation tool that takes a single authorized host through port discovery, service fingerprinting, five-source CVE correlation (NVD, CISA KEV, FIRST EPSS, Metasploit, Exploit-DB), stack-aware applicability assessment, and check-gated proof of execution.
- Designed a **CPE 2.3 asset-stack engine** (service/OS/inferred-runtime roles with provenance) that evaluates full NVD configuration trees and produces explainable `confirmed`/`potential`/`not_applicable` verdicts instead of product-level CVE dumps.
- Implemented **exploit-module applicability scoring** across port/service filters, platform, product keywords, and `check()` support, plus a transparent priority formula combining CVSS, KEV, EPSS, and module applicability.
- Engineered a **safe proof-of-execution workflow**: authorization attestation, single-target validation, lab-only restriction, `check()` gate, and a benign canary callback as evidence — no reverse shells or post-exploitation.
- Shipped a **local web GUI and standalone HTML reports** rendered from the same JSON schema as the CLI, with two reproducible demo scenarios, 67 tests, and a bundled offline catalog of 3.5k Metasploit modules and 33k Exploit-DB entries.

## Likely questions

**"How do you avoid false positives?"**
Two layers. Fingerprinting records evidence and provenance for each CPE. Assessment only confirms a CVE when a version-specific NVD configuration is satisfied by a service or stack asset. OS-only matches become `potential`, and services without a product version get zero CVEs plus a note. Rejected CVEs are kept with reasons so a human can audit them.

**"Why not just use Nmap + Nuclei?"**
Different job. Nmap tells you what's listening; Nuclei sends active templates. ScopeProof focuses on correlation and applicability across NVD configuration trees and exploit-module metadata, then gates a proof on a module's own `check()`. It's designed to sit next to those tools — Nmap XML import is the next roadmap item.

**"Isn't the priority formula arbitrary?"**
It's a documented heuristic: `min(100, CVSS×6 + 8 + EPSS×10 + 14×KEV + 10×module)`. CVSS sets the baseline, KEV and EPSS add exploitation signal, and an applicable module adds reachability. Every input is shown in the report, so an analyst can recompute or override it.

**"How do you keep the proof stage safe?"**
Four gates: explicit CVE flag, lab/private target restriction, `check()` must report vulnerable, and the payload only issues an HTTP GET to a local canary. There's no shell payload, no persistence, and simulated mode is labelled in every format. The safety rules are documented in `SECURITY.md` as non-regressable.

**"What was the hardest part?"**
CPE configuration evaluation: NVD trees combine AND/OR nodes, `negate`, version ranges, and escaped characters, and version strings like `8.2p1` don't sort lexically. Getting that right, with tests, is what makes the applicability verdicts trustworthy.

**"What would you do with more time?"**
Nmap XML import, more fingerprint parsers, authenticated inventory for authoritative versions, and richer canary channels — all on the roadmap, none requiring a change to the core schema.

## Regenerating assets

```bash
scopeproof demo --scenario nemesiis --out examples/nemesiis
scopeproof demo --scenario linux_web --out examples/linux_web
```

Screenshots live in `docs/assets/`. The standalone reports are `examples/*/report.html`.
