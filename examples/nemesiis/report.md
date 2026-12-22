# ScopeProof Report — lab-win2025.corp.test

> **Mode: SIMULATED** — This is a simulated portfolio fixture. No packets were sent and no host was accessed.

- **Scan ID:** `demo-20261222T035222Z-f3eecd`
- **Generated:** 2026-12-22T03:52:22Z
- **Target:** `192.0.2.10` (lab-win2025.corp.test)
- **OS hint:** Windows Server 2025 Datacenter
- **Risk:** **100.0/100 (CRITICAL)**
- **Tool:** ScopeProof v1.0.0

## Executive summary

- **4** open ports; **4** fingerprinted services.
- **12** CVEs matched: **11** confirmed by version-specific NVD CPE criteria, **1** potential/partial.
- **2** match CISA KEV; **1** applicable/likely Metasploit exploit modules.
- **Proof of execution:** 1/1 succeeded (SIMULATED).
- **Top finding:** `CVE-2026-142748` — CVSS 9.8, priority 100.0/100, KEV, confirmed.

## Pipeline

| Step | What happened | Detail |
|---|---|---|
| Port discovery | discover | 100 ports tested |
| Service fingerprinting | fingerprint | 4 open services |
| Multi-source correlation | correlate | 17 CVEs evaluated |
| Applicability assessment | assess | Stack-aware NVD CPE + module matching |
| Proof of execution | prove | Simulated check + canary (no packets sent) |

## Services and findings

### `80/tcp` — http — Microsoft IIS 10.0

- **Confidence:** high (http); **platform:** windows; **risk:** 100.0 (critical)
- **Banner:** `Microsoft-IIS/10.0`
- **Evidence:** `HTTP 200 OK`; `Server: Microsoft-IIS/10.0`; `X-Powered-By: ASP.NET`; `Title: IIS Windows Server`
- **Asset CPE stack:** `cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*` (service, fingerprint), `cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*` (os, os_hint), `cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*` (stack, inference)
- **Matching note:** Runtime stack CPE (cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*) is inferred from the OS hint, not directly fingerprinted.

| CVE | CVSS | Applicability | Priority | KEV | EPSS | Applicable module |
|---|---:|---|---:|---|---:|---|
| [CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) | 9.8 CRITICAL | confirmed | 100.0 | Yes (2026-12-09) | 99.8% | `exploit/windows/iis/iis_nemesiis` (applicable) |
| [CVE-2024-29059](https://nvd.nist.gov/vuln/detail/CVE-2024-29059) | 7.5 HIGH | potential | 76.9 | Yes (2025-02-04) | 98.6% | — |
| [CVE-2026-85363](https://nvd.nist.gov/vuln/detail/CVE-2026-85363) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.8% | — |
| [CVE-2026-47304](https://nvd.nist.gov/vuln/detail/CVE-2026-47304) | 9.8 CRITICAL | confirmed | 66.8 | — | 0.3% | — |
| [CVE-2026-96224](https://nvd.nist.gov/vuln/detail/CVE-2026-96224) | 8.8 HIGH | confirmed | 60.9 | — | 0.7% | — |
| [CVE-2026-84008](https://nvd.nist.gov/vuln/detail/CVE-2026-84008) | 7.5 HIGH | confirmed | 53.1 | — | 1.0% | — |
| [CVE-2026-96958](https://nvd.nist.gov/vuln/detail/CVE-2026-96958) | 7.5 HIGH | confirmed | 53.1 | — | 1.2% | — |
| [CVE-2026-96959](https://nvd.nist.gov/vuln/detail/CVE-2026-96959) | 7.5 HIGH | confirmed | 53.1 | — | 1.0% | — |
| [CVE-2026-96960](https://nvd.nist.gov/vuln/detail/CVE-2026-96960) | 7.5 HIGH | confirmed | 53.1 | — | 1.2% | — |
| [CVE-2026-97788](https://nvd.nist.gov/vuln/detail/CVE-2026-97788) | 7.5 HIGH | confirmed | 53.1 | — | 0.9% | — |
| [CVE-2026-97801](https://nvd.nist.gov/vuln/detail/CVE-2026-97801) | 7.5 HIGH | confirmed | 53.1 | — | 0.7% | — |
| [CVE-2026-96222](https://nvd.nist.gov/vuln/detail/CVE-2026-96222) | 7.4 HIGH | confirmed | 52.5 | — | 0.6% | — |

#### Assessment detail

**CVE-2026-142748 — 100.0/100 (critical)**

- Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.
- **Why applicable:** Confirmed: NVD configuration 4 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** CISA KEV: known exploited in the wild; Metasploit exploit module applicable/likely; Confirmed by NVD CPE configuration; EPSS 99.8% (100.0th percentile)
- **Module `exploit/windows/iis/iis_nemesiis`** — exploit/applicable (rank Excellent, port_match=True, platform_match=match, product_match=match, check=True). Port 80 matches module port/service filter; Platform matches (windows); Module title/path references the detected product; Module implements a safe check() routine

**CVE-2024-29059 — 76.9/100 (high)**

- .NET Framework Information Disclosure Vulnerability
- **Why applicable:** Partial match: the vulnerable component matches, but a required platform/context CPE (for example OS or runtime) was not confirmed.
- **Risk factors:** CISA KEV: known exploited in the wild; EPSS 98.6% (99.9th percentile)

**CVE-2026-85363 — 66.9/100 (high)**

- Integer overflow or wraparound in .NET Framework allows an unauthorized attacker to elevate privileges over a network.
- **Why applicable:** Confirmed: NVD configuration 6 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.8% (59.7th percentile)

**CVE-2026-47304 — 66.8/100 (high)**

- Improper verification of cryptographic signature in .NET allows an unauthorized attacker to bypass a security feature over a network.
- **Why applicable:** Confirmed: NVD configuration 3 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.3% (19.6th percentile)

**CVE-2026-96224 — 60.9/100 (high)**

- Out-of-bounds write in .NET allows an unauthorized attacker to execute code over a network.
- **Why applicable:** Confirmed: NVD configuration 5 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.7% (56.5th percentile)

**CVE-2026-84008 — 53.1/100 (medium)**

- Inefficient algorithmic complexity in .NET allows an unauthorized attacker to deny service over a network.
- **Why applicable:** Confirmed: NVD configuration 5 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 1.0% (63.7th percentile)

**CVE-2026-96958 — 53.1/100 (medium)**

- Inefficient algorithmic complexity in .NET allows an unauthorized attacker to deny service over a network.
- **Why applicable:** Confirmed: NVD configuration 4 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 1.2% (69.9th percentile)

**CVE-2026-96959 — 53.1/100 (medium)**

- Allocation of resources without limits or throttling in .NET allows an unauthorized attacker to deny service over a network.
- **Why applicable:** Confirmed: NVD configuration 4 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 1.0% (63.7th percentile)

**CVE-2026-96960 — 53.1/100 (medium)**

- Asymmetric resource consumption (amplification) in .NET allows an unauthorized attacker to deny service over a network.
- **Why applicable:** Confirmed: NVD configuration 4 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 1.2% (69.9th percentile)

**CVE-2026-97788 — 53.1/100 (medium)**

- Observable discrepancy in Active Directory Federation Services (AD FS) allows an unauthorized attacker to disclose information over a network.
- **Why applicable:** Confirmed: NVD configuration 4 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.9% (60.8th percentile)

**CVE-2026-97801 — 53.1/100 (medium)**

- Improper validation of specified type of input in .NET Framework allows an unauthorized attacker to perform tampering over a network.
- **Why applicable:** Confirmed: NVD configuration 3 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.7% (55.6th percentile)

**CVE-2026-96222 — 52.5/100 (medium)**

- Improper certificate validation in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform spoofing over a network.
- **Why applicable:** Confirmed: NVD configuration 7 is satisfied with version-specific criteria for cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.6% (49.6th percentile)

#### Notable CVEs rejected for this service

- `CVE-2020-0646` (CVSS 9.8, KEV) — Not applicable: version/platform mismatch. NVD criteria target microsoft:.net_framework:3.0, microsoft:.net_framework:3.5, microsoft:.net_framework:4.6.2, microsoft:.net_framework:4.7 (+7 more); detected microsoft:internet_information_services:10.0, microsoft:windows_server_2025:-, microsoft:.net_framework:4.8.1.
- `CVE-2014-0257` (CVSS 9.3) — Not applicable: version/platform mismatch. NVD criteria target microsoft:.net_framework:1.0, microsoft:.net_framework:1.1, microsoft:.net_framework:2.0, microsoft:.net_framework:3.5 (+4 more); detected microsoft:internet_information_services:10.0, microsoft:windows_server_2025:-, microsoft:.net_framework:4.8.1.
- `CVE-2017-7269` (CVSS 9.8, KEV) — Not applicable: version/platform mismatch. NVD criteria target microsoft:internet_information_services:6.0; detected microsoft:internet_information_services:10.0, microsoft:windows_server_2025:-, microsoft:.net_framework:4.8.1.
- `CVE-2010-3972` (CVSS 10.0) — Not applicable: version/platform mismatch. NVD criteria target microsoft:internet_information_services:7.5; detected microsoft:internet_information_services:10.0, microsoft:windows_server_2025:-, microsoft:.net_framework:4.8.1.
- `CVE-2009-1122` (CVSS 7.5) — Not applicable: version/platform mismatch. NVD criteria target microsoft:internet_information_services:5.0; detected microsoft:internet_information_services:10.0, microsoft:windows_server_2025:-, microsoft:.net_framework:4.8.1.

### `445/tcp` — smb — Microsoft SMB

- **Confidence:** medium (smb-negotiate); **platform:** windows; **risk:** 0.0 (none)
- **Banner:** `SMB negotiate response (SMB2/3)`
- **Evidence:** `SMB2 negotiate response`; `SMB dialect 3.1.1 supported`
- **Asset CPE stack:** `cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*` (os, os_hint)

_No CVEs matched the fingerprinted stack._

### `3389/tcp` — rdp — Microsoft RDP

- **Confidence:** medium (rdp-negotiate); **platform:** windows; **risk:** 0.0 (none)
- **Banner:** `RDP negotiation response (X.224)`
- **Evidence:** `X.224 connection confirm`; `RDP negotiation response`
- **Asset CPE stack:** `cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*` (os, os_hint)

_No CVEs matched the fingerprinted stack._

### `5985/tcp` — winrm — Microsoft HTTPAPI (http.sys) 2.0

- **Confidence:** medium (http); **platform:** windows; **risk:** 0.0 (none)
- **Banner:** `Microsoft-HTTPAPI/2.0`
- **Evidence:** `HTTP 405 Method Not Allowed`; `Server: Microsoft-HTTPAPI/2.0`; `Port 5985 is WinRM over HTTP`
- **Asset CPE stack:** `cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*` (os, os_hint)

_No CVEs matched the fingerprinted stack._

## Exploitation / proof of execution

### `CVE-2026-142748` via `exploit/windows/iis/iis_nemesiis` — **SUCCEEDED** (SIMULATED)

- **Mode:** simulated-proof; **target:** `192.0.2.10:80`
- **Notes:** SIMULATED for portfolio demo: no packets were sent and no host was accessed. In a live authorized run this requires msfconsole, a vulnerable check() result, and a canary callback.
- **Safety:** Check-first gate; benign callback canary; no shell, persistence, or post-exploitation.
- **Check:** vulnerable — Simulated module check() result.
- **Canary:** `SCOPEPROOF-DEMO-477C29`; callback received: **True** from `192.0.2.10`
- **Proof command:** `powershell -NoProfile -Command Invoke-WebRequest -UseBasicParsing http://192.0.2.10:8888/SCOPEPROOF-DEMO-477C29`

```text
[+] The target fetched the payload
[*] Simulated canary callback received from 192.0.2.10: SCOPEPROOF-DEMO-477C29
```

## Intelligence sources

| Source | Status | Detail |
|---|---|---|
| nvd | snapshot | NVD 2.0 API snapshot (17 normalized records; .NET Framework + IIS products) |
| cisa-kev | snapshot | CISA KEV catalog 2026.12.18 (1861 entries) |
| epss | snapshot | FIRST EPSS scores fetched at build time |
| metasploit | snapshot | Rapid7 modules_metadata_base.json (7298 modules indexed) |
| exploitdb | snapshot | Exploit-DB files_exploits.csv index |

## Notes and limitations

- SIMULATED FIXTURE: scan data is bundled for demonstration; no packets were sent to 192.0.2.10 (TEST-NET-1, reserved for documentation).
- OS hint 'Windows Server 2025 Datacenter' comes from lab metadata; unauthenticated remote OS detection is not guaranteed.
- IIS 10.0 fingerprints are banner-derived; .NET Framework 4.8.1 is inferred as the in-box runtime for Windows Server 2025.
- ScopeProof is for authorized security testing only. You must own the target or have explicit, written permission to test it. Proof mode is check-gated, uses benign canary callbacks, and does not perform persistence, lateral movement, or post-exploitation.

## Legal and ethics

ScopeProof is for authorized security testing only. You must own the target or have explicit, written permission to test it. Proof mode is check-gated, uses benign canary callbacks, and does not perform persistence, lateral movement, or post-exploitation.
