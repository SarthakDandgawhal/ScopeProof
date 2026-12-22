# ScopeProof Report — lab-ubuntu.corp.test

> **Mode: SIMULATED** — This is a simulated portfolio fixture. No packets were sent and no host was accessed.

- **Scan ID:** `demo-20261222T035222Z-4f6112`
- **Generated:** 2026-12-22T03:52:22Z
- **Target:** `192.0.2.20` (lab-ubuntu.corp.test)
- **OS hint:** Ubuntu 20.04
- **Risk:** **100.0/100 (CRITICAL)**
- **Tool:** ScopeProof v1.0.0

## Executive summary

- **2** open ports; **2** fingerprinted services.
- **31** CVEs matched: **30** confirmed by version-specific NVD CPE criteria, **1** potential/partial.
- **5** match CISA KEV; **1** applicable/likely Metasploit exploit modules.
- **Proof of execution:** 1/1 succeeded (SIMULATED).
- **Top finding:** `CVE-2021-41773` — CVSS 9.8, priority 100.0/100, KEV, confirmed.

## Pipeline

| Step | What happened | Detail |
|---|---|---|
| Port discovery | discover | 100 ports tested |
| Service fingerprinting | fingerprint | 2 open services |
| Multi-source correlation | correlate | 36 CVEs evaluated |
| Applicability assessment | assess | Stack-aware NVD CPE + module matching |
| Proof of execution | prove | Simulated check + canary (no packets sent) |

## Services and findings

### `22/tcp` — ssh — OpenSSH 8.2p1

- **Confidence:** high (ssh-banner); **platform:** linux; **risk:** 79.6 (high)
- **Banner:** `SSH-2.0-OpenSSH_8.2p1 Ubuntu-3ubuntu0.13`
- **Evidence:** `SSH banner: SSH-2.0-OpenSSH_8.2p1 Ubuntu-3ubuntu0.13`; `Ubuntu package suffix in banner`
- **Asset CPE stack:** `cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*` (service, fingerprint), `cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*` (os, os_hint)

| CVE | CVSS | Applicability | Priority | KEV | EPSS | Applicable module |
|---|---:|---|---:|---|---:|---|
| [CVE-2026-123158](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) | 8.1 HIGH | potential | 79.6 | Yes (2026-11-09) | 89.6% | — |
| [CVE-2023-38408](https://nvd.nist.gov/vuln/detail/CVE-2023-38408) | 9.8 CRITICAL | confirmed | 74.8 | — | 79.7% | — |
| [CVE-2026-60002](https://nvd.nist.gov/vuln/detail/CVE-2026-60002) | 9.4 CRITICAL | confirmed | 64.4 | — | 0.4% | — |
| [CVE-2026-35385](https://nvd.nist.gov/vuln/detail/CVE-2026-35385) | 8.1 HIGH | confirmed | 56.7 | — | 0.6% | — |
| [CVE-2026-35414](https://nvd.nist.gov/vuln/detail/CVE-2026-35414) | 8.1 HIGH | confirmed | 56.6 | — | 0.2% | — |
| [CVE-2026-106583](https://nvd.nist.gov/vuln/detail/CVE-2026-106583) | 7.8 HIGH | confirmed | 54.8 | — | 0.2% | — |
| [CVE-2020-15778](https://nvd.nist.gov/vuln/detail/CVE-2020-15778) | 7.4 HIGH | confirmed | 53.8 | — | 13.7% | — |
| [CVE-2026-3497](https://nvd.nist.gov/vuln/detail/CVE-2026-3497) | 7.5 HIGH | confirmed | 53.2 | — | 2.3% | — |
| [CVE-2026-60000](https://nvd.nist.gov/vuln/detail/CVE-2026-60000) | 7.5 HIGH | confirmed | 53.1 | — | 0.6% | — |
| [CVE-2026-106553](https://nvd.nist.gov/vuln/detail/CVE-2026-106553) | 7.5 HIGH | confirmed | 53.0 | — | 0.1% | — |
| [CVE-2026-106555](https://nvd.nist.gov/vuln/detail/CVE-2026-106555) | 7.5 HIGH | confirmed | 53.0 | — | 0.1% | — |
| [CVE-2026-59999](https://nvd.nist.gov/vuln/detail/CVE-2026-59999) | 7.5 HIGH | confirmed | 53.0 | — | 0.2% | — |

#### Assessment detail

**CVE-2026-123158 — 79.6/100 (high)**

- sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.
- **Why applicable:** Partial match: the vulnerable component matches, but a required platform/context CPE (for example OS or runtime) was not confirmed.
- **Risk factors:** CISA KEV: known exploited in the wild; EPSS 89.6% (99.8th percentile)
- **Module `exploit/linux/ssh/openssh_musl_crypt_bypass`** — exploit/review (rank Excellent, port_match=True, platform_match=match, product_match=match, check=True). Port 22 matches module port/service filter; Platform matches (unix); Module title/path references the detected product; Module implements a safe check() routine; CVE applicability is potential — confirm the platform/runtime context before use

**CVE-2023-38408 — 74.8/100 (high)**

- The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system. (Code in /usr/lib is not necessarily safe for loading into ssh-agent.) NOTE: this issue exists because of an incomplete fix for CVE-2016-10009.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 79.7% (99.6th percentile)

**CVE-2026-60002 — 64.4/100 (high)**

- ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its host key during a key re-exchange. (This outcome occurs only on the client side.)
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.4% (40.6th percentile)

**CVE-2026-35385 — 56.7/100 (medium)**

- In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid, an outcome contrary to some users' expectations, if the download is performed as root with -O (legacy scp protocol) and without -p (preserve mode).
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.6% (52.4th percentile)

**CVE-2026-35414 — 56.6/100 (medium)**

- OpenSSH before 10.3 mishandles the authorized_keys principals option in uncommon scenarios involving a principals list in conjunction with a Certificate Authority that makes certain use of comma characters.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.2% (14.2th percentile)

**CVE-2026-106583 — 54.8/100 (medium)**

- In ssh in OpenSSH before 10.6, a $ or \ character can occur in a command-line username, leading to injection.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.2% (4.3th percentile)

**CVE-2020-15778 — 53.8/100 (medium)**

- scp in OpenSSH through 8.3p1 allows command injection in the scp.c toremote function, as demonstrated by backtick characters in the destination argument. NOTE: the vendor reportedly has stated that they intentionally omit validation of "anomalous argument transfers" because that could "stand a great chance of breaking existing workflows."
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 13.7% (96.7th percentile)

**CVE-2026-3497 — 53.2/100 (medium)**

- Vulnerability in the OpenSSH GSSAPI delta included in various Linux distributions. This vulnerability affects the GSSAPI patches added by various Linux distributions and does not affect the OpenSSH upstream project itself. The usage of sshpkt_disconnect() on an error, which does not terminate the process, allows an attacker to send an unexpected GSSAPI message type during the GSSAPI key exchange to the server, which will call the underlying function and continue the execution of the program without setting the related connection variables. As the variables are not initialized to NULL the code later accesses those uninitialized variables, accessing random memory, which could lead to undefined behavior. The recommended workaround is to use ssh_packet_disconnect() instead, which does terminate the process. The impact of the vulnerability depends heavily on the compiler flag hardening configuration.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 2.3% (84.5th percentile)

**CVE-2026-60000 — 53.1/100 (medium)**

- sshd in OpenSSH before 10.4 allows remote attackers to cause a denial of service (resource consumption from excessive authentication attempts) because MaxAuthTries was mishandled for GSSAPIAuthentication.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.6% (51.2th percentile)

**CVE-2026-106553 — 53.0/100 (medium)**

- In sshd in OpenSSH before 10.6, credentials can incorrectly persist after failure of a GSSAPIAuthentication authentication attempt.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.1% (3.1th percentile)

**CVE-2026-106555 — 53.0/100 (medium)**

- In sshd in OpenSSH before 10.6, GSSAPIAuthentication authentication state can incorrectly be persisted across authentication attempts.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.1% (3.1th percentile)

**CVE-2026-59999 — 53.0/100 (medium)**

- In sshd in OpenSSH before 10.4, DisableForwarding=yes was supposed to take precedence over PermitTunnel=yes, but did not.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.2% (5.1th percentile)

#### Notable CVEs rejected for this service

- `CVE-2011-3192` (CVSS 7.8) — Not applicable: version/platform mismatch. NVD criteria target apache:http_server, opensuse:opensuse:11.3, opensuse:opensuse:11.4, suse:linux_enterprise_server:10 (+7 more); detected openbsd:openssh:8.2p1, canonical:ubuntu_linux:20.04.
- `CVE-2018-15473` (CVSS 5.3) — Not applicable: version/platform mismatch. NVD criteria target openbsd:openssh, debian:debian_linux:8.0, debian:debian_linux:9.0, redhat:enterprise_linux_desktop:6.0 (+24 more); detected openbsd:openssh:8.2p1, canonical:ubuntu_linux:20.04.
- `CVE-2016-6210` (CVSS 5.9) — Not applicable: version/platform mismatch. NVD criteria target openbsd:openssh; detected openbsd:openssh:8.2p1, canonical:ubuntu_linux:20.04.
- `CVE-2021-41773` (CVSS 9.8, KEV) — Not applicable: version/platform mismatch. NVD criteria target apache:http_server:2.4.49, fedoraproject:fedora:34, fedoraproject:fedora:35, oracle:instantis_enterprisetrack:17.1 (+3 more); detected openbsd:openssh:8.2p1, canonical:ubuntu_linux:20.04.
- `CVE-2021-42013` (CVSS 9.8, KEV) — Not applicable: version/platform mismatch. NVD criteria target apache:http_server:2.4.49, apache:http_server:2.4.50, fedoraproject:fedora:34, fedoraproject:fedora:35 (+6 more); detected openbsd:openssh:8.2p1, canonical:ubuntu_linux:20.04.
- _…and 19 more rejected CVEs._

### `80/tcp` — http — Apache httpd 2.4.49

- **Confidence:** high (http); **platform:** linux; **risk:** 100.0 (critical)
- **Banner:** `Apache/2.4.49 (Ubuntu)`
- **Evidence:** `HTTP 200 OK`; `Server: Apache/2.4.49 (Ubuntu)`; `Title: Apache2 Ubuntu Default Page: It works`
- **Asset CPE stack:** `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` (service, fingerprint), `cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*` (os, os_hint)

| CVE | CVSS | Applicability | Priority | KEV | EPSS | Applicable module |
|---|---:|---|---:|---|---:|---|
| [CVE-2021-41773](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) | 9.8 CRITICAL | confirmed | 100.0 | Yes (2021-11-03) | 100.0% | `exploit/multi/http/apache_normalize_path_rce` (applicable) |
| [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) | 9.8 CRITICAL | confirmed | 100.0 | Yes (2021-11-03) | 100.0% | `exploit/multi/http/apache_normalize_path_rce` (applicable) |
| [CVE-2024-38475](https://nvd.nist.gov/vuln/detail/CVE-2024-38475) | 9.1 CRITICAL | confirmed | 86.6 | Yes (2025-05-01) | 100.0% | — |
| [CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | 9.8 CRITICAL | confirmed | 81.2 | Yes (2026-12-16) | 4.4% | — |
| [CVE-2021-44790](https://nvd.nist.gov/vuln/detail/CVE-2021-44790) | 9.8 CRITICAL | confirmed | 76.5 | — | 96.8% | — |
| [CVE-2023-25690](https://nvd.nist.gov/vuln/detail/CVE-2023-25690) | 9.8 CRITICAL | confirmed | 75.2 | — | 84.0% | — |
| [CVE-2022-23943](https://nvd.nist.gov/vuln/detail/CVE-2022-23943) | 9.8 CRITICAL | confirmed | 71.8 | — | 50.2% | — |
| [CVE-2024-38476](https://nvd.nist.gov/vuln/detail/CVE-2024-38476) | 9.8 CRITICAL | confirmed | 71.0 | — | 41.6% | — |
| [CVE-2022-22720](https://nvd.nist.gov/vuln/detail/CVE-2022-22720) | 9.8 CRITICAL | confirmed | 69.6 | — | 28.2% | — |
| [CVE-2022-31813](https://nvd.nist.gov/vuln/detail/CVE-2022-31813) | 9.8 CRITICAL | confirmed | 67.2 | — | 3.5% | — |
| [CVE-2026-28780](https://nvd.nist.gov/vuln/detail/CVE-2026-28780) | 9.8 CRITICAL | confirmed | 66.9 | — | 1.4% | — |
| [CVE-2026-29167](https://nvd.nist.gov/vuln/detail/CVE-2026-29167) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.7% | — |
| [CVE-2026-44631](https://nvd.nist.gov/vuln/detail/CVE-2026-44631) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.5% | — |
| [CVE-2026-56154](https://nvd.nist.gov/vuln/detail/CVE-2026-56154) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.6% | — |
| [CVE-2026-57941](https://nvd.nist.gov/vuln/detail/CVE-2026-57941) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.6% | — |
| [CVE-2026-59797](https://nvd.nist.gov/vuln/detail/CVE-2026-59797) | 9.8 CRITICAL | confirmed | 66.9 | — | 0.5% | — |
| [CVE-2022-22721](https://nvd.nist.gov/vuln/detail/CVE-2022-22721) | 9.1 CRITICAL | confirmed | 66.8 | — | 41.9% | — |
| [CVE-2022-28615](https://nvd.nist.gov/vuln/detail/CVE-2022-28615) | 9.1 CRITICAL | confirmed | 63.2 | — | 6.5% | — |
| [CVE-2026-3497](https://nvd.nist.gov/vuln/detail/CVE-2026-3497) | 7.5 HIGH | confirmed | 53.2 | — | 2.3% | — |

#### Assessment detail

**CVE-2021-41773 — 100.0/100 (critical)**

- A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** CISA KEV: known exploited in the wild; Metasploit exploit module applicable/likely; Exploit-DB reference available (2); Confirmed by NVD CPE configuration; EPSS 100.0% (100.0th percentile)
- **Exploit-DB references:** EDB-50383, EDB-50512
- **Module `exploit/multi/http/apache_normalize_path_rce`** — exploit/applicable (rank Excellent, port_match=True, platform_match=match, product_match=match, check=True). Port 80 matches module port/service filter; Platform matches (linux,unix); Module title/path references the detected product; Module implements a safe check() routine
- **Module `auxiliary/scanner/http/apache_normalize_path`** — auxiliary/auxiliary (rank Normal, port_match=True, platform_match=unknown, product_match=match, check=False). Port 80 matches module port/service filter; Module platform is not constrained or could not be compared; Module title/path references the detected product; Auxiliary/scanner module — useful for validation, not an exploitation payload

**CVE-2021-42013 — 100.0/100 (critical)**

- It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** CISA KEV: known exploited in the wild; Metasploit exploit module applicable/likely; Exploit-DB reference available (3); Confirmed by NVD CPE configuration; EPSS 100.0% (100.0th percentile)
- **Exploit-DB references:** EDB-50406, EDB-50512, EDB-50446
- **Module `exploit/multi/http/apache_normalize_path_rce`** — exploit/applicable (rank Excellent, port_match=True, platform_match=match, product_match=match, check=True). Port 80 matches module port/service filter; Platform matches (linux,unix); Module title/path references the detected product; Module implements a safe check() routine
- **Module `auxiliary/scanner/http/apache_normalize_path`** — auxiliary/auxiliary (rank Normal, port_match=True, platform_match=unknown, product_match=match, check=False). Port 80 matches module port/service filter; Module platform is not constrained or could not be compared; Module title/path references the detected product; Auxiliary/scanner module — useful for validation, not an exploitation payload

**CVE-2024-38475 — 86.6/100 (critical)**

- Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows an attacker to map URLs to filesystem locations that are permitted to be served by the server but are not intentionally/directly reachable by any URL, resulting in code execution or source code disclosure. 

Substitutions in server context that use a backreferences or variables as the first segment of the substitution are affected.  Some unsafe RewiteRules will be broken by this change and the rewrite flag "UnsafePrefixStat" can be used to opt back in once ensuring the substitution is appropriately constrained.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** CISA KEV: known exploited in the wild; Confirmed by NVD CPE configuration; EPSS 100.0% (100.0th percentile)

**CVE-2024-38474 — 81.2/100 (critical)**

- Substitution encoding issue in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows attacker to execute scripts in
directories permitted by the configuration but not directly reachable by any URL or source disclosure of scripts meant to only to be executed as CGI.

Users are recommended to upgrade to version 2.4.60, which fixes this issue.

Some RewriteRules that capture and substitute unsafely will now fail unless rewrite flag "UnsafeAllow3F" is specified.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** CISA KEV: known exploited in the wild; Confirmed by NVD CPE configuration; EPSS 4.4% (91.9th percentile)

**CVE-2021-44790 — 76.5/100 (high)**

- A carefully crafted request body can cause a buffer overflow in the mod_lua multipart parser (r:parsebody() called from Lua scripts). The Apache httpd team is not aware of an exploit for the vulnerabilty though it might be possible to craft one. This issue affects Apache HTTP Server 2.4.51 and earlier.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Exploit-DB reference available (1); Confirmed by NVD CPE configuration; EPSS 96.8% (99.9th percentile)
- **Exploit-DB references:** EDB-51193

**CVE-2023-25690 — 75.2/100 (high)**

- Some mod_proxy configurations on Apache HTTP Server versions 2.4.0 through 2.4.55 allow a HTTP Request Smuggling attack.




Configurations are affected when mod_proxy is enabled along with some form of RewriteRule
 or ProxyPassMatch in which a non-specific pattern matches
 some portion of the user-supplied request-target (URL) data and is then
 re-inserted into the proxied request-target using variable 
substitution. For example, something like:




RewriteEngine on
RewriteRule "^/here/(.*)" "http://example.com:8080/elsewhere?$1"; [P]
ProxyPassReverse /here/ http://example.com:8080/


Request splitting/smuggling could result in bypass of access controls in the proxy server, proxying unintended URLs to existing origin servers, and cache poisoning. Users are recommended to update to at least version 2.4.56 of Apache HTTP Server.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 84.0% (99.7th percentile)

**CVE-2022-23943 — 71.8/100 (high)**

- Out-of-bounds Write vulnerability in mod_sed of Apache HTTP Server allows an attacker to overwrite heap memory with possibly attacker provided data. This issue affects Apache HTTP Server 2.4 version 2.4.52 and prior versions.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 50.2% (99.0th percentile)

**CVE-2024-38476 — 71.0/100 (high)**

- Vulnerability in core of Apache HTTP Server 2.4.59 and earlier are vulnerably to information disclosure, SSRF or local script execution via backend applications whose response headers are malicious or exploitable.

Users are recommended to upgrade to version 2.4.60, which fixes this issue.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 41.6% (98.7th percentile)

**CVE-2022-22720 — 69.6/100 (high)**

- Apache HTTP Server 2.4.52 and earlier fails to close inbound connection when errors are encountered discarding the request body, exposing the server to HTTP Request Smuggling
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 28.2% (98.2th percentile)

**CVE-2022-31813 — 67.2/100 (high)**

- Apache HTTP Server 2.4.53 and earlier may not send the X-Forwarded-* headers to the origin server based on client side Connection header hop-by-hop mechanism. This may be used to bypass IP based authentication on the origin server/application.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 3.5% (89.9th percentile)

**CVE-2026-28780 — 66.9/100 (high)**

- Heap-based Buffer Overflow vulnerability in mod_proxy_ajp of Apache HTTP Server.
If mod_proxy_ajp connects to a malicious AJP server this AJP server can send a malicious AJP message back to mod_proxy_ajp and cause it to write 4 attacker controlled bytes after the end of a heap based buffer.

This issue affects Apache HTTP Server: through 2.4.66.

Users are recommended to upgrade to version 2.4.67, which fixes the issue.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 1.4% (74.0th percentile)

**CVE-2026-29167 — 66.9/100 (high)**

- Use After Free vulnerability in Apache HTTP Server with mod_ldap in per-directory configuration

This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.

Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.7% (54.5th percentile)

**CVE-2026-44631 — 66.9/100 (high)**

- Buffer Underwrite vulnerability in Apache HTTP Server on crafted regular expressions in the configuration.

This issue affects Apache HTTP Server: from 2.4.0 through 2.4.67.

Users are recommended to upgrade to version 2.4.68, which fixes the issue.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.5% (44.7th percentile)

**CVE-2026-56154 — 66.9/100 (high)**

- Use After Free vulnerability in Apache HTTP Server's mod_rewrite when using lookahead (%{LA-U:HTTP:...})



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.6% (47.9th percentile)

**CVE-2026-57941 — 66.9/100 (high)**

- Use After Free vulnerability in Apache HTTP Server's mod_http2 via shared session->bbtmp re-entrancy



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.6% (52.7th percentile)

**CVE-2026-59797 — 66.9/100 (high)**

- Improper Privilege Management vulnerability in Apache HTTP Server's mod_ssl via SSLRequire and file-related expressions.



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 0.5% (45.4th percentile)

**CVE-2022-22721 — 66.8/100 (high)**

- If LimitXMLRequestBody is set to allow request bodies larger than 350MB (defaults to 1M) on 32 bit systems an integer overflow happens which later causes out of bounds writes. This issue affects Apache HTTP Server 2.4.52 and earlier.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 41.9% (98.8th percentile)

**CVE-2022-28615 — 63.2/100 (high)**

- Apache HTTP Server 2.4.53 and earlier may crash or disclose information due to a read beyond bounds in ap_strcmp_match() when provided with an extremely large input buffer. While no code distributed with the server can be coerced into such a call, third-party modules or lua scripts that use ap_strcmp_match() may hypothetically be affected.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 6.5% (94.1th percentile)

**CVE-2026-3497 — 53.2/100 (medium)**

- Vulnerability in the OpenSSH GSSAPI delta included in various Linux distributions. This vulnerability affects the GSSAPI patches added by various Linux distributions and does not affect the OpenSSH upstream project itself. The usage of sshpkt_disconnect() on an error, which does not terminate the process, allows an attacker to send an unexpected GSSAPI message type during the GSSAPI key exchange to the server, which will call the underlying function and continue the execution of the program without setting the related connection variables. As the variables are not initialized to NULL the code later accesses those uninitialized variables, accessing random memory, which could lead to undefined behavior. The recommended workaround is to use ssh_packet_disconnect() instead, which does terminate the process. The impact of the vulnerability depends heavily on the compiler flag hardening configuration.
- **Why applicable:** Confirmed: NVD configuration 0 is satisfied with version-specific criteria for cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*.
- **Risk factors:** Confirmed by NVD CPE configuration; EPSS 2.3% (84.5th percentile)

#### Notable CVEs rejected for this service

- `CVE-2011-3192` (CVSS 7.8) — Not applicable: version/platform mismatch. NVD criteria target apache:http_server, opensuse:opensuse:11.3, opensuse:opensuse:11.4, suse:linux_enterprise_server:10 (+7 more); detected apache:http_server:2.4.49, canonical:ubuntu_linux:20.04.
- `CVE-2018-15473` (CVSS 5.3) — Not applicable: version/platform mismatch. NVD criteria target openbsd:openssh, debian:debian_linux:8.0, debian:debian_linux:9.0, redhat:enterprise_linux_desktop:6.0 (+24 more); detected apache:http_server:2.4.49, canonical:ubuntu_linux:20.04.
- `CVE-2021-40438` (CVSS 9.0, KEV) — Not applicable: version/platform mismatch. NVD criteria target resf:rocky_linux:8.0, redhat:enterprise_linux:8.0, redhat:enterprise_linux_eus:8.1, redhat:enterprise_linux_eus:8.2 (+78 more); detected apache:http_server:2.4.49, canonical:ubuntu_linux:20.04.
- `CVE-2010-0425` (CVSS 10.0) — Not applicable: version/platform mismatch. NVD criteria target ibm:websphere_application_server, apache:http_server, ibm:http_server:6.0.2, ibm:http_server:6.0.2.1 (+35 more); detected apache:http_server:2.4.49, canonical:ubuntu_linux:20.04.
- `CVE-2026-119618` (CVSS 8.1) — Not applicable: version/platform mismatch. NVD criteria target apache:http_server, icing:mod_http2; detected apache:http_server:2.4.49, canonical:ubuntu_linux:20.04.
- _…and 12 more rejected CVEs._

## Exploitation / proof of execution

### `CVE-2021-41773` via `exploit/multi/http/apache_normalize_path_rce` — **SUCCEEDED** (SIMULATED)

- **Mode:** simulated-proof; **target:** `192.0.2.20:80`
- **Notes:** SIMULATED for portfolio demo: no packets were sent and no host was accessed. In a live authorized run this requires msfconsole, a vulnerable check() result, and a canary callback.
- **Safety:** Check-first gate; benign callback canary; no shell, persistence, or post-exploitation.
- **Check:** vulnerable — Simulated module check() result.
- **Canary:** `SCOPEPROOF-DEMO-9465A5`; callback received: **True** from `192.0.2.20`
- **Proof command:** `curl -fsS http://192.0.2.20:8888/SCOPEPROOF-DEMO-9465A5 || wget -qO- http://192.0.2.20:8888/SCOPEPROOF-DEMO-9465A5`

```text
[+] The target fetched the payload
[*] Simulated canary callback received from 192.0.2.20: SCOPEPROOF-DEMO-9465A5
```

## Intelligence sources

| Source | Status | Detail |
|---|---|---|
| nvd | snapshot | NVD 2.0 API snapshot (36 normalized records; Apache HTTP Server + OpenSSH products) |
| cisa-kev | snapshot | CISA KEV catalog 2026.12.18 (1861 entries) |
| epss | snapshot | FIRST EPSS scores fetched at build time |
| metasploit | snapshot | Rapid7 modules_metadata_base.json (7298 modules indexed) |
| exploitdb | snapshot | Exploit-DB files_exploits.csv index |

## Notes and limitations

- SIMULATED FIXTURE: scan data is bundled for demonstration; no packets were sent to 192.0.2.20 (TEST-NET-1, reserved for documentation).
- OS hint 'Ubuntu 20.04' comes from lab metadata; unauthenticated remote OS detection is not guaranteed.
- OpenSSH 8.2p1 and Apache 2.4.49 versions are banner-derived; Ubuntu 20.04 comes from lab metadata and the Ubuntu package suffix in both banners.
- ScopeProof is for authorized security testing only. You must own the target or have explicit, written permission to test it. Proof mode is check-gated, uses benign canary callbacks, and does not perform persistence, lateral movement, or post-exploitation.

## Legal and ethics

ScopeProof is for authorized security testing only. You must own the target or have explicit, written permission to test it. Proof mode is check-gated, uses benign canary callbacks, and does not perform persistence, lateral movement, or post-exploitation.
