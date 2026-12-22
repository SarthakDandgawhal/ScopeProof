# Security Policy

## Scope

ScopeProof is an offensive-capable tool by design: it performs active network discovery and, when explicitly opted in, a check-gated proof of code execution. This policy covers:

- vulnerabilities in ScopeProof itself (the Python package, CLI, GUI server, and reporting code);
- unsafe defaults or guardrail bypasses in the authorization, target-validation, or proof-gating logic.

It does **not** cover vulnerabilities in third-party software that ScopeProof merely fingerprints or correlates; report those to the affected vendor.

## Reporting a vulnerability

Please do not open a public issue for security problems. Instead, use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability), or contact the maintainer listed in `pyproject.toml`.

Include:

- affected version / commit;
- a minimal reproduction (command, input, and observed vs expected behaviour);
- impact assessment, especially whether the issue allows bypassing `--authorized`, single-target validation, the lab-only live-proof restriction, or the `check()` gate.

You can expect an acknowledgement within a few days. Fixes are released as patch versions with a note in `CHANGELOG.md`; credit is given unless you prefer otherwise.

## Guardrails that must never regress

Any change that weakens the following is treated as a security defect:

1. `scan` requires `--authorized` and exactly one hostname or IP (no URLs, CIDRs, ranges, or lists).
2. Live proof requires explicit `--exploit` **and** `--exploit-cve`.
3. Live proof targets are limited to loopback/private/lab addresses unless `--allow-public-exploit` is passed.
4. A module's `check()` must report vulnerable before any proof payload runs.
5. The proof payload is limited to a benign HTTP callback to the operator's canary listener. No reverse shell, persistence, credential access, or post-exploitation.
6. Demo and simulated modes never send network traffic to the target and are labelled `simulated` in every report.

## Handling of tool output

Reports may contain hostnames, IP addresses, banners, and vulnerability data. Treat them as sensitive engagement data. The GUI binds to `127.0.0.1` by default; do not expose it to untrusted networks.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| < 1.0 | No |
