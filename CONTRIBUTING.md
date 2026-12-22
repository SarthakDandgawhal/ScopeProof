# Contributing to ScopeProof

Thanks for considering a contribution. ScopeProof values small, well-tested changes that keep the safety model intact.

## Development setup

```bash
git clone <your-fork>
cd scopeproof
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                              # runtime needs no dependencies
python -m unittest discover -s tests -t .
```

Optional checks:

```bash
ruff check scopeproof tests scripts
pytest -q
```

## Ground rules

- **No runtime dependencies.** The package must run on a stock Python 3.10+ interpreter. Dev-only tooling belongs in `[project.optional-dependencies].dev`.
- **Safety guardrails are load-bearing.** Do not relax `--authorized`, single-target validation, lab-only live proof, the `check()` gate, or the canary-only proof payload. See `SECURITY.md`.
- **Offline first.** Anything used by `demo` or `--offline` must work without network access.
- **Reports stay consistent.** JSON is the source of truth; Markdown and HTML are rendered from it. If you add a field, update `_base_report` / matching records and the tests together.
- **Keep fixtures honest.** Demo and test data must never reference real, unconsented hosts. Use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and loopback for live tests.

## Good first contributions

- New banner/parser coverage (e.g. Redis, MongoDB, TLS certificate CN/SAN extraction, Docker API, SNMP sysDescr).
- CPE edge cases: escaped characters, wildcard/`ANY` updates, version comparison quirks.
- Additional offline catalog snapshots via `scripts/build_catalog.py`.
- GUI polish that does not add runtime dependencies.

## Pull request checklist

1. `python -m unittest discover -s tests -t .` passes.
2. New behaviour has tests (happy path + at least one failure/edge case).
3. `README.md` / `docs/` updated if CLI flags, report fields, or safety behaviour changed.
4. `CHANGELOG.md` has an entry under `Unreleased`.
5. No secrets, real customer data, or live target output committed.

## Commit style

Conventional-ish prefixes are appreciated: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`. Keep the subject imperative and under ~72 characters.

## Rebuilding the offline catalog

`scripts/build_catalog.py` reads raw snapshots from `_tmp/` (git-ignored) and writes `scopeproof/data/offline_catalog.json.gz`:

```bash
python scripts/build_catalog.py
python -m scopeproof sources
```

Snapshots are NVD 2.0 CVE JSON, CISA KEV JSON, FIRST EPSS CSV, Metasploit `modules_metadata_base.json`, and Exploit-DB `files_exploits.csv`. Only normalized, redistributable metadata is stored; no exploit code is bundled.
