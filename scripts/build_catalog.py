#!/usr/bin/env python3
"""Build scopeproof/data/offline_catalog.json.gz from public snapshot files.

Usage:
    python scripts/build_catalog.py --source-dir _tmp

The script is intentionally dependency-free. It expects NVD API 2.0 JSON dumps,
the CISA KEV feed, Metasploit's modules_metadata_base.json, and Exploit-DB's
files_exploits.csv in --source-dir. The generated catalog is committed so users
do not need any of those large raw files at runtime.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scopeproof.catalog import (  # noqa: E402
    OFFLINE_PATH,
    SEED_PATH,
    normalize_epss_rows,
    normalize_exploitdb_rows,
    normalize_kev_catalog,
    normalize_msf_modules,
    normalize_nvd_cve,
)
from scopeproof.util import iso_now  # noqa: E402

NVD_FILES = (
    "nvd_iis_all.json",
    "nvd_apache.json",
    "nvd_openssh.json",
    "nvd_samba.json",
    "nvd_netfx.json",
)


def _load(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def build(source_dir: Path, output: Path) -> dict:
    cves: dict[str, dict] = {}
    seed = _load(SEED_PATH)
    for cve in seed.get("cves") or []:
        cves[cve["id"]] = cve

    nvd_counts: dict[str, int] = {}
    for name in NVD_FILES:
        path = source_dir / name
        if not path.exists():
            print(f"skip missing {name}", file=sys.stderr)
            continue
        data = _load(path)
        added = 0
        for item in data.get("vulnerabilities") or []:
            record = normalize_nvd_cve(item)
            if record and record["id"] not in cves:
                cves[record["id"]] = record
                added += 1
        nvd_counts[name] = added

    kev = normalize_kev_catalog(_load(source_dir / "kev.json"))
    modules = normalize_msf_modules(_load(source_dir / "msf.json"), max_per_cve=8)

    exploitdb: dict[str, list[dict]] = {}
    with (source_dir / "exploitdb.csv").open("r", encoding="utf-8", errors="replace", newline="") as handle:
        rows = csv.DictReader(handle)
        for cid, entries in normalize_exploitdb_rows(rows, max_per_cve=5).items():
            exploitdb.setdefault(cid, []).extend(entries)

    epss: dict[str, dict] = {}
    epss.update(seed.get("epss") or {})
    for demo in ("nemesiis", "linux_web"):
        path = ROOT / "scopeproof" / "data" / "demo" / f"{demo}_intel.json"
        if path.exists():
            epss.update(_load(path).get("epss") or {})
    raw_epss = source_dir / "epss.json"
    if raw_epss.exists():
        epss.update(normalize_epss_rows((_load(raw_epss) or {}).get("data") or []))

    module_count = sum(len(v) for v in modules.values())
    edb_count = sum(len(v) for v in exploitdb.values())
    sources = [
        {"name": "nvd", "status": "snapshot", "detail": f"Bundled NVD 2.0 snapshot ({len(cves)} CVEs: IIS, Apache, OpenSSH, Samba, .NET Framework, plus curated seed)"},
        {"name": "cisa-kev", "status": "snapshot", "detail": f"Bundled CISA KEV catalog ({len(kev)} entries)"},
        {"name": "epss", "status": "snapshot", "detail": f"Bundled FIRST EPSS scores ({len(epss)} entries)"},
        {"name": "metasploit", "status": "snapshot", "detail": f"Bundled Rapid7 modules_metadata_base.json index ({module_count} modules across {len(modules)} CVEs)"},
        {"name": "exploitdb", "status": "snapshot", "detail": f"Bundled Exploit-DB files_exploits.csv index ({edb_count} entries across {len(exploitdb)} CVEs)"},
    ]
    payload = {
        "description": "ScopeProof bundled offline catalog generated from public snapshots. See scripts/build_catalog.py.",
        "generated_at": iso_now(),
        "meta": {
            "nvd_files": nvd_counts,
            "counts": {
                "cves": len(cves), "kev": len(kev), "epss": len(epss),
                "modules": module_count, "exploitdb": edb_count,
            },
        },
        "cves": list(cves.values()),
        "kev": kev,
        "modules": modules,
        "exploitdb": exploitdb,
        "epss": epss,
        "sources": sources,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with output.open("wb") as handle:
        handle.write(gzip.compress(raw, compresslevel=9, mtime=0))
    return {"output": str(output), "raw_bytes": len(raw), "gz_bytes": output.stat().st_size, **payload["meta"]["counts"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", default=str(ROOT / "_tmp"))
    parser.add_argument("--output", default=str(OFFLINE_PATH))
    args = parser.parse_args()
    info = build(Path(args.source_dir), Path(args.output))
    for key, value in info.items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
