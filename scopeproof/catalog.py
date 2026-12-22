"""Multi-source vulnerability intelligence: NVD, CISA KEV, EPSS, Metasploit, Exploit-DB.

The package ships with curated demo snapshots, an offline catalog built from public
snapshots, and thin live-enrichment helpers for NVD, KEV, and EPSS. Every network call
is optional and degrades to the bundled data so scans remain reproducible offline.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .constants import DEFAULT_USER_AGENT, RANK_NAMES
from .util import severity_from_cvss, truncate

DATA_DIR = Path(__file__).resolve().parent / "data"
DEMO_DIR = DATA_DIR / "demo"
SEED_PATH = DATA_DIR / "seed_cves.json"
OFFLINE_PATH = DATA_DIR / "offline_catalog.json.gz"

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"


class CatalogError(RuntimeError):
    pass


def default_cache_dir() -> Path:
    override = os.environ.get("SCOPEPROOF_CACHE_DIR")
    if override:
        return Path(override)
    return Path.home() / ".scopeproof" / "cache"


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _read_gzip_json(path: Path) -> Any:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class IntelCatalog:
    cves: dict[str, dict[str, Any]] = field(default_factory=dict)
    kev: dict[str, dict[str, Any]] = field(default_factory=dict)
    epss: dict[str, dict[str, Any]] = field(default_factory=dict)
    modules: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    exploitdb: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    sources: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def add_cve(self, cve: dict[str, Any], overwrite: bool = False) -> None:
        cid = cve.get("id")
        if not cid:
            return
        if overwrite or cid not in self.cves:
            self.cves[cid] = cve

    def add_kev(self, cid: str, record: dict[str, Any]) -> None:
        if cid:
            self.kev[cid] = record

    def add_epss(self, cid: str, record: dict[str, Any]) -> None:
        if cid:
            self.epss[cid] = record

    def add_module(self, cid: str, module: dict[str, Any]) -> None:
        if not cid or not module.get("fullname"):
            return
        bucket = self.modules.setdefault(cid, [])
        if not any(m.get("fullname") == module["fullname"] for m in bucket):
            bucket.append(module)

    def add_exploitdb(self, cid: str, entry: dict[str, Any]) -> None:
        if not cid or not entry.get("id"):
            return
        bucket = self.exploitdb.setdefault(cid, [])
        if not any(e.get("id") == entry["id"] for e in bucket):
            bucket.append(entry)

    def merge(self, other: "IntelCatalog", overwrite_cves: bool = False) -> None:
        for cid, cve in other.cves.items():
            self.add_cve(cve, overwrite=overwrite_cves)
        self.kev.update(other.kev)
        self.epss.update(other.epss)
        for cid, modules in other.modules.items():
            for module in modules:
                self.add_module(cid, module)
        for cid, entries in other.exploitdb.items():
            for entry in entries:
                self.add_exploitdb(cid, entry)
        if not self.sources and other.sources:
            self.sources = list(other.sources)

    def counts(self) -> dict[str, int]:
        return {
            "cves": len(self.cves),
            "kev": len(self.kev),
            "epss": len(self.epss),
            "module_cves": len(self.modules),
            "modules": sum(len(v) for v in self.modules.values()),
            "exploitdb_cves": len(self.exploitdb),
            "exploitdb": sum(len(v) for v in self.exploitdb.values()),
        }


# ---------------------------------------------------------------------------
# Normalisation helpers (shared by the snapshot builder and live enrichment)
# ---------------------------------------------------------------------------

def _english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        if str(item.get("lang", "")).lower().startswith("en"):
            return truncate(item.get("value", ""), 1200)
    return truncate(descriptions[0].get("value", "") if descriptions else "", 1200)


def _pick_metric(metrics: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((e for e in entries if str(e.get("type", "")).lower() == "primary"), entries[0])
        data = primary.get("cvssData") or {}
        try:
            score = float(data.get("baseScore"))
        except (TypeError, ValueError):
            continue
        severity = primary.get("baseSeverity") or data.get("baseSeverity") or ""
        if not severity:
            severity = severity_from_cvss(score)
        vector = data.get("vectorString") or ""
        attack_vector = data.get("attackVector") or data.get("accessVector") or ""
        if attack_vector and ":" not in str(attack_vector) and key != "cvssMetricV2":
            attack_vector = str(attack_vector).upper()
        return {
            "cvss": round(score, 1),
            "severity": str(severity).upper(),
            "vector": vector,
            "attack_vector": str(attack_vector).upper() if attack_vector else "",
        }
    return None


def normalize_nvd_cve(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Convert an NVD API 2.0 CVE object into ScopeProof's compact CVE schema."""
    cve = raw.get("cve", raw)
    cid = cve.get("id")
    if not cid:
        return None
    metric = _pick_metric(cve.get("metrics") or {}) or {}
    cwes: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = str(desc.get("value") or "")
            if value.startswith("CWE-") and value not in cwes:
                cwes.append(value)

    configurations: list[dict[str, Any]] = []
    products: list[str] = []
    for cfg in cve.get("configurations") or []:
        nodes_out: list[dict[str, Any]] = []
        for node in cfg.get("nodes") or []:
            matches_out: list[dict[str, Any]] = []
            for match in node.get("cpeMatch") or []:
                if not match.get("criteria"):
                    continue
                entry: dict[str, Any] = {
                    "vulnerable": bool(match.get("vulnerable", False)),
                    "criteria": match["criteria"],
                }
                for key in ("versionStartIncluding", "versionStartExcluding",
                            "versionEndIncluding", "versionEndExcluding"):
                    if match.get(key):
                        entry[key] = match[key]
                matches_out.append(entry)
                if entry["vulnerable"]:
                    parts = str(match["criteria"]).split(":")
                    if len(parts) >= 5:
                        key = f"{parts[3]}:{parts[4]}".lower()
                        if key not in products and len(products) < 24:
                            products.append(key)
            if matches_out:
                nodes_out.append({
                    "operator": str(node.get("operator") or "OR").upper(),
                    "negate": bool(node.get("negate", False)),
                    "cpeMatch": matches_out,
                })
        if nodes_out:
            config_out: dict[str, Any] = {"nodes": nodes_out}
            if cfg.get("operator"):
                config_out["operator"] = str(cfg["operator"]).upper()
            configurations.append(config_out)

    references = []
    for ref in (cve.get("references") or [])[:10]:
        if isinstance(ref, dict) and ref.get("url"):
            references.append({"url": ref["url"], "tags": ref.get("tags") or []})
        elif isinstance(ref, str) and ref.startswith("http"):
            references.append({"url": ref, "tags": []})

    return {
        "id": cid,
        "description": _english_description(cve),
        "published": str(cve.get("published") or "")[:10],
        "last_modified": str(cve.get("lastModified") or "")[:10],
        "status": cve.get("vulnStatus") or "",
        "cvss": metric.get("cvss", 0.0),
        "severity": metric.get("severity", ""),
        "vector": metric.get("vector", ""),
        "attack_vector": metric.get("attack_vector", ""),
        "cwe": cwes,
        "configurations": configurations,
        "references": references,
        "products": products,
        "source": "nvd",
    }


def normalize_kev_catalog(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Normalize the CISA KEV JSON feed into a CVE-keyed mapping."""
    out: dict[str, dict[str, Any]] = {}
    for item in raw.get("vulnerabilities") or []:
        cid = item.get("cveID")
        if not cid:
            continue
        out[cid] = {
            "date_added": item.get("dateAdded", ""),
            "due_date": item.get("dueDate", ""),
            "vendor": item.get("vendorProject", ""),
            "product": item.get("product", ""),
            "name": item.get("vulnerabilityName", ""),
            "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
            "description": truncate(item.get("shortDescription", ""), 600),
            "source": "cisa-kev",
        }
    return out


def normalize_msf_modules(raw: dict[str, Any], max_per_cve: int = 12) -> dict[str, list[dict[str, Any]]]:
    """Index Metasploit ``modules_metadata_base.json`` by CVE reference."""
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for key, mod in raw.items():
        if not isinstance(mod, dict):
            continue
        fullname = mod.get("fullname") or key.replace("_", "/", 1)
        refs = mod.get("references") or []
        cves = [str(r) for r in refs if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(r))]
        if not cves:
            continue
        path = str(mod.get("path") or f"modules/{fullname.replace('exploit/', 'exploits/', 1)}.rb").lstrip("/")
        module_url = f"https://github.com/rapid7/metasploit-framework/blob/master/{path}"
        rank_code = int(mod.get("rank") or 0)
        targets = mod.get("targets") or []
        entry = {
            "fullname": fullname,
            "name": mod.get("name") or fullname,
            "type": mod.get("type") or ("exploit" if fullname.startswith("exploit/") else "auxiliary"),
            "rank": RANK_NAMES.get(rank_code, str(rank_code)),
            "rank_code": rank_code,
            "platform": mod.get("platform") or "",
            "arch": mod.get("arch") or "",
            "rport": mod.get("rport"),
            "autofilter_ports": mod.get("autofilter_ports") or [],
            "autofilter_services": mod.get("autofilter_services") or [],
            "targets": targets if isinstance(targets, list) else [],
            "check": bool(mod.get("check", False)),
            "disclosure_date": mod.get("disclosure_date") or "",
            "description": truncate(mod.get("description") or "", 520),
            "references": [str(r) for r in refs[:12]],
            "path": path,
            "module_url": module_url,
            "source": "metasploit",
        }
        for cid in cves:
            bucket = by_cve.setdefault(cid, [])
            if len(bucket) >= max_per_cve:
                continue
            if not any(m["fullname"] == entry["fullname"] for m in bucket):
                bucket.append(entry)
    return by_cve


def normalize_exploitdb_rows(rows: Iterable[dict[str, Any]], max_per_cve: int = 8) -> dict[str, list[dict[str, Any]]]:
    """Index Exploit-DB CSV rows by CVE code."""
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        codes = re.findall(r"CVE-\d{4}-\d{4,}", str(row.get("codes") or ""))
        if not codes:
            continue
        entry = {
            "id": str(row.get("id") or ""),
            "description": truncate(row.get("description") or "", 220),
            "type": row.get("type") or "",
            "platform": row.get("platform") or "",
            "port": row.get("port") or "",
            "date_published": row.get("date_published") or "",
            "verified": str(row.get("verified") or "") in {"1", "true", "True"},
            "path": row.get("file") or "",
            "url": f"https://www.exploit-db.com/exploits/{row.get('id')}",
            "source": "exploitdb",
        }
        for cid in set(codes):
            bucket = by_cve.setdefault(cid, [])
            if len(bucket) >= max_per_cve:
                continue
            if not any(e["id"] == entry["id"] for e in bucket):
                bucket.append(entry)
    return by_cve


def normalize_epss_rows(rows: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        cid = row.get("cve")
        if not cid:
            continue
        try:
            out[cid] = {
                "epss": float(row.get("epss")),
                "percentile": float(row.get("percentile")),
                "date": row.get("date") or "",
            }
        except (TypeError, ValueError):
            continue
    return out


# ---------------------------------------------------------------------------
# Bundled catalog loading
# ---------------------------------------------------------------------------

def catalog_from_intel_dict(data: dict[str, Any]) -> IntelCatalog:
    catalog = IntelCatalog()
    for cve in data.get("cves") or []:
        catalog.add_cve(cve, overwrite=True)
    catalog.kev = dict(data.get("kev") or {})
    catalog.epss = dict(data.get("epss") or {})
    for cid, modules in (data.get("modules") or {}).items():
        for module in modules:
            catalog.add_module(cid, module)
    for cid, entries in (data.get("exploitdb") or {}).items():
        for entry in entries:
            catalog.add_exploitdb(cid, entry)
    catalog.sources = list(data.get("sources") or [])
    catalog.meta = {"scenario": data.get("scenario"), "origin": "demo"}
    return catalog


def load_demo_intel(scenario: str) -> IntelCatalog:
    path = DEMO_DIR / f"{scenario}_intel.json"
    if not path.exists():
        raise CatalogError(f"Unknown demo scenario '{scenario}' (missing {path.name})")
    return catalog_from_intel_dict(_read_json(path))


def load_seed_catalog() -> IntelCatalog:
    if not SEED_PATH.exists():
        return IntelCatalog()
    return catalog_from_intel_dict(_read_json(SEED_PATH))


def load_offline_catalog() -> IntelCatalog:
    """Load the bundled offline catalog, falling back to the seed catalog."""
    catalog = IntelCatalog()
    if OFFLINE_PATH.exists():
        try:
            catalog = catalog_from_intel_dict(_read_gzip_json(OFFLINE_PATH))
        except (OSError, ValueError):
            catalog = IntelCatalog()
    seed = load_seed_catalog()
    catalog.merge(seed, overwrite_cves=True)
    if not catalog.sources:
        catalog.sources = [
            {"name": "nvd", "status": "snapshot", "detail": f"Bundled offline NVD snapshot ({len(catalog.cves)} CVEs)"},
            {"name": "cisa-kev", "status": "snapshot", "detail": f"Bundled CISA KEV snapshot ({len(catalog.kev)} entries)"},
            {"name": "epss", "status": "snapshot", "detail": f"Bundled FIRST EPSS snapshot ({len(catalog.epss)} scores)"},
            {"name": "metasploit", "status": "snapshot", "detail": f"Bundled Metasploit metadata index ({len(catalog.modules)} CVEs)"},
            {"name": "exploitdb", "status": "snapshot", "detail": f"Bundled Exploit-DB index ({len(catalog.exploitdb)} CVEs)"},
        ]
    return catalog


def demo_scenarios() -> list[dict[str, str]]:
    """Metadata for the GUI's demo scenario cards."""
    return [
        {
            "id": "nemesiis",
            "title": "IIS 10.0 on Windows Server 2025 Datacenter",
            "subtitle": "Hijack scenario: NemesIIS (CVE-2026-142748), .NET 4.8.1 stack matching, and a simulated proof of code execution.",
        },
        {
            "id": "linux_web",
            "title": "Apache 2.4.49 + OpenSSH 8.2p1 on Ubuntu 20.04",
            "subtitle": "Second classic: path-traversal RCE (CVE-2021-41773 / CVE-2021-42013) and a noisy OpenSSH CVE set filtered by applicability.",
        },
    ]


# ---------------------------------------------------------------------------
# Optional live enrichment
# ---------------------------------------------------------------------------

def _cache_file(cache_dir: Path, name: str) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir / name


def _cache_read(cache_dir: Path, name: str, max_age_s: float) -> Any | None:
    path = _cache_file(cache_dir, name)
    try:
        if path.exists() and (time.time() - path.stat().st_mtime) <= max_age_s:
            return _read_json(path)
    except (OSError, ValueError):
        return None
    return None


def _cache_write(cache_dir: Path, name: str, data: Any) -> None:
    try:
        path = _cache_file(cache_dir, name)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _http_get_json(url: str, timeout: float, headers: dict[str, str] | None = None) -> Any:
    request = urllib.request.Request(url, headers={
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "application/json",
        **(headers or {}),
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8", errors="replace"))


def fetch_kev(cache_dir: Path | None = None, timeout: float = 15.0, max_age_s: float = 86400) -> tuple[dict[str, dict[str, Any]], str]:
    cache_dir = cache_dir or default_cache_dir()
    cached = _cache_read(cache_dir, "kev_catalog.json", max_age_s)
    if cached is not None:
        return normalize_kev_catalog(cached), "CISA KEV catalog (cached live feed)"
    raw = _http_get_json(KEV_URL, timeout)
    _cache_write(cache_dir, "kev_catalog.json", raw)
    return normalize_kev_catalog(raw), "CISA KEV catalog (live feed)"


def fetch_epss(cve_ids: Iterable[str], cache_dir: Path | None = None, timeout: float = 15.0,
               max_age_s: float = 43200) -> tuple[dict[str, dict[str, Any]], str]:
    cache_dir = cache_dir or default_cache_dir()
    ids = sorted({c for c in cve_ids if c})
    if not ids:
        return {}, "No CVEs to score"
    out: dict[str, dict[str, Any]] = {}
    for start in range(0, len(ids), 100):
        chunk = ids[start:start + 100]
        key = hashlib.sha1(",".join(chunk).encode("utf-8")).hexdigest()[:16]
        cached = _cache_read(cache_dir, f"epss_{key}.json", max_age_s)
        if cached is None:
            query = urllib.parse.quote(",".join(chunk), safe=",")
            raw = _http_get_json(f"{EPSS_API}?cve={query}", timeout)
            _cache_write(cache_dir, f"epss_{key}.json", raw)
        else:
            raw = cached
        out.update(normalize_epss_rows(raw.get("data") or []))
    return out, f"FIRST EPSS API ({len(out)} scores)"


def fetch_nvd_for_cpes(cpes: Iterable[str], cache_dir: Path | None = None, timeout: float = 25.0,
                       max_age_s: float = 86400, max_cpes: int = 6,
                       api_key: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch NVD records for each CPE via the 2.0 ``virtualMatchString`` parameter.

    Returns ``(normalized_cves, detail)``. Failures are collected in ``detail['errors']``
    so the caller can fall back to snapshots without aborting the scan.
    """
    cache_dir = cache_dir or default_cache_dir()
    api_key = api_key or os.environ.get("NVD_API_KEY")
    unique = sorted({c for c in cpes if c})[:max_cpes]
    collected: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    fetched = 0
    for index, cpe in enumerate(unique):
        key = hashlib.sha1(cpe.encode("utf-8")).hexdigest()[:16]
        cache_name = f"nvd_{key}.json"
        raw = _cache_read(cache_dir, cache_name, max_age_s)
        if raw is None:
            if index > 0 and not api_key:
                time.sleep(6.1)  # NVD public rate limit: 5 requests / 30 seconds
            params = urllib.parse.urlencode({"virtualMatchString": cpe, "resultsPerPage": 500})
            try:
                raw = _http_get_json(f"{NVD_API}?{params}", timeout, {"apiKey": api_key} if api_key else None)
                _cache_write(cache_dir, cache_name, raw)
                fetched += 1
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, OSError) as exc:
                errors.append(f"{cpe}: {exc}")
                continue
        for item in raw.get("vulnerabilities") or []:
            normalized = normalize_nvd_cve(item)
            if normalized and normalized["id"] not in collected:
                collected[normalized["id"]] = normalized
    detail = {
        "cpes_requested": unique,
        "cpes_succeeded": len(unique) - len(errors),
        "records": len(collected),
        "fetched_live": fetched,
        "errors": errors,
    }
    return list(collected.values()), detail
