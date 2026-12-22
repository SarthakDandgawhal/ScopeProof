"""Stack-aware CVE assessment, exploit-module applicability, and priority scoring."""

from __future__ import annotations

import re
from typing import Any

from .catalog import IntelCatalog
from .constants import PRODUCT_KEYWORDS
from .cpe import evaluate_cve_configurations, parse_cpe
from .util import clamp, round1, severity_from_cvss, truncate


# ---------------------------------------------------------------------------
# Priority scoring
# ---------------------------------------------------------------------------

def compute_priority(cvss: Any, epss: Any, kev: bool, has_applicable_module: bool) -> float:
    """Transparent 0-100 prioritisation score.

    Base = CVSS * 6 + 8, plus EPSS probability * 10, plus 14 for CISA KEV,
    plus 10 when an applicable/likely Metasploit exploit module exists.
    Capped at 100. This intentionally favors confirmed, actively exploited,
    weaponized findings over raw CVSS alone.
    """
    try:
        cvss_value = float(cvss or 0.0)
    except (TypeError, ValueError):
        cvss_value = 0.0
    try:
        epss_value = float(epss or 0.0)
    except (TypeError, ValueError):
        epss_value = 0.0
    score = cvss_value * 6.0 + 8.0 + epss_value * 10.0
    if kev:
        score += 14.0
    if has_applicable_module:
        score += 10.0
    return round1(clamp(score, 0.0, 100.0))


def _priority_label(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 40.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"


# ---------------------------------------------------------------------------
# CVE assessment
# ---------------------------------------------------------------------------

def _asset_summary(assets: list[dict[str, str]]) -> str:
    labels: list[str] = []
    for asset in assets:
        parsed = parse_cpe(asset.get("cpe"))
        if parsed:
            labels.append(f"{parsed.vendor}:{parsed.product}:{parsed.version}")
    return ", ".join(labels)


def _criteria_summary(targets: list[str], limit: int = 4) -> str:
    if not targets:
        return "no vulnerable CPE criteria"
    if len(targets) <= limit:
        return ", ".join(targets)
    return ", ".join(targets[:limit]) + f" (+{len(targets) - limit} more)"


def assess_cve_against_assets(cve: dict[str, Any], assets: list[dict[str, str]]) -> dict[str, Any]:
    """Evaluate one CVE against an asset stack and produce rationale text."""
    result = evaluate_cve_configurations(cve, assets)
    status = result["status"]
    matched_cpes = result.get("matched_cpes") or []

    if status == "confirmed":
        first = matched_cpes[0] if matched_cpes else (assets[0]["cpe"] if assets else "the detected stack")
        more = f" (+{len(matched_cpes) - 1} more)" if len(matched_cpes) > 1 else ""
        rationale = (
            f"Confirmed: NVD configuration {result['matched_config']} is satisfied with "
            f"version-specific criteria for {first}{more}."
        )
    elif status == "potential":
        rationale = (
            "Partial match: the vulnerable component matches, but a required platform/context "
            "CPE (for example OS or runtime) was not confirmed."
        )
    else:
        rationale = (
            "Not applicable: version/platform mismatch. NVD criteria target "
            f"{_criteria_summary(result.get('criteria_targets') or [])}; detected "
            f"{_asset_summary(assets) or 'no matching CPE'}."
        )

    result["rationale"] = rationale
    return result


def _build_risk_factors(cve: dict[str, Any], kev: dict[str, Any] | None, epss: dict[str, Any] | None,
                        modules: list[dict[str, Any]], exploitdb: list[dict[str, Any]],
                        applicability: str) -> list[str]:
    factors: list[str] = []
    if kev:
        factors.append("CISA KEV: known exploited in the wild")
    if any(m.get("type") == "exploit" and m.get("applicability") in {"applicable", "likely"} for m in modules):
        factors.append("Metasploit exploit module applicable/likely")
    if exploitdb:
        factors.append(f"Exploit-DB reference available ({len(exploitdb)})")
    if applicability == "confirmed":
        factors.append("Confirmed by NVD CPE configuration")
    if epss:
        factors.append(f"EPSS {epss.get('epss', 0) * 100:.1f}% ({epss.get('percentile', 0) * 100:.1f}th percentile)")
    return factors


def _sources_for(cve: dict[str, Any], kev: bool, epss: bool, modules: bool, edb: bool) -> list[str]:
    sources = {"nvd"}
    if kev:
        sources.add("cisa-kev")
    if epss:
        sources.add("epss")
    if modules:
        sources.add("metasploit")
    if edb:
        sources.add("exploitdb")
    return sorted(sources)


def build_cve_record(cve: dict[str, Any], evaluation: dict[str, Any], catalog: IntelCatalog,
                     service: dict[str, Any], host: dict[str, Any]) -> dict[str, Any]:
    cid = cve["id"]
    applicability = "confirmed" if evaluation["status"] == "confirmed" else "potential"
    kev = catalog.kev.get(cid)
    epss = catalog.epss.get(cid)
    modules: list[dict[str, Any]] = []
    for module in catalog.modules.get(cid, []):
        enriched = assess_module(module, cve, service, host, applicability)
        if enriched:
            modules.append(enriched)
    modules.sort(key=lambda m: (-int(m.get("score") or 0), m.get("fullname", "")))
    edb = list(catalog.exploitdb.get(cid, []))

    cvss = float(cve.get("cvss") or 0.0)
    severity = str(cve.get("severity") or "").upper() or severity_from_cvss(cvss) or "UNKNOWN"
    has_applicable_module = any(
        m.get("type") == "exploit" and m.get("applicability") in {"applicable", "likely"} for m in modules
    )
    priority = compute_priority(cvss, (epss or {}).get("epss"), bool(kev), has_applicable_module)

    references = []
    for ref in cve.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            references.append({"url": ref["url"], "tags": ref.get("tags") or []})
        elif isinstance(ref, str) and ref.startswith("http"):
            references.append({"url": ref, "tags": []})

    record: dict[str, Any] = {
        "id": cid,
        "description": cve.get("description", ""),
        "published": cve.get("published", ""),
        "cvss": cvss,
        "severity": severity,
        "vector": cve.get("vector", ""),
        "attack_vector": cve.get("attack_vector", ""),
        "cwe": list(cve.get("cwe") or []),
        "applicability": applicability,
        "confidence": "high" if applicability == "confirmed" else "medium",
        "rationale": evaluation["rationale"],
        "matched_cpes": list(evaluation.get("matched_cpes") or []) if applicability == "confirmed" else [],
        "matched_configs": [evaluation["matched_config"]] if applicability == "confirmed" and evaluation.get("matched_config") is not None else [],
        "via": evaluation.get("via") or "context",
        "kev": kev,
        "epss": epss,
        "exploit_modules": modules,
        "exploitdb": edb,
        "sources": _sources_for(cve, bool(kev), bool(epss), bool(modules), bool(edb)),
        "priority_score": priority,
        "priority_label": _priority_label(priority),
        "risk_factors": _build_risk_factors(cve, kev, epss, modules, edb, applicability),
        "references": references,
    }
    return record


def _rejected_record(cve: dict[str, Any], evaluation: dict[str, Any], catalog: IntelCatalog) -> dict[str, Any]:
    cid = cve["id"]
    cvss = float(cve.get("cvss") or 0.0)
    return {
        "id": cid,
        "cvss": cvss,
        "severity": str(cve.get("severity") or "").upper() or severity_from_cvss(cvss),
        "kev": cid in catalog.kev,
        "module_count": len(catalog.modules.get(cid, [])),
        "reason": evaluation["rationale"],
        "description": truncate(cve.get("description", ""), 320),
    }


def _rejection_relevance(criteria_targets: list[str], detected_products: set[str]) -> int:
    """Prefer rejected CVEs for the detected product over unrelated catalog entries."""
    score = 0
    for target in criteria_targets:
        for product in detected_products:
            if target == product or target.startswith(product + ":"):
                score += 1
                break
    return score


# ---------------------------------------------------------------------------
# Exploit-module applicability
# ---------------------------------------------------------------------------

def _contains_keyword(text: str, keyword: str) -> bool:
    kw = keyword.lower().strip()
    if not kw:
        return False
    if len(kw) <= 4 or " " not in kw and len(kw) <= 5:
        return re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text) is not None
    return kw in text


def _product_match(module: dict[str, Any], service: dict[str, Any]) -> tuple[str, list[str]]:
    product = str(service.get("product") or "").strip().lower()
    if not product or product == "unknown":
        return "unknown", []
    keywords = PRODUCT_KEYWORDS.get(product)
    if not keywords:
        words = [w for w in re.split(r"[^a-z0-9.]+", product) if len(w) >= 4 and w not in {"microsoft", "server", "service"}]
        keywords = tuple(words[:3])
    if not keywords:
        return "unknown", []
    text = " ".join([
        str(module.get("fullname") or ""),
        str(module.get("name") or ""),
        str(module.get("path") or ""),
    ]).lower()
    hits = [kw for kw in keywords if _contains_keyword(text, kw)]
    return ("match" if hits else "mismatch"), hits


def _platform_match(module: dict[str, Any], host_platform: str) -> tuple[str, str]:
    raw = str(module.get("platform") or "").strip().lower()
    target = str(host_platform or "unknown").strip().lower()
    if not raw:
        return "unknown", ""
    tokens = [t for t in re.split(r"[,\s/]+", raw) if t]
    if not target or target == "unknown":
        return "unknown", raw
    if any(t in {"multi", "all", target} for t in tokens):
        return "match", raw
    if target == "linux" and any(t in {"unix", "linux", "bsd"} for t in tokens):
        return "match", raw
    if target == "windows" and "windows" in tokens:
        return "match", raw
    if target == "macos" and any(t in {"osx", "macos", "unix"} for t in tokens):
        return "match", raw
    return "mismatch", raw


def _port_match(module: dict[str, Any], service: dict[str, Any]) -> bool:
    port = int(service.get("port") or 0)
    svc = str(service.get("service") or "").lower()
    rport = module.get("rport")
    try:
        if rport is not None and int(rport) == port:
            return True
    except (TypeError, ValueError):
        pass
    ports: list[int] = []
    for value in module.get("autofilter_ports") or []:
        try:
            ports.append(int(value))
        except (TypeError, ValueError):
            continue
    if port in ports:
        return True
    services = {str(s).lower() for s in (module.get("autofilter_services") or [])}
    return svc in services


def assess_module(module: dict[str, Any], cve: dict[str, Any], service: dict[str, Any],
                  host: dict[str, Any], cve_applicability: str) -> dict[str, Any]:
    """Score one Metasploit module against a fingerprinted service and CVE."""
    fullname = module.get("fullname") or ""
    mtype = str(module.get("type") or "exploit").lower()
    port_match = _port_match(module, service)
    platform_match, platform_raw = _platform_match(module, str(service.get("platform") or host.get("platform") or ""))
    product_match, product_hits = _product_match(module, service)
    has_check = bool(module.get("check"))

    reasons: list[str] = []
    if port_match:
        reasons.append(f"Port {service.get('port')} matches module port/service filter")
    else:
        reasons.append(f"Module targets port {module.get('rport') or 'n/a'}; detected port {service.get('port')}")
    if platform_match == "match":
        reasons.append(f"Platform matches ({platform_raw})")
    elif platform_match == "mismatch":
        reasons.append(f"Platform mismatch (module: {platform_raw}; target: {service.get('platform')})")
    else:
        reasons.append("Module platform is not constrained or could not be compared")
    if product_match == "match":
        reasons.append("Module title/path references the detected product")
    elif product_match == "mismatch":
        reasons.append("Module title/path does not reference the detected product")
    else:
        reasons.append("Product hint unavailable; relies on CVE applicability")
    if mtype == "exploit":
        reasons.append("Module implements a safe check() routine" if has_check else "No safe check() routine; manual validation required")
    else:
        reasons.append("Auxiliary/scanner module — useful for validation, not an exploitation payload")

    if mtype != "exploit":
        applicability = "auxiliary"
    elif not port_match or platform_match == "mismatch":
        applicability = "unlikely"
    elif cve_applicability == "confirmed" and product_match == "match" and has_check:
        applicability = "applicable"
    elif cve_applicability == "confirmed" and platform_match in {"match", "unknown"} and product_match in {"match", "unknown"}:
        applicability = "likely"
    elif cve_applicability == "potential" and port_match and platform_match in {"match", "unknown"} and product_match == "match":
        applicability = "review"
        reasons.append("CVE applicability is potential — confirm the platform/runtime context before use")
    else:
        applicability = "unlikely"

    rank_code = int(module.get("rank_code") or 0)
    score = 50.0 + (rank_code / 600.0) * 25.0
    score += 8.0 if has_check else 0.0
    score += 7.0 if port_match else 0.0
    score += 5.0 if platform_match == "match" else (2.0 if platform_match == "unknown" else 0.0)
    score += 3.0 if product_match == "match" else 0.0
    if cve_applicability != "confirmed":
        score = min(score, 68.0)
    if mtype != "exploit":
        score = min(score, 45.0)
    score_int = int(round(clamp(score, 0.0, 100.0)))

    path = str(module.get("path") or "").lstrip("/")
    if not path:
        path = f"modules/exploits/{fullname.split('/', 1)[-1]}.rb"
    module_url = module.get("module_url") or f"https://github.com/rapid7/metasploit-framework/blob/master/{path}"

    return {
        "fullname": fullname,
        "name": module.get("name") or fullname,
        "type": mtype,
        "rank": module.get("rank") or "Normal",
        "rank_code": rank_code,
        "platform": module.get("platform") or "",
        "arch": module.get("arch") or "",
        "rport": module.get("rport"),
        "autofilter_ports": list(module.get("autofilter_ports") or []),
        "autofilter_services": list(module.get("autofilter_services") or []),
        "targets": list(module.get("targets") or []),
        "check": has_check,
        "disclosure_date": module.get("disclosure_date") or "",
        "description": truncate(module.get("description") or "", 520),
        "references": list(module.get("references") or [])[:12],
        "path": path,
        "module_url": module_url,
        "source": module.get("source") or "metasploit",
        "port_match": port_match,
        "platform_match": platform_match,
        "product_match": product_match,
        "applicability": applicability,
        "reasons": reasons,
        "score": score_int,
        "cve_applicability": cve_applicability,
    }


# ---------------------------------------------------------------------------
# Service and host correlation
# ---------------------------------------------------------------------------

def correlate_service(service: dict[str, Any], host: dict[str, Any], catalog: IntelCatalog) -> dict[str, Any]:
    cpes = list(service.get("cpes") or [])
    roles = {c.get("role") for c in cpes}
    service["cves"] = []
    service["exploit_modules"] = []
    service["excluded_cves"] = []
    service["excluded_count"] = 0
    service["risk_score"] = 0.0
    service["risk_label"] = "none"
    service.setdefault("notes", [])

    # OS-only services (SMB, RDP, WinRM without a product CPE) are not matched against
    # application CVEs; there is no service/stack component to correlate yet.
    if not (roles & {"service", "stack"}):
        return service

    if any(c.get("role") == "stack" for c in cpes):
        inferred = [c.get("cpe") for c in cpes if c.get("role") == "stack"]
        note = f"Runtime stack CPE ({', '.join(inferred)}) is inferred from the OS hint, not directly fingerprinted."
        if note not in service["notes"]:
            service["notes"].append(note)

    detected_products: set[str] = set()
    for asset in cpes:
        parsed = parse_cpe(asset.get("cpe"))
        if parsed:
            detected_products.add(parsed.product_key)

    matched: list[dict[str, Any]] = []
    rejected: list[tuple[int, dict[str, Any]]] = []
    for cve in catalog.cves.values():
        evaluation = assess_cve_against_assets(cve, cpes)
        if evaluation["status"] in {"confirmed", "potential"}:
            matched.append(build_cve_record(cve, evaluation, catalog, service, host))
        else:
            relevance = _rejection_relevance(evaluation.get("criteria_targets") or [], detected_products)
            rejected.append((relevance, _rejected_record(cve, evaluation, catalog)))

    matched.sort(key=lambda c: (-c["priority_score"], -c["cvss"], c["id"]))
    service["cves"] = matched

    rejected.sort(key=lambda item: (-item[0], not item[1]["kev"], -item[1]["cvss"], item[1]["id"]))
    service["excluded_count"] = len(rejected)
    service["excluded_cves"] = [record for _, record in rejected[:5]]

    unique_modules: dict[str, dict[str, Any]] = {}
    for cve in matched:
        for module in cve.get("exploit_modules") or []:
            fullname = module["fullname"]
            entry = dict(module)
            entry["cve"] = cve["id"]
            existing = unique_modules.get(fullname)
            if existing is None or (entry["applicability"] in {"applicable", "likely"} and existing["applicability"] not in {"applicable", "likely"}):
                unique_modules[fullname] = entry
    service["exploit_modules"] = sorted(
        unique_modules.values(),
        key=lambda m: (-(m["type"] == "exploit" and m["applicability"] in {"applicable", "likely"}), -m.get("score", 0), m["fullname"]),
    )

    if matched:
        service["risk_score"] = round1(max(c["priority_score"] for c in matched))
        service["risk_label"] = _priority_label(service["risk_score"])
    return service


def correlate_host(host: dict[str, Any], catalog: IntelCatalog) -> dict[str, Any]:
    for service in host.get("services") or []:
        correlate_service(service, host, catalog)
    return host


def compute_summary(host: dict[str, Any], exploitation: dict[str, Any] | None = None,
                    elapsed_ms: int = 0, mode: str = "live") -> dict[str, Any]:
    services = host.get("services") or []
    all_cves = [c for s in services for c in (s.get("cves") or [])]
    unique_modules: dict[str, dict[str, Any]] = {}
    for service in services:
        for module in service.get("exploit_modules") or []:
            unique_modules.setdefault(module["fullname"], module)
    applicable = [
        m for m in unique_modules.values()
        if m.get("type") == "exploit" and m.get("applicability") in {"applicable", "likely"}
    ]
    top = max(all_cves, key=lambda c: (c.get("priority_score", 0), c.get("cvss", 0)), default=None)
    risk = round1(max([float(s.get("risk_score") or 0.0) for s in services] or [0.0]))
    attempts = (exploitation or {}).get("attempts") or []
    return {
        "open_ports": len(services),
        "services": len(services),
        "cves_total": len(all_cves),
        "cves_confirmed": sum(1 for c in all_cves if c.get("applicability") == "confirmed"),
        "cves_potential": sum(1 for c in all_cves if c.get("applicability") == "potential"),
        "kev_count": sum(1 for c in all_cves if c.get("kev")),
        "exploit_modules": len(unique_modules),
        "applicable_modules": len(applicable),
        "proofs_attempted": len(attempts),
        "proofs_succeeded": sum(1 for a in attempts if a.get("status") == "succeeded"),
        "proofs_simulated": sum(1 for a in attempts if a.get("simulated")),
        "risk_score": risk,
        "risk_label": _priority_label(risk),
        "top_cve": ({
            "id": top["id"],
            "cvss": top["cvss"],
            "priority_score": top["priority_score"],
            "applicability": top["applicability"],
            "kev": bool(top.get("kev")),
        } if top else None),
        "elapsed_ms": int(elapsed_ms),
        "mode": mode,
    }
