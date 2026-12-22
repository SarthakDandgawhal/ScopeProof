"""End-to-end workflow orchestration: discover, fingerprint, correlate, assess, prove."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from .catalog import (
    CatalogError,
    IntelCatalog,
    default_cache_dir,
    fetch_epss,
    fetch_kev,
    fetch_nvd_for_cpes,
    load_demo_intel,
    load_offline_catalog,
)
from .constants import LEGAL_NOTICE, SCHEMA_VERSION, TOOL_NAME, VERSION
from .discovery import discover_ports, parse_ports
from .exploit import (
    attempt_live_proof,
    attempt_simulated_proof,
    build_proof_command,
    generate_msf_resource,
)
from .fingerprint import (
    build_service_cpes,
    fingerprint_service,
    infer_os_hint,
    os_to_cpe,
)
from .matching import compute_summary, correlate_host
from .scenarios import build_demo_host, get_scenario
from .targets import (
    AuthorizationError,
    ValidationError,
    resolve_target,
    validate_target,
)
from .util import clamp, iso_now, make_scan_id, truncate

PIPELINE_STEPS = (
    ("discover", "Port discovery"),
    ("fingerprint", "Service fingerprinting"),
    ("correlate", "Multi-source correlation"),
    ("assess", "Applicability assessment"),
    ("prove", "Proof of execution"),
)


def _step(step: str, label: str, detail: str, duration_ms: int = 0) -> dict[str, Any]:
    return {"step": step, "label": label, "detail": detail, "duration_ms": int(duration_ms)}


def _not_requested() -> dict[str, Any]:
    return {"requested": False, "attempted": False, "simulated": False, "status": "not_requested", "attempts": []}


def _audit(events: list[dict[str, Any]], event: str, **fields: Any) -> None:
    events.append({"ts": iso_now(), "event": event, **fields})


def _base_report(scan_id: str, generated_at: str, mode: str, authorization: dict[str, Any],
                 target: dict[str, Any], host: dict[str, Any], exploitation: dict[str, Any],
                 sources: list[dict[str, Any]], warnings: list[str], audit: list[dict[str, Any]],
                 pipeline: list[dict[str, Any]], started: float) -> dict[str, Any]:
    elapsed_ms = int((time.time() - started) * 1000)
    summary = compute_summary(host, exploitation, elapsed_ms, mode)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": VERSION},
        "scan_id": scan_id,
        "generated_at": generated_at,
        "mode": mode,
        "legal_notice": LEGAL_NOTICE,
        "authorization": authorization,
        "target": target,
        "host": host,
        "summary": summary,
        "exploitation": exploitation,
        "sources": sources,
        "warnings": warnings,
        "audit": audit,
        "pipeline": pipeline,
    }


# ---------------------------------------------------------------------------
# Simulated demo
# ---------------------------------------------------------------------------

def run_demo(scenario: str = "nemesiis", exploit: bool = True) -> dict[str, Any]:
    """Run a bundled scenario end-to-end without opening a socket."""
    started = time.time()
    generated_at = iso_now()
    scan_id = make_scan_id("demo")
    try:
        spec = get_scenario(scenario)
    except KeyError as exc:
        raise CatalogError(f"Unknown demo scenario '{scenario}'. Available: nemesiis, linux_web.") from exc

    catalog = load_demo_intel(scenario)
    target, host = build_demo_host(scenario)
    audit: list[dict[str, Any]] = []
    _audit(audit, "demo_start", scenario=scenario, simulated=True)

    t0 = time.time()
    tested = int(spec.get("ports_tested") or 100)
    discover_ms = int((time.time() - t0) * 1000)

    t0 = time.time()
    services = host["services"]
    fingerprint_ms = int((time.time() - t0) * 1000)

    t0 = time.time()
    correlate_host(host, catalog)
    correlate_ms = int((time.time() - t0) * 1000)
    total_cves = sum(len(s.get("cves") or []) for s in services)
    _audit(audit, "demo_correlated", services=len(services), cves=total_cves)

    exploitation = _not_requested()
    prove_detail = "Not requested"
    prove_ms = 0
    if exploit:
        partial = {"host": host, "target": target}
        attempt = attempt_simulated_proof(partial)
        if attempt:
            exploitation = {
                "requested": True,
                "attempted": True,
                "simulated": True,
                "status": attempt["status"],
                "attempts": [attempt],
            }
            prove_detail = "Simulated check + canary (no packets sent)"
            prove_ms = int(attempt.get("duration_ms") or 0)
            _audit(audit, "demo_proof_simulated", cve=attempt["cve"], module=attempt["module"])
        else:
            exploitation = {"requested": True, "attempted": False, "simulated": False, "status": "skipped", "attempts": []}
            prove_detail = "No applicable checked module"

    pipeline = [
        _step("discover", "Port discovery", f"{tested} ports tested", discover_ms),
        _step("fingerprint", "Service fingerprinting", f"{len(services)} open services", fingerprint_ms),
        _step("correlate", "Multi-source correlation", f"{len(catalog.cves)} CVEs evaluated", correlate_ms),
        _step("assess", "Applicability assessment", "Stack-aware NVD CPE + module matching", 0),
        _step("prove", "Proof of execution", prove_detail, prove_ms),
    ]

    authorization = {
        "attested": True,
        "scope": "single-host",
        "exploit_opt_in": bool(exploit),
        "simulated": True,
        "note": "Bundled fixture; no network traffic was generated.",
    }
    warnings = [
        f"SIMULATED FIXTURE: scan data is bundled for demonstration; no packets were sent to {target.get('ip')} "
        "(TEST-NET-1, reserved for documentation).",
    ]
    if target.get("os_hint"):
        warnings.append(
            f"OS hint '{target['os_hint']}' comes from lab metadata; unauthenticated remote OS detection is not guaranteed."
        )
    if spec.get("fingerprint_note"):
        warnings.append(spec["fingerprint_note"])
    warnings.append(LEGAL_NOTICE)

    return _base_report(
        scan_id, generated_at, "simulated", authorization, target, host, exploitation,
        list(catalog.sources), warnings, audit, pipeline, started,
    )


# ---------------------------------------------------------------------------
# Live scan
# ---------------------------------------------------------------------------

def _most_common_platform(services: list[dict[str, Any]]) -> str:
    counts: dict[str, int] = {}
    for service in services:
        platform = str(service.get("platform") or "unknown")
        if platform != "unknown":
            counts[platform] = counts.get(platform, 0) + 1
    if not counts:
        return "unknown"
    return max(counts.items(), key=lambda item: item[1])[0]


def _offline_sources(catalog: IntelCatalog, offline_mode: bool, live: dict[str, Any]) -> list[dict[str, Any]]:
    base_counts = catalog.meta.get("base_counts") or catalog.counts()
    status_bundled = "offline" if offline_mode else "snapshot"
    prefix = "Offline mode: bundled" if offline_mode else "Bundled"

    nvd_live = live.get("nvd") or {}
    if nvd_live.get("ok"):
        nvd = {
            "name": "nvd",
            "status": "ok",
            "detail": f"NVD 2.0 API live ({nvd_live.get('records', 0)} records for {nvd_live.get('cpes_succeeded', 0)} CPEs)",
        }
        if nvd_live.get("errors"):
            nvd["detail"] += f"; {len(nvd_live['errors'])} CPE request(s) failed"
    else:
        detail = f"{prefix} NVD snapshot ({base_counts.get('cves', len(catalog.cves))} CVEs)"
        if nvd_live.get("error"):
            detail += f"; live NVD request failed ({truncate(nvd_live['error'], 120)})"
        nvd = {"name": "nvd", "status": status_bundled, "detail": detail}

    kev_live = live.get("kev") or {}
    if kev_live.get("ok"):
        kev = {"name": "cisa-kev", "status": "ok", "detail": f"CISA KEV live feed ({len(catalog.kev)} entries)"}
    else:
        detail = f"{prefix} CISA KEV snapshot ({len(catalog.kev)} entries)"
        if kev_live.get("error"):
            detail += f"; live feed failed ({truncate(kev_live['error'], 100)})"
        kev = {"name": "cisa-kev", "status": status_bundled, "detail": detail}

    epss_live = live.get("epss") or {}
    if epss_live.get("ok"):
        epss = {"name": "epss", "status": "ok", "detail": f"FIRST EPSS API ({epss_live.get('scores', len(catalog.epss))} scores)"}
    else:
        detail = f"{prefix} FIRST EPSS snapshot ({len(catalog.epss)} scores)"
        if epss_live.get("error"):
            detail += f"; live API failed ({truncate(epss_live['error'], 100)})"
        epss = {"name": "epss", "status": status_bundled, "detail": detail}

    counts = catalog.counts()
    msf = {
        "name": "metasploit",
        "status": "snapshot",
        "detail": f"Bundled Rapid7 metadata index ({counts['modules']} modules across {counts['module_cves']} CVEs)",
    }
    edb = {
        "name": "exploitdb",
        "status": "snapshot",
        "detail": f"Bundled Exploit-DB index ({counts['exploitdb']} entries across {counts['exploitdb_cves']} CVEs)",
    }
    return [nvd, kev, epss, msf, edb]


def run_scan(target: str, ports: str = "top100", os_hint: str | None = None,
             offline: bool = False, authorized: bool = False, timeout: float = 1.5,
             workers: int = 200, exploit: bool = False, exploit_cve: str | None = None,
             canary_host: str | None = None, canary_port: int = 8888,
             allow_public_exploit: bool = False, msfconsole: str = "msfconsole",
             cache_dir: Any = None, nvd_api_key: str | None = None,
             runner: Callable[..., tuple[int, str]] | None = None) -> dict[str, Any]:
    """Run the complete workflow against one authorized host."""
    if not authorized:
        raise AuthorizationError(
            "Live scans require explicit authorization attestation. Use --authorized (CLI) or tick the authorization checkbox (GUI)."
        )
    spec = validate_target(target)
    port_list = parse_ports(ports)
    timeout = float(clamp(float(timeout), 0.2, 10.0))
    workers = int(clamp(int(workers), 1, 500))
    if exploit and not exploit_cve:
        raise ValidationError("--exploit requires --exploit-cve CVE-YYYY-NNNN so the proof target is explicit.")
    if exploit_cve:
        exploit_cve = str(exploit_cve).strip().upper()

    started = time.time()
    generated_at = iso_now()
    scan_id = make_scan_id("scan")
    audit: list[dict[str, Any]] = []
    _audit(audit, "scan_start", target=spec.input, ports_spec=str(ports), offline=bool(offline), exploit=bool(exploit))

    # 1. Port discovery -----------------------------------------------------
    t0 = time.time()
    ip = resolve_target(spec)
    open_ports = discover_ports(ip, port_list, timeout=timeout, workers=workers)
    discover_ms = int((time.time() - t0) * 1000)
    _audit(audit, "ports_discovered", tested=len(port_list), open=len(open_ports), ports=open_ports[:64])

    # 2. Fingerprinting -----------------------------------------------------
    t0 = time.time()
    services: list[dict[str, Any]] = []
    if open_ports:
        max_workers = max(1, min(8, len(open_ports)))
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sp-fp") as pool:
            futures = [pool.submit(fingerprint_service, ip, port, timeout, os_hint) for port in open_ports]
            for future in futures:
                try:
                    services.append(future.result())
                except Exception:  # defensive: one odd service must not abort the scan
                    continue
        services.sort(key=lambda s: s["port"])
    host_os_hint = os_hint
    if not host_os_hint and services:
        host_os_hint = infer_os_hint(services)
        if host_os_hint:
            # Rebuild CPE stacks with the inferred hint so versioned banners can add an OS CPE.
            for service in services:
                build_service_cpes(service, host_os_hint)
    _, os_platform = os_to_cpe(host_os_hint)
    host_platform = os_platform if os_platform != "unknown" else _most_common_platform(services)
    host = {
        "hostname": spec.hostname,
        "ip": ip,
        "os_hint": host_os_hint,
        "platform": host_platform,
        "services": services,
    }
    fingerprint_ms = int((time.time() - t0) * 1000)
    _audit(audit, "fingerprinted", services=len(services))

    # 3. Multi-source correlation ------------------------------------------
    t0 = time.time()
    catalog = load_offline_catalog()
    base_counts = catalog.counts()
    catalog.meta["base_counts"] = base_counts
    live: dict[str, Any] = {}
    live_ok = False
    attempted_online = False
    if not offline and services:
        attempted_online = True
        cache = cache_dir or default_cache_dir()
        service_cpes = sorted({
            c["cpe"] for s in services for c in (s.get("cpes") or [])
            if c.get("role") in {"service", "stack"}
        })
        if service_cpes:
            try:
                records, nvd_detail = fetch_nvd_for_cpes(service_cpes, cache_dir=cache, api_key=nvd_api_key, max_cpes=4)
                if records:
                    for record in records:
                        catalog.add_cve(record, overwrite=True)
                ok = nvd_detail.get("cpes_succeeded", 0) > 0
                live["nvd"] = {"ok": ok, "records": len(records), "cpes_succeeded": nvd_detail.get("cpes_succeeded", 0),
                               "errors": nvd_detail.get("errors") or []}
                if not ok and nvd_detail.get("errors"):
                    live["nvd"]["error"] = nvd_detail["errors"][0]
                live_ok = live_ok or ok
            except Exception as exc:  # network, parsing, or rate-limit failure
                live["nvd"] = {"ok": False, "error": str(exc)}
        try:
            kev, _ = fetch_kev(cache_dir=cache)
            catalog.kev.update(kev)
            live["kev"] = {"ok": True, "entries": len(kev)}
            live_ok = True
        except Exception as exc:
            live["kev"] = {"ok": False, "error": str(exc)}

    correlate_host(host, catalog)
    _audit(audit, "correlated", cves_evaluated=len(catalog.cves), matched=sum(len(s.get("cves") or []) for s in services))

    if attempted_online:
        matched_ids = [c["id"] for s in services for c in (s.get("cves") or [])]
        if matched_ids:
            try:
                epss, _ = fetch_epss(matched_ids, cache_dir=cache_dir or default_cache_dir())
                if epss:
                    catalog.epss.update(epss)
                    correlate_host(host, catalog)
                    live["epss"] = {"ok": True, "scores": len(epss)}
                    live_ok = True
                else:
                    live["epss"] = {"ok": False, "error": "no scores returned"}
            except Exception as exc:
                live["epss"] = {"ok": False, "error": str(exc)}
    correlate_ms = int((time.time() - t0) * 1000)

    mode = "offline" if offline or (attempted_online and not live_ok) else "live"
    sources = _offline_sources(catalog, offline, live)

    # 4. Applicability assessment is computed inside correlate_host.
    # 5. Opt-in, check-gated proof -----------------------------------------
    exploitation = _not_requested()
    prove_detail = "Not requested"
    prove_ms = 0
    if exploit:
        partial = {
            "host": host,
            "target": {"input": spec.input, "ip": ip, "hostname": spec.hostname, "os_hint": host_os_hint},
        }
        attempt = attempt_live_proof(
            partial, exploit_cve or "", canary_host=canary_host, canary_port=canary_port,
            timeout=max(30.0, timeout * 20), allow_public=allow_public_exploit,
            msfconsole=msfconsole, runner=runner,
        )
        exploitation = {
            "requested": True,
            "attempted": True,
            "simulated": False,
            "status": attempt["status"],
            "attempts": [attempt],
        }
        prove_detail = f"Live check-gated proof: {attempt['status']}"
        prove_ms = int(attempt.get("duration_ms") or 0)
        _audit(audit, "proof_attempted", cve=exploit_cve, module=attempt.get("module"), status=attempt["status"])

    pipeline = [
        _step("discover", "Port discovery", f"{len(port_list)} ports tested", discover_ms),
        _step("fingerprint", "Service fingerprinting", f"{len(services)} open services", fingerprint_ms),
        _step("correlate", "Multi-source correlation", f"{len(catalog.cves)} CVEs evaluated", correlate_ms),
        _step("assess", "Applicability assessment", "Stack-aware NVD CPE + module matching", 0),
        _step("prove", "Proof of execution", prove_detail, prove_ms),
    ]

    warnings: list[str] = []
    if not services:
        warnings.append("No open TCP ports were discovered in the selected range.")
    if not os_hint:
        warnings.append(
            "No OS hint supplied; OS/runtime context CPEs are inferred only where banners provide evidence, "
            "so some CVEs may be marked potential rather than confirmed."
        )
    if any(c.get("role") == "stack" for s in services for c in (s.get("cpes") or [])):
        warnings.append(
            "Runtime CPEs inferred from OS hints are marked 'inference' in the asset stack; confirm patch level before acting on stack-matched CVEs."
        )
    if mode == "offline":
        if offline:
            warnings.append("Offline correlation used the bundled catalog only; results may omit CVEs published outside the snapshot.")
        elif attempted_online:
            warnings.append("Live intelligence requests failed or were unavailable; fell back to the bundled offline catalog.")
    warnings.append(LEGAL_NOTICE)

    authorization = {
        "attested": True,
        "scope": "single-host",
        "exploit_opt_in": bool(exploit),
        "simulated": False,
        "note": "Operator attested authorization for a single host.",
    }
    target_record = {"input": spec.input, "ip": ip, "hostname": spec.hostname, "os_hint": host_os_hint}
    _audit(audit, "scan_complete", mode=mode, services=len(services))

    return _base_report(
        scan_id, generated_at, mode, authorization, target_record, host, exploitation,
        sources, warnings, audit, pipeline, started,
    )
