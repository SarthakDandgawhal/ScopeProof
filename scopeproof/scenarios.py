"""Bundled, clearly-labelled simulated scenarios used by the GUI and portfolio demos.

Fixtures use TEST-NET-1 addresses (RFC 5737) reserved for documentation. They are
designed to exercise the same correlation engine as live scans without sending packets.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .fingerprint import build_service_cpes


def _service(port: int, service: str, product: str, version: str, confidence: str, method: str,
             platform: str, banner: str, evidence: list[str], tls: dict[str, Any] | None = None,
             extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "port": port,
        "protocol": "tcp",
        "state": "open",
        "service": service,
        "product": product,
        "version": version,
        "confidence": confidence,
        "method": method,
        "platform": platform,
        "banner": banner,
        "evidence": evidence,
        "tls": tls,
        "extra": extra or {},
        "cpes": [],
        "cves": [],
        "exploit_modules": [],
        "excluded_cves": [],
        "excluded_count": 0,
        "risk_score": 0.0,
        "risk_label": "none",
        "notes": [],
    }


DEMO_SCENARIOS: dict[str, dict[str, Any]] = {
    "nemesiis": {
        "id": "nemesiis",
        "title": "IIS 10.0 on Windows Server 2025 Datacenter",
        "subtitle": "Hijack scenario: NemesIIS (CVE-2026-142748), .NET 4.8.1 stack matching, and a simulated proof of code execution.",
        "intel_file": "nemesiis_intel.json",
        "ports_tested": 100,
        "target": {
            "input": "lab-win2025.corp.test",
            "ip": "192.0.2.10",
            "hostname": "lab-win2025.corp.test",
            "os_hint": "Windows Server 2025 Datacenter",
        },
        "fingerprint_note": (
            "IIS 10.0 fingerprints are banner-derived; .NET Framework 4.8.1 is inferred as the "
            "in-box runtime for Windows Server 2025."
        ),
        "services": [
            _service(
                80, "http", "Microsoft IIS", "10.0", "high", "http", "windows",
                "Microsoft-IIS/10.0",
                ["HTTP 200 OK", "Server: Microsoft-IIS/10.0", "X-Powered-By: ASP.NET", "Title: IIS Windows Server"],
                extra={"http_status": 200, "title": "IIS Windows Server", "server": "Microsoft-IIS/10.0", "x_powered_by": "ASP.NET"},
            ),
            _service(
                445, "smb", "Microsoft SMB", "", "medium", "smb-negotiate", "windows",
                "SMB negotiate response (SMB2/3)",
                ["SMB2 negotiate response", "SMB dialect 3.1.1 supported"],
                extra={"dialect": "3.1.1"},
            ),
            _service(
                3389, "rdp", "Microsoft RDP", "", "medium", "rdp-negotiate", "windows",
                "RDP negotiation response (X.224)",
                ["X.224 connection confirm", "RDP negotiation response"],
            ),
            _service(
                5985, "winrm", "Microsoft HTTPAPI (http.sys)", "2.0", "medium", "http", "windows",
                "Microsoft-HTTPAPI/2.0",
                ["HTTP 405 Method Not Allowed", "Server: Microsoft-HTTPAPI/2.0", "Port 5985 is WinRM over HTTP"],
                extra={"http_status": 405, "server": "Microsoft-HTTPAPI/2.0"},
            ),
        ],
    },
    "linux_web": {
        "id": "linux_web",
        "title": "Apache 2.4.49 + OpenSSH 8.2p1 on Ubuntu 20.04",
        "subtitle": "Second classic: path-traversal RCE (CVE-2021-41773 / CVE-2021-42013) and a noisy OpenSSH CVE set filtered by applicability.",
        "intel_file": "linux_web_intel.json",
        "ports_tested": 100,
        "target": {
            "input": "lab-ubuntu.corp.test",
            "ip": "192.0.2.20",
            "hostname": "lab-ubuntu.corp.test",
            "os_hint": "Ubuntu 20.04",
        },
        "fingerprint_note": (
            "OpenSSH 8.2p1 and Apache 2.4.49 versions are banner-derived; Ubuntu 20.04 comes from "
            "lab metadata and the Ubuntu package suffix in both banners."
        ),
        "services": [
            _service(
                22, "ssh", "OpenSSH", "8.2p1", "high", "ssh-banner", "linux",
                "SSH-2.0-OpenSSH_8.2p1 Ubuntu-3ubuntu0.13",
                ["SSH banner: SSH-2.0-OpenSSH_8.2p1 Ubuntu-3ubuntu0.13", "Ubuntu package suffix in banner"],
                extra={"banner_os": "Ubuntu"},
            ),
            _service(
                80, "http", "Apache httpd", "2.4.49", "high", "http", "linux",
                "Apache/2.4.49 (Ubuntu)",
                ["HTTP 200 OK", "Server: Apache/2.4.49 (Ubuntu)", "Title: Apache2 Ubuntu Default Page: It works"],
                extra={"http_status": 200, "title": "Apache2 Ubuntu Default Page: It works", "server": "Apache/2.4.49 (Ubuntu)"},
            ),
        ],
    },
}


def scenario_list() -> list[dict[str, str]]:
    return [
        {"id": key, "title": value["title"], "subtitle": value["subtitle"]}
        for key, value in DEMO_SCENARIOS.items()
    ]


def get_scenario(scenario: str) -> dict[str, Any]:
    if scenario not in DEMO_SCENARIOS:
        raise KeyError(scenario)
    return deepcopy(DEMO_SCENARIOS[scenario])


def build_demo_host(scenario: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return ``(target, host)`` for a simulated scenario, with CPE stacks built."""
    spec = get_scenario(scenario)
    target = dict(spec["target"])
    services = spec["services"]
    for service in services:
        build_service_cpes(service, target.get("os_hint"))
        if service["port"] == 5985:
            # WinRM is fingerprinted through http.sys; keep the OS context only,
            # matching the original fixture semantics.
            service["cpes"] = [c for c in service["cpes"] if c["role"] == "os"]
        service["platform"] = service.get("platform") or "unknown"
    host = {
        "hostname": target.get("hostname"),
        "ip": target.get("ip"),
        "os_hint": target.get("os_hint"),
        "platform": "windows" if "windows" in str(target.get("os_hint", "")).lower() else "linux",
        "services": services,
    }
    return target, host
