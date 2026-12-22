"""Report renderers: structured JSON, Markdown, and a standalone interactive HTML report."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Iterable

from .constants import TOOL_NAME, VERSION
from .util import md_escape

GUI_DIR = Path(__file__).resolve().parent / "gui"


def _mode_notice(report: dict[str, Any]) -> str:
    mode = report.get("mode", "live")
    if mode == "simulated":
        return "> **Mode: SIMULATED** — This is a simulated portfolio fixture. No packets were sent and no host was accessed."
    if mode == "offline":
        return "> **Mode: OFFLINE** — Discovery and fingerprinting ran against the authorized target; correlation used bundled snapshots only."
    return "> **Mode: LIVE** — Discovery and fingerprinting ran against the authorized target; correlation combined live feeds with bundled indexes."


def _fmt(value: Any, fallback: str = "—") -> str:
    if value is None or value == "":
        return fallback
    return str(value)


def _pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "—"


def _applicable_modules(cve: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        m for m in (cve.get("exploit_modules") or [])
        if m.get("type") == "exploit" and m.get("applicability") in {"applicable", "likely"}
    ]


def _service_title(service: dict[str, Any]) -> str:
    prod = (service.get("product") or "unknown").strip()
    version = (service.get("version") or "").strip()
    label = f"{prod} {version}".strip()
    return f"`{service.get('port')}/tcp` — {service.get('service')} — {label}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render a self-contained Markdown report from the JSON report dict."""
    host = report.get("host") or {}
    target = report.get("target") or {}
    summary = report.get("summary") or {}
    exploitation = report.get("exploitation") or {}
    services = host.get("services") or []
    lines: list[str] = []

    name = host.get("hostname") or target.get("input") or host.get("ip") or "single host"
    lines.append(f"# {TOOL_NAME} Report — {name}")
    lines.append("")
    lines.append(_mode_notice(report))
    lines.append("")
    lines.append(f"- **Scan ID:** `{report.get('scan_id', '')}`")
    lines.append(f"- **Generated:** {report.get('generated_at', '')}")
    target_line = f"`{target.get('ip', '')}`"
    if target.get("hostname"):
        target_line += f" ({target['hostname']})"
    lines.append(f"- **Target:** {target_line}")
    lines.append(f"- **OS hint:** {_fmt(host.get('os_hint'), 'not supplied')}")
    lines.append(f"- **Risk:** **{summary.get('risk_score', 0)}/100 ({str(summary.get('risk_label', 'none')).upper()})**")
    lines.append(f"- **Tool:** {TOOL_NAME} v{(report.get('tool') or {}).get('version', VERSION)}")
    lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    lines.append(f"- **{summary.get('open_ports', 0)}** open ports; **{summary.get('services', 0)}** fingerprinted services.")
    lines.append(
        f"- **{summary.get('cves_total', 0)}** CVEs matched: **{summary.get('cves_confirmed', 0)}** confirmed by "
        f"version-specific NVD CPE criteria, **{summary.get('cves_potential', 0)}** potential/partial."
    )
    lines.append(
        f"- **{summary.get('kev_count', 0)}** match CISA KEV; **{summary.get('applicable_modules', 0)}** "
        "applicable/likely Metasploit exploit modules."
    )
    if summary.get("proofs_attempted"):
        kind = "SIMULATED" if summary.get("proofs_simulated") else "LIVE"
        lines.append(
            f"- **Proof of execution:** {summary.get('proofs_succeeded', 0)}/{summary.get('proofs_attempted', 0)} "
            f"succeeded ({kind})."
        )
    else:
        lines.append("- **Proof of execution:** not requested (opt-in via `--exploit --exploit-cve CVE-...`).")
    top = summary.get("top_cve")
    if top:
        kev = ", KEV" if top.get("kev") else ""
        lines.append(
            f"- **Top finding:** `{top.get('id')}` — CVSS {top.get('cvss')}, priority "
            f"{top.get('priority_score')}/100{kev}, {top.get('applicability')}."
        )
    lines.append("")

    lines.append("## Pipeline")
    lines.append("")
    lines.append("| Step | What happened | Detail |")
    lines.append("|---|---|---|")
    for step in report.get("pipeline") or []:
        lines.append(f"| {md_escape(step.get('label'))} | {md_escape(step.get('step'))} | {md_escape(step.get('detail'))} |")
    lines.append("")

    lines.append("## Services and findings")
    lines.append("")
    if not services:
        lines.append("_No open TCP ports were discovered in the selected range._")
        lines.append("")
    for service in services:
        lines.append(f"### {_service_title(service)}")
        lines.append("")
        lines.append(
            f"- **Confidence:** {_fmt(service.get('confidence'))} ({_fmt(service.get('method'))}); "
            f"**platform:** {_fmt(service.get('platform'))}; **risk:** {service.get('risk_score', 0)} "
            f"({service.get('risk_label', 'none')})"
        )
        lines.append(f"- **Banner:** `{md_escape(service.get('banner') or '—')}`")
        if service.get("evidence"):
            lines.append("- **Evidence:** " + "; ".join(f"`{md_escape(e)}`" for e in service["evidence"]))
        if service.get("cpes"):
            cpe_parts = [
                f"`{c.get('cpe')}` ({c.get('role')}, {c.get('source')})"
                for c in service["cpes"]
            ]
            lines.append("- **Asset CPE stack:** " + ", ".join(cpe_parts))
        for note in service.get("notes") or []:
            lines.append(f"- **Matching note:** {note}")
        lines.append("")

        cves = service.get("cves") or []
        if not cves:
            lines.append("_No CVEs matched the fingerprinted stack._")
            lines.append("")
        else:
            lines.append("| CVE | CVSS | Applicability | Priority | KEV | EPSS | Applicable module |")
            lines.append("|---|---:|---|---:|---|---:|---|")
            for cve in cves:
                mods = _applicable_modules(cve)
                mod_text = ", ".join(f"`{m['fullname']}` ({m['applicability']})" for m in mods) if mods else "—"
                kev = f"Yes ({cve['kev'].get('date_added', '')})" if cve.get("kev") else "—"
                epss = _pct((cve.get("epss") or {}).get("epss")) if cve.get("epss") else "—"
                lines.append(
                    f"| [{cve['id']}](https://nvd.nist.gov/vuln/detail/{cve['id']}) | {cve.get('cvss')} "
                    f"{cve.get('severity', '')} | {cve.get('applicability')} | {cve.get('priority_score')} | "
                    f"{md_escape(kev)} | {epss} | {md_escape(mod_text)} |"
                )
            lines.append("")
            lines.append("#### Assessment detail")
            lines.append("")
            for cve in cves:
                lines.append(f"**{cve['id']} — {cve.get('priority_score')}/100 ({cve.get('priority_label')})**")
                lines.append("")
                lines.append(f"- {cve.get('description', '')}")
                lines.append(f"- **Why applicable:** {cve.get('rationale', '')}")
                if cve.get("risk_factors"):
                    lines.append("- **Risk factors:** " + "; ".join(cve["risk_factors"]))
                if cve.get("exploitdb"):
                    edb = ", ".join(f"EDB-{e.get('id')}" for e in cve["exploitdb"])
                    lines.append(f"- **Exploit-DB references:** {edb}")
                for module in cve.get("exploit_modules") or []:
                    reasons = "; ".join(module.get("reasons") or [])
                    lines.append(
                        f"- **Module `{module['fullname']}`** — {module.get('type')}/{module.get('applicability')} "
                        f"(rank {module.get('rank')}, port_match={module.get('port_match')}, "
                        f"platform_match={module.get('platform_match')}, product_match={module.get('product_match')}, "
                        f"check={module.get('check')}). {reasons}"
                    )
                lines.append("")

        if service.get("excluded_cves"):
            lines.append("#### Notable CVEs rejected for this service")
            lines.append("")
            for ex in service["excluded_cves"]:
                kev = ", KEV" if ex.get("kev") else ""
                lines.append(f"- `{ex['id']}` (CVSS {ex.get('cvss')}{kev}) — {ex.get('reason', '')}")
            if service.get("excluded_count", 0) > len(service["excluded_cves"]):
                lines.append(f"- _…and {service['excluded_count'] - len(service['excluded_cves'])} more rejected CVEs._")
            lines.append("")

    lines.append("## Exploitation / proof of execution")
    lines.append("")
    attempts = exploitation.get("attempts") or []
    if not attempts:
        lines.append(
            "No proof was requested for this report. Proof mode is opt-in, requires an explicit CVE, and is "
            "check-gated. Use `scopeproof scan <target> --authorized --exploit --exploit-cve CVE-...` against an "
            "authorized lab target, or run `scopeproof demo` to see a clearly-labelled simulated proof."
        )
        lines.append("")
    for attempt in attempts:
        kind = "SIMULATED" if attempt.get("simulated") else "LIVE"
        lines.append(
            f"### `{attempt.get('cve')}` via `{attempt.get('module')}` — **{str(attempt.get('status', '')).upper()}** ({kind})"
        )
        lines.append("")
        lines.append(f"- **Mode:** {attempt.get('mode')}; **target:** `{attempt.get('target')}:{attempt.get('port')}`")
        lines.append(f"- **Notes:** {attempt.get('notes', '')}")
        lines.append(f"- **Safety:** {attempt.get('safety', '')}")
        check = attempt.get("check") or {}
        if check:
            lines.append(f"- **Check:** {check.get('status', '—')} — {check.get('note', '')}")
        proof = attempt.get("proof") or {}
        if proof:
            if attempt.get("canary"):
                lines.append(f"- **Canary:** `{attempt['canary']}`; callback received: **{proof.get('callback_received', False)}**"
                             + (f" from `{proof.get('callback_source')}`" if proof.get("callback_source") else ""))
            if proof.get("command"):
                lines.append(f"- **Proof command:** `{proof['command']}`")
            if proof.get("output_excerpt"):
                lines.append("")
                lines.append("```text")
                lines.append(str(proof["output_excerpt"]).strip())
                lines.append("```")
        lines.append("")

    lines.append("## Intelligence sources")
    lines.append("")
    lines.append("| Source | Status | Detail |")
    lines.append("|---|---|---|")
    for source in report.get("sources") or []:
        lines.append(f"| {md_escape(source.get('name'))} | {md_escape(source.get('status'))} | {md_escape(source.get('detail'))} |")
    lines.append("")

    lines.append("## Notes and limitations")
    lines.append("")
    for warning in report.get("warnings") or []:
        lines.append(f"- {warning}")
    lines.append("")
    lines.append("## Legal and ethics")
    lines.append("")
    lines.append(report.get("legal_notice", ""))
    lines.append("")
    return "\n".join(lines)


def _json_for_script(report: dict[str, Any]) -> str:
    raw = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_html(report: dict[str, Any]) -> str:
    """Render a standalone HTML report that reuses the GUI's CSS and JavaScript."""
    css = (GUI_DIR / "styles.css").read_text(encoding="utf-8")
    js = (GUI_DIR / "app.js").read_text(encoding="utf-8")
    host = report.get("host") or {}
    target = report.get("target") or {}
    name = host.get("hostname") or target.get("input") or host.get("ip") or "report"
    title = html.escape(f"{TOOL_NAME} Report — {name}")
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{title}</title>\n<style>{css}</style>\n</head>\n"
        "<body class=\"static-report\">\n<div id=\"app\"></div>\n"
        "<noscript><p style=\"padding:24px;font-family:sans-serif\">This report requires JavaScript. "
        "A Markdown version is generated alongside it.</p></noscript>\n"
        "<script>window.__SCOPEPROOF_STATIC__ = true; window.__SCOPEPROOF_REPORT__ = "
        f"{_json_for_script(report)};</script>\n"
        f"<script>{js}</script>\n</body>\n</html>\n"
    )


def write_reports(report: dict[str, Any], out_dir: str | Path, formats: Iterable[str] = ("json", "md", "html"),
                  basename: str = "report") -> dict[str, str]:
    """Write selected formats into ``out_dir`` and return a mapping of format to path."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    wanted = [f.strip().lower() for f in formats if f and f.strip()]
    written: dict[str, str] = {}
    for fmt in wanted:
        if fmt == "json":
            path = directory / f"{basename}.json"
            path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        elif fmt in {"md", "markdown"}:
            path = directory / f"{basename}.md"
            path.write_text(render_markdown(report), encoding="utf-8")
        elif fmt in {"html", "htm"}:
            path = directory / f"{basename}.html"
            path.write_text(render_html(report), encoding="utf-8")
        else:
            raise ValueError(f"Unsupported report format '{fmt}'. Use json, md, or html.")
        written[fmt] = str(path)
    return written


def summary_text(report: dict[str, Any]) -> str:
    """Compact terminal summary for CLI output."""
    s = report.get("summary") or {}
    host = report.get("host") or {}
    target = report.get("target") or {}
    lines = [
        f"{TOOL_NAME} v{(report.get('tool') or {}).get('version', VERSION)} — {str(report.get('mode', 'live')).upper()} report",
        f"Scan ID : {report.get('scan_id')}",
        f"Target  : {target.get('input')} ({host.get('ip')})  OS hint: {host.get('os_hint') or 'not supplied'}",
        f"Risk    : {s.get('risk_score')}/100 ({str(s.get('risk_label', 'none')).upper()})",
        f"Open    : {s.get('open_ports')} ports | CVEs {s.get('cves_total')} (confirmed {s.get('cves_confirmed')}, potential {s.get('cves_potential')})",
        f"Intel   : KEV {s.get('kev_count')} | modules matched {s.get('exploit_modules')} | applicable/likely {s.get('applicable_modules')}",
    ]
    if s.get("proofs_attempted"):
        lines.append(
            f"Proof   : {s.get('proofs_succeeded')}/{s.get('proofs_attempted')} succeeded"
            + (" (simulated)" if s.get("proofs_simulated") else " (live, check-gated)")
        )
    else:
        lines.append("Proof   : not requested (opt-in)")
    top = s.get("top_cve")
    if top:
        lines.append(f"Top CVE : {top['id']}  CVSS {top['cvss']}  priority {top['priority_score']}/100  {top['applicability']}")
    for service in host.get("services") or []:
        prod = f"{service.get('product') or 'unknown'} {service.get('version') or ''}".strip()
        lines.append(
            f"  - {service.get('port'):>5}/tcp  {service.get('service'):<10} {prod:<38} "
            f"risk {service.get('risk_score'):>5}  CVEs {len(service.get('cves') or [])}"
        )
    return "\n".join(lines)
