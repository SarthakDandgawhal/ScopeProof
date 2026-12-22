"""CPE 2.3 parsing, version comparison, and NVD configuration evaluation.

NVD describes vulnerable products as configuration trees. Each configuration contains
nodes (AND/OR, optionally negated), and each node contains ``cpeMatch`` entries with
optional version ranges. A host is represented as an ordered list of asset CPEs derived
from fingerprints (service role), the operator's OS hint (OS role), and conservative
runtime inferences (stack role, e.g. .NET Framework on Windows Server 2025).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

_WILDCARDS = {"", "*", "-"}
_TOKEN_RE = re.compile(r"\d+|[a-z]+")


@dataclass(frozen=True)
class CPE:
    part: str
    vendor: str
    product: str
    version: str = "*"
    update: str = "*"
    edition: str = "*"
    language: str = "*"
    sw_edition: str = "*"
    target_sw: str = "*"
    target_hw: str = "*"
    other: str = "*"

    @property
    def raw(self) -> str:
        fields = (
            self.part, self.vendor, self.product, self.version, self.update, self.edition,
            self.language, self.sw_edition, self.target_sw, self.target_hw, self.other,
        )
        return "cpe:2.3:" + ":".join(_escape_field(f) for f in fields)

    @property
    def product_key(self) -> str:
        return f"{self.vendor}:{self.product}".lower()

    @property
    def effective_version(self) -> str:
        return effective_version(self)

    @property
    def version_known(self) -> bool:
        return self.effective_version not in _WILDCARDS


def _split_cpe(value: str) -> list[str]:
    """Split on unescaped colons, preserving escaped characters inside fields."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in value.strip():
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    parts.append("".join(buf))
    return parts


def _unescape_field(value: str) -> str:
    # _split_cpe already resolves backslash escapes while preserving escaped colons.
    return str(value or "*").strip().lower()


def _escape_field(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace(":", "\\:")


def parse_cpe(value: str | CPE | None) -> CPE | None:
    """Parse a CPE 2.3 formatted string. Returns None for malformed input."""
    if isinstance(value, CPE):
        return value
    if not value or not isinstance(value, str):
        return None
    parts = _split_cpe(value)
    if len(parts) < 3 or parts[0].lower() != "cpe" or parts[1] != "2.3":
        return None
    fields = [_unescape_field(p) for p in parts[2:]]
    fields += ["*"] * (11 - len(fields))
    if len(fields) > 11:
        fields = fields[:11]
    if fields[0] not in {"a", "o", "h", "*", "-"}:
        return None
    return CPE(*fields)


def cpe_string(part: str, vendor: str, product: str, version: str = "*", update: str = "*",
               edition: str = "*", language: str = "*", sw_edition: str = "*",
               target_sw: str = "*", target_hw: str = "*", other: str = "*") -> str:
    return CPE(part, vendor, product, version, update, edition, language, sw_edition,
               target_sw, target_hw, other).raw


def effective_version(cpe: CPE) -> str:
    """Combine version + update when NVD splits an OpenSSH-style suffix (8.2 + p1)."""
    version = (cpe.version or "*").lower()
    update = (cpe.update or "*").lower()
    if version in _WILDCARDS:
        return "*" if version == "*" else version
    if update not in _WILDCARDS and not version.endswith(update):
        return version + update
    return version


def _version_tokens(version: str) -> list[int | str]:
    tokens: list[int | str] = []
    for token in _TOKEN_RE.findall(str(version).lower().lstrip("v")):
        if token.isdigit():
            tokens.append(int(token))
        else:
            tokens.append(token)
    return tokens


def compare_versions(left: Any, right: Any) -> int:
    """Compare two version strings.

    Numeric segments compare numerically; alphabetic suffixes compare
    lexicographically. Missing trailing segments are treated as smaller, so
    ``8.2`` < ``8.2p1`` and ``4.8`` < ``4.8.1``. Returns -1, 0, or 1.
    """
    a = _version_tokens(str(left or ""))
    b = _version_tokens(str(right or ""))
    for x, y in zip(a, b):
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        elif isinstance(x, str) and isinstance(y, str):
            if x != y:
                return -1 if x < y else 1
        else:
            # Mixed numeric/alphabetic segment: numeric sorts before alphabetic.
            xs, ys = str(x), str(y)
            if xs != ys:
                return -1 if xs < ys else 1
    if len(a) == len(b):
        return 0
    return -1 if len(a) < len(b) else 1


def versions_equal(left: Any, right: Any) -> bool:
    return compare_versions(left, right) == 0


def version_in_range(version: Any, match: dict[str, Any]) -> bool:
    """Check a version against NVD ``versionStart*`` / ``versionEnd*`` bounds."""
    if version is None or str(version).lower() in _WILDCARDS:
        return False
    start_inc = match.get("versionStartIncluding")
    start_exc = match.get("versionStartExcluding")
    end_inc = match.get("versionEndIncluding")
    end_exc = match.get("versionEndExcluding")
    if start_inc and compare_versions(version, start_inc) < 0:
        return False
    if start_exc and compare_versions(version, start_exc) <= 0:
        return False
    if end_inc and compare_versions(version, end_inc) > 0:
        return False
    if end_exc and compare_versions(version, end_exc) >= 0:
        return False
    return True


def has_range(match: dict[str, Any] | None) -> bool:
    if not match:
        return False
    return any(match.get(k) for k in (
        "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding",
    ))


def _field_compatible(asset_value: str, criterion_value: str) -> bool:
    """For non-version fields, an unknown asset field never disqualifies a match."""
    if asset_value in _WILDCARDS or criterion_value in _WILDCARDS:
        return True
    return asset_value == criterion_value


def cpe_matches(criterion: CPE, asset: CPE, match: dict[str, Any] | None = None) -> bool:
    """Return True when an asset CPE satisfies a criterion CPE and its version bounds."""
    if (criterion.part != asset.part or criterion.vendor != asset.vendor
            or criterion.product != asset.product):
        return False
    for field in ("edition", "language", "sw_edition", "target_sw", "target_hw", "other"):
        if not _field_compatible(getattr(asset, field), getattr(criterion, field)):
            return False

    crit_version = criterion.version
    asset_version = effective_version(asset)

    if has_range(match):
        if asset_version in _WILDCARDS:
            return False
        # A concrete criterion version alongside a range is rare; still honor it.
        if crit_version not in _WILDCARDS and compare_versions(asset_version, effective_version(criterion)) != 0:
            return False
        return version_in_range(asset_version, match or {})

    if crit_version == "*":
        return True
    if crit_version == "-":
        return asset_version in {"-", "*"} or asset.version == "-"
    if asset_version in _WILDCARDS:
        return False
    if compare_versions(asset_version, effective_version(criterion)) == 0:
        return True
    # An asset with no update component can still equal a criterion that only varies update.
    return False


def _normalise_match(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "criteria": raw.get("criteria", ""),
        "vulnerable": bool(raw.get("vulnerable", False)),
    }
    for key in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
        if raw.get(key):
            out[key] = raw[key]
    return out


def _evaluate_node(node: dict[str, Any], assets: list[tuple[CPE, dict[str, Any]]]) -> dict[str, Any]:
    raw_matches = node.get("cpeMatch") or []
    operator = str(node.get("operator") or "OR").upper()
    negate = bool(node.get("negate", False))

    matched_vulnerable: list[str] = []
    matched_context: list[str] = []
    match_results: list[bool] = []
    has_vulnerable_criteria = False

    for raw in raw_matches:
        match = _normalise_match(raw)
        criterion = parse_cpe(match["criteria"])
        if criterion is None:
            match_results.append(False)
            continue
        if match["vulnerable"] and not negate:
            has_vulnerable_criteria = True
        hit = False
        for asset_cpe, meta in assets:
            if cpe_matches(criterion, asset_cpe, match):
                hit = True
                if negate:
                    continue
                target = matched_vulnerable if match["vulnerable"] else matched_context
                if meta["cpe"] not in target:
                    target.append(meta["cpe"])
        match_results.append(hit)

    if negate:
        satisfied = not any(match_results) if operator == "OR" else not all(match_results)
        # A negated node is an exclusion condition, never a vulnerable component hit.
        matched_vulnerable = []
        matched_context = []
    elif operator == "AND":
        satisfied = bool(match_results) and all(match_results)
    else:
        satisfied = any(match_results)

    return {
        "satisfied": satisfied,
        "operator": operator,
        "negate": negate,
        "has_vulnerable_criteria": has_vulnerable_criteria,
        "vulnerable_hits": matched_vulnerable,
        "context_hits": matched_context,
    }


def evaluate_configuration(config: dict[str, Any], assets: Iterable[dict[str, str]]) -> dict[str, Any]:
    """Evaluate one NVD configuration against an asset stack.

    Returns ``status``:
      * ``confirmed`` — all required nodes are satisfied and a vulnerable CPE matched.
      * ``partial``   — the vulnerable component matched, but a context node is unconfirmed.
      * ``none``      — no vulnerable component matched.
    """
    parsed_assets: list[tuple[CPE, dict[str, Any]]] = []
    for meta in assets:
        parsed = parse_cpe(meta.get("cpe"))
        if parsed:
            parsed_assets.append((parsed, meta))

    nodes = config.get("nodes") or []
    node_results = [_evaluate_node(node, parsed_assets) for node in nodes]
    operator = str(config.get("operator") or "OR").upper()

    if operator == "AND":
        config_satisfied = bool(node_results) and all(n["satisfied"] for n in node_results)
    else:
        config_satisfied = any(n["satisfied"] for n in node_results)

    vulnerable_hits: list[str] = []
    context_hits: list[str] = []
    for n in node_results:
        for cpe in n["vulnerable_hits"]:
            if cpe not in vulnerable_hits:
                vulnerable_hits.append(cpe)
        for cpe in n["context_hits"]:
            if cpe not in context_hits:
                context_hits.append(cpe)

    vulnerable_nodes_satisfied = any(
        n["satisfied"] and n["has_vulnerable_criteria"] for n in node_results
    )
    any_vulnerable_hit = bool(vulnerable_hits)

    if config_satisfied and any_vulnerable_hit:
        status = "confirmed"
    elif any_vulnerable_hit and vulnerable_nodes_satisfied:
        status = "partial"
    else:
        status = "none"

    return {
        "status": status,
        "satisfied": config_satisfied,
        "vulnerable_hits": vulnerable_hits,
        "context_hits": context_hits,
        "nodes": node_results,
    }


def evaluate_cve_configurations(cve: dict[str, Any], assets: Iterable[dict[str, str]]) -> dict[str, Any]:
    """Evaluate all NVD configurations for a CVE.

    Returns a dict with ``status`` (``confirmed`` / ``potential`` / ``not_applicable``),
    zero-based ``matched_config``, ``matched_cpes`` (vulnerable component CPEs),
    ``context_cpes``, ``via`` (``service`` or ``context``), and a summary of criteria
    targets for rejected findings.
    """
    asset_list = list(assets)
    configurations = cve.get("configurations") or []
    first_partial: dict[str, Any] | None = None
    criteria_targets: list[str] = []
    criteria_seen: set[str] = set()

    for index, config in enumerate(configurations):
        for node in config.get("nodes") or []:
            for raw in node.get("cpeMatch") or []:
                crit = parse_cpe(raw.get("criteria"))
                if crit and raw.get("vulnerable") and not node.get("negate"):
                    label = f"{crit.vendor}:{crit.product}"
                    if crit.version not in _WILDCARDS:
                        label += f":{crit.version}"
                    if label not in criteria_seen:
                        criteria_seen.add(label)
                        criteria_targets.append(label)
        result = evaluate_configuration(config, asset_list)
        if result["status"] == "confirmed":
            return {
                "status": "confirmed",
                "matched_config": index,
                "matched_cpes": result["vulnerable_hits"],
                "context_cpes": result["context_hits"],
                "via": _via_for(result["vulnerable_hits"], asset_list),
                "criteria_targets": criteria_targets,
            }
        if result["status"] == "partial" and first_partial is None:
            first_partial = {
                "status": "potential",
                "matched_config": None,
                "matched_cpes": result["vulnerable_hits"],
                "context_cpes": result["context_hits"],
                "via": _via_for(result["vulnerable_hits"], asset_list),
                "criteria_targets": criteria_targets,
            }

    if first_partial is not None:
        first_partial["criteria_targets"] = criteria_targets
        return first_partial

    return {
        "status": "not_applicable",
        "matched_config": None,
        "matched_cpes": [],
        "context_cpes": [],
        "via": None,
        "criteria_targets": criteria_targets,
    }


def _via_for(matched_cpes: list[str], assets: list[dict[str, str]]) -> str:
    roles = {a.get("cpe"): a.get("role") for a in assets}
    return "service" if any(roles.get(cpe) == "service" for cpe in matched_cpes) else "context"
