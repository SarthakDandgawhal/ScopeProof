"""Unit tests for CPE parsing, version ordering, and NVD configuration evaluation."""

from __future__ import annotations

import unittest

from scopeproof.catalog import load_demo_intel
from scopeproof.cpe import (
    compare_versions,
    cpe_matches,
    cpe_string,
    evaluate_cve_configurations,
    parse_cpe,
)
from scopeproof.scenarios import build_demo_host


class CpeParsingTests(unittest.TestCase):
    def test_parse_and_roundtrip(self):
        raw = "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"
        cpe = parse_cpe(raw)
        self.assertIsNotNone(cpe)
        self.assertEqual(cpe.vendor, "microsoft")
        self.assertEqual(cpe.product, "internet_information_services")
        self.assertEqual(cpe.version, "10.0")
        self.assertEqual(cpe.raw, raw)

    def test_malformed_returns_none(self):
        self.assertIsNone(parse_cpe("not-a-cpe"))
        self.assertIsNone(parse_cpe("cpe:2.2:a:x:y:1:*:*:*:*:*:*:*"))

    def test_escaped_colon_roundtrip(self):
        raw = cpe_string("a", "vendor", "product", "1.0", edition="ed:ition")
        parsed = parse_cpe(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.edition, "ed:ition")


class VersionComparisonTests(unittest.TestCase):
    def test_numeric_segments(self):
        self.assertEqual(compare_versions("2.4.49", "2.4.50"), -1)
        self.assertEqual(compare_versions("2.4.50", "2.4.49"), 1)
        self.assertEqual(compare_versions("2.4.49", "2.4.49"), 0)

    def test_prefix_is_smaller(self):
        self.assertEqual(compare_versions("4.8", "4.8.1"), -1)
        self.assertEqual(compare_versions("8.2", "8.2p1"), -1)

    def test_openssh_patch_suffix(self):
        self.assertEqual(compare_versions("8.2p1", "8.3"), -1)
        self.assertEqual(compare_versions("8.2p1", "8.2"), 1)
        self.assertEqual(compare_versions("10.6", "10.6p1"), -1)
        self.assertEqual(compare_versions("10.5p1", "10.6"), -1)

    def test_numeric_not_lexicographic(self):
        self.assertEqual(compare_versions("1.9", "1.10"), -1)
        self.assertEqual(compare_versions("1.10", "1.2"), 1)


class CpeMatchTests(unittest.TestCase):
    def test_exact_match(self):
        asset = parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        crit = parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        self.assertTrue(cpe_matches(crit, asset))

    def test_version_range(self):
        asset = parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        crit = parse_cpe("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
        self.assertTrue(cpe_matches(crit, asset, {"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50"}))
        self.assertFalse(cpe_matches(crit, asset, {"versionStartIncluding": "2.4.50", "versionEndExcluding": "2.4.60"}))

    def test_openssh_version_update_split(self):
        asset = parse_cpe("cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*")
        crit = parse_cpe("cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*")
        self.assertTrue(cpe_matches(crit, asset))

    def test_unknown_edition_does_not_disqualify(self):
        asset = parse_cpe("cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*")
        crit = parse_cpe("cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*")
        self.assertTrue(cpe_matches(crit, asset))

    def test_unknown_version_does_not_match_concrete_criterion(self):
        asset = parse_cpe("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
        crit = parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        self.assertFalse(cpe_matches(crit, asset))


class ConfigurationEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_demo_intel("nemesiis")
        _, cls.host = build_demo_host("nemesiis")
        cls.iis = cls.host["services"][0]
        cls.assets = cls.iis["cpes"]

    def _cve(self, cid):
        return next(c for c in self.catalog.cves.values() if c["id"] == cid)

    def test_confirmed_via_inferred_dotnet_stack(self):
        result = evaluate_cve_configurations(self._cve("CVE-2026-142748"), self.assets)
        self.assertEqual(result["status"], "confirmed")
        self.assertEqual(result["matched_config"], 4)
        self.assertEqual(result["via"], "context")
        self.assertIn("cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*", result["matched_cpes"])

    def test_partial_when_context_os_missing(self):
        result = evaluate_cve_configurations(self._cve("CVE-2024-29059"), self.assets)
        self.assertEqual(result["status"], "potential")
        self.assertIsNone(result["matched_config"])
        self.assertTrue(result["matched_cpes"])

    def test_rejected_on_version_mismatch(self):
        result = evaluate_cve_configurations(self._cve("CVE-2017-7269"), self.assets)
        self.assertEqual(result["status"], "not_applicable")
        self.assertIn("microsoft:internet_information_services:6.0", result["criteria_targets"])

    def test_os_cpe_is_part_of_stack(self):
        raw = {c["cpe"] for c in self.assets}
        self.assertIn("cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*", raw)


if __name__ == "__main__":
    unittest.main()
