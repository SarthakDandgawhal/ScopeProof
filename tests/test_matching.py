"""Tests for stack-aware CVE matching, module applicability, and priority scoring."""

from __future__ import annotations

import unittest

from scopeproof.matching import compute_priority
from scopeproof.pipeline import run_demo


class PriorityFormulaTests(unittest.TestCase):
    def test_formula_matches_documented_examples(self):
        self.assertEqual(compute_priority(9.8, 0.9984, True, True), 100.0)
        self.assertEqual(compute_priority(7.5, 0.98624, True, False), 76.9)
        self.assertEqual(compute_priority(9.8, 0.00841, False, False), 66.9)
        self.assertEqual(compute_priority(9.8, 0.00268, False, False), 66.8)
        self.assertEqual(compute_priority(7.5, 0.0097, False, False), 53.1)
        self.assertEqual(compute_priority(7.4, 0.0059, False, False), 52.5)

    def test_capped_at_100(self):
        self.assertEqual(compute_priority(10.0, 1.0, True, True), 100.0)


class DemoCorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iis_report = run_demo("nemesiis", exploit=False)
        cls.linux_report = run_demo("linux_web", exploit=False)

    def test_nemesiis_summary(self):
        s = self.iis_report["summary"]
        self.assertEqual(s["open_ports"], 4)
        self.assertEqual(s["cves_total"], 12)
        self.assertEqual(s["cves_confirmed"], 11)
        self.assertEqual(s["cves_potential"], 1)
        self.assertEqual(s["kev_count"], 2)
        self.assertEqual(s["exploit_modules"], 1)
        self.assertEqual(s["applicable_modules"], 1)
        self.assertEqual(s["risk_score"], 100.0)
        self.assertEqual(s["risk_label"], "critical")
        self.assertEqual(s["top_cve"]["id"], "CVE-2026-142748")

    def test_nemesiis_top_finding_and_module(self):
        svc = self.iis_report["host"]["services"][0]
        top = svc["cves"][0]
        self.assertEqual(top["id"], "CVE-2026-142748")
        self.assertEqual(top["applicability"], "confirmed")
        self.assertEqual(top["via"], "context")
        self.assertEqual(top["priority_score"], 100.0)
        self.assertTrue(top["kev"])
        self.assertEqual(len(top["exploit_modules"]), 1)
        module = top["exploit_modules"][0]
        self.assertEqual(module["fullname"], "exploit/windows/iis/iis_nemesiis")
        self.assertEqual(module["applicability"], "applicable")
        self.assertTrue(module["port_match"])
        self.assertEqual(module["platform_match"], "match")
        self.assertEqual(module["product_match"], "match")
        self.assertEqual(module["score"], 98)

    def test_nemesiis_potential_and_rejections(self):
        svc = self.iis_report["host"]["services"][0]
        by_id = {c["id"]: c for c in svc["cves"]}
        self.assertEqual(by_id["CVE-2024-29059"]["applicability"], "potential")
        excluded_ids = {e["id"] for e in svc["excluded_cves"]}
        self.assertIn("CVE-2017-7269", excluded_ids)
        self.assertIn("CVE-2010-3972", excluded_ids)
        self.assertEqual(svc["excluded_count"], 5)

    def test_os_only_services_are_not_force_matched(self):
        for svc in self.iis_report["host"]["services"][1:]:
            self.assertEqual(svc["cves"], [])
            self.assertEqual(svc["excluded_count"], 0)

    def test_linux_web_top_finding(self):
        s = self.linux_report["summary"]
        self.assertEqual(s["top_cve"]["id"], "CVE-2021-41773")
        self.assertEqual(s["risk_score"], 100.0)
        self.assertEqual(s["applicable_modules"], 1)
        svc = next(x for x in self.linux_report["host"]["services"] if x["port"] == 80)
        top = svc["cves"][0]
        self.assertEqual(top["id"], "CVE-2021-41773")
        self.assertEqual(top["applicability"], "confirmed")
        self.assertEqual(top["via"], "service")
        module = next(m for m in top["exploit_modules"] if m["type"] == "exploit")
        self.assertEqual(module["fullname"], "exploit/multi/http/apache_normalize_path_rce")
        self.assertEqual(module["applicability"], "applicable")
        self.assertTrue(module["port_match"])
        self.assertEqual(module["platform_match"], "match")

    def test_linux_openssh_noise_is_filtered(self):
        ssh = next(x for x in self.linux_report["host"]["services"] if x["port"] == 22)
        by_id = {c["id"]: c for c in ssh["cves"]}
        self.assertEqual(by_id["CVE-2020-15778"]["applicability"], "confirmed")
        self.assertEqual(by_id["CVE-2023-38408"]["applicability"], "confirmed")
        # OpenSSH musl context is Alpine; an Ubuntu target makes this only potential.
        self.assertEqual(by_id["CVE-2026-123158"]["applicability"], "potential")
        module = by_id["CVE-2026-123158"]["exploit_modules"][0]
        self.assertEqual(module["applicability"], "review")
        excluded_ids = {e["id"] for e in ssh["excluded_cves"]}
        self.assertIn("CVE-2016-6210", excluded_ids)
        self.assertIn("CVE-2018-15473", excluded_ids)
        self.assertGreater(ssh["excluded_count"], 10)

    def test_linux_apache_rejects_out_of_range_and_wrong_os(self):
        apache = next(x for x in self.linux_report["host"]["services"] if x["port"] == 80)
        matched_ids = {c["id"] for c in apache["cves"]}
        self.assertIn("CVE-2021-42013", matched_ids)
        self.assertIn("CVE-2024-38475", matched_ids)
        self.assertNotIn("CVE-2021-40438", matched_ids)  # fixed in 2.4.49
        self.assertNotIn("CVE-2026-119618", matched_ids)  # affects 2.4.55+
        excluded_ids = {e["id"] for e in apache["excluded_cves"]}
        self.assertIn("CVE-2021-40438", excluded_ids)


if __name__ == "__main__":
    unittest.main()
