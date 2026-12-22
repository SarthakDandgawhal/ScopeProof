"""End-to-end tests for demo/live pipelines and JSON/Markdown/HTML reporting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scopeproof.pipeline import run_demo, run_scan
from scopeproof.reporting import render_html, render_markdown, summary_text, write_reports
from scopeproof.targets import AuthorizationError, TargetError, ValidationError
from tests.helpers import local_http_server

SCHEMA_KEYS = {
    "schema_version", "tool", "scan_id", "generated_at", "mode", "legal_notice", "authorization",
    "target", "host", "summary", "exploitation", "sources", "warnings", "audit", "pipeline",
}


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_demo("nemesiis")

    def test_schema_and_pipeline(self):
        self.assertTrue(SCHEMA_KEYS.issubset(self.report.keys()))
        self.assertEqual(self.report["mode"], "simulated")
        self.assertEqual([s["step"] for s in self.report["pipeline"]], ["discover", "fingerprint", "correlate", "assess", "prove"])
        self.assertEqual(len(self.report["sources"]), 5)
        self.assertTrue(self.report["authorization"]["simulated"])
        self.assertTrue(self.report["authorization"]["exploit_opt_in"])

    def test_simulated_proof_is_clearly_labelled(self):
        exploitation = self.report["exploitation"]
        self.assertTrue(exploitation["requested"])
        self.assertTrue(exploitation["attempted"])
        self.assertTrue(exploitation["simulated"])
        self.assertEqual(exploitation["status"], "succeeded")
        attempt = exploitation["attempts"][0]
        self.assertEqual(attempt["cve"], "CVE-2026-142748")
        self.assertEqual(attempt["module"], "exploit/windows/iis/iis_nemesiis")
        self.assertTrue(attempt["simulated"])
        self.assertTrue(attempt["canary"].startswith("SCOPEPROOF-DEMO-"))
        self.assertTrue(attempt["proof"]["callback_received"])
        self.assertIn("SIMULATED", attempt["notes"])
        self.assertIn("no packets", attempt["notes"])
        self.assertIn("set CMD", attempt["proof"]["handoff_script"])

    def test_demo_without_exploit(self):
        report = run_demo("linux_web", exploit=False)
        self.assertEqual(report["exploitation"]["status"], "not_requested")
        self.assertEqual(report["exploitation"]["attempts"], [])
        self.assertEqual(report["summary"]["proofs_attempted"], 0)
        self.assertEqual(report["summary"]["top_cve"]["id"], "CVE-2021-41773")

    def test_markdown_and_html_render(self):
        md = render_markdown(self.report)
        self.assertIn("# ScopeProof Report — lab-win2025.corp.test", md)
        self.assertIn("Mode: SIMULATED", md)
        self.assertIn("CVE-2026-142748", md)
        self.assertIn("exploit/windows/iis/iis_nemesiis", md)
        self.assertIn("Notable CVEs rejected", md)
        self.assertIn("Legal and ethics", md)

        html = render_html(self.report)
        self.assertIn("window.__SCOPEPROOF_STATIC__ = true", html)
        self.assertIn("window.__SCOPEPROOF_REPORT__", html)
        self.assertIn("ScopeProof Report — lab-win2025.corp.test", html)
        self.assertIn("CVE-2026-142748", html)
        self.assertNotIn("__SCOPEPROOF_REPORT__ = null", html)

    def test_write_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = write_reports(self.report, tmp, ("json", "md", "html"))
            self.assertEqual(set(written), {"json", "md", "html"})
            for path in written.values():
                self.assertTrue(Path(path).exists())
                self.assertGreater(Path(path).stat().st_size, 500)
            loaded = json.loads(Path(written["json"]).read_text(encoding="utf-8"))
            self.assertEqual(loaded["scan_id"], self.report["scan_id"])

    def test_summary_text(self):
        text = summary_text(self.report)
        self.assertIn("CVE-2026-142748", text)
        self.assertIn("Proof   : 1/1 succeeded (simulated)", text)


class LiveScanTests(unittest.TestCase):
    def test_authorization_is_required(self):
        with self.assertRaises(AuthorizationError):
            run_scan("127.0.0.1", authorized=False, offline=True)

    def test_exploit_requires_explicit_cve(self):
        with self.assertRaises(ValidationError):
            run_scan("127.0.0.1", authorized=True, offline=True, exploit=True)

    def test_bad_target_is_rejected_before_network(self):
        with self.assertRaises(TargetError):
            run_scan("http://127.0.0.1", authorized=True, offline=True)

    def test_offline_live_scan_against_local_apache(self):
        with local_http_server() as port:
            report = run_scan(
                "127.0.0.1", ports=str(port), os_hint="Ubuntu 20.04", offline=True,
                authorized=True, timeout=0.6, workers=4,
            )
        self.assertEqual(report["mode"], "offline")
        self.assertFalse(report["authorization"]["simulated"])
        self.assertTrue(report["authorization"]["attested"])
        self.assertEqual(len(report["host"]["services"]), 1)
        svc = report["host"]["services"][0]
        self.assertEqual(svc["port"], port)
        self.assertEqual(svc["product"], "Apache httpd")
        self.assertEqual(svc["version"], "2.4.49")
        self.assertEqual(report["summary"]["top_cve"]["id"], "CVE-2021-41773")
        self.assertGreater(report["summary"]["cves_confirmed"], 10)
        self.assertEqual(report["exploitation"]["status"], "not_requested")
        self.assertIn("ports_discovered", [e["event"] for e in report["audit"]])
        self.assertTrue(any("Offline" in s["detail"] or s["status"] == "offline" for s in report["sources"]))

    def test_scan_without_os_hint_marks_uncertainty(self):
        with local_http_server() as port:
            report = run_scan(
                "127.0.0.1", ports=str(port), offline=True, authorized=True, timeout=0.6, workers=4,
            )
        # A versionless "Ubuntu" banner hint is allowed, but it cannot produce an OS CPE.
        self.assertIn(report["host"]["os_hint"], (None, "Ubuntu"))
        self.assertEqual(report["host"]["platform"], "linux")
        self.assertTrue(any("No OS hint supplied" in w for w in report["warnings"]))
        svc = report["host"]["services"][0]
        self.assertEqual([c["role"] for c in svc["cpes"]], ["service"])
        self.assertEqual(report["summary"]["top_cve"]["id"], "CVE-2021-41773")


if __name__ == "__main__":
    unittest.main()
