"""HTTP API tests for the local GUI server (stdlib urllib, no browser needed)."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from scopeproof.gui.server import make_server
from tests.helpers import local_http_server


class GuiApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = make_server("127.0.0.1", 0, quiet=True)
        cls.port = int(cls.httpd.server_address[1])
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def _get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=10) as response:
            return response.status, response.read(), response.headers

    def _get_json(self, path):
        status, body, _ = self._get(path)
        return status, json.loads(body.decode("utf-8"))

    def _post_json(self, path, payload):
        request = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_index_and_static_assets(self):
        status, body, headers = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"ScopeProof", body)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        for path, marker in [("/static/styles.css", b".hero"), ("/static/app.js", b"window.SP")]:
            status, body, _ = self._get(path)
            self.assertEqual(status, 200)
            self.assertIn(marker, body)

    def test_health_and_scenarios(self):
        status, data = self._get_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        status, data = self._get_json("/api/scenarios")
        self.assertEqual(status, 200)
        self.assertEqual([s["id"] for s in data["scenarios"]], ["nemesiis", "linux_web"])

    def test_demo_endpoint(self):
        status, data = self._get_json("/api/demo?scenario=nemesiis")
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "simulated")
        self.assertEqual(data["summary"]["top_cve"]["id"], "CVE-2026-142748")
        self.assertEqual(data["exploitation"]["status"], "succeeded")

        status, data = self._get_json("/api/demo?scenario=linux_web&exploit=0")
        self.assertEqual(status, 200)
        self.assertEqual(data["exploitation"]["status"], "not_requested")
        self.assertEqual(data["summary"]["top_cve"]["id"], "CVE-2021-41773")

    def test_unknown_demo_returns_404_json(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/demo?scenario=does-not-exist")
        self.assertEqual(ctx.exception.code, 404)
        self.assertIn("error", json.loads(ctx.exception.read().decode("utf-8")))

    def test_scan_requires_authorization(self):
        status, data = self._post_json("/api/scan", {"target": "127.0.0.1", "ports": "80"})
        self.assertEqual(status, 400)
        self.assertIn("Authorization", data["error"])

    def test_scan_rejects_exploit_via_gui(self):
        status, data = self._post_json("/api/scan", {"target": "127.0.0.1", "authorized": True, "exploit": True})
        self.assertEqual(status, 400)
        self.assertIn("CLI-only", data["error"])

    def test_scan_rejects_bad_target(self):
        status, data = self._post_json("/api/scan", {"target": "http://example.test", "authorized": True, "offline": True})
        self.assertEqual(status, 400)
        self.assertIn("single host", data["error"])

    def test_live_scan_endpoint_offline_local(self):
        with local_http_server() as port:
            status, data = self._post_json("/api/scan", {
                "target": "127.0.0.1", "ports": str(port), "os_hint": "Ubuntu 20.04",
                "offline": True, "authorized": True, "timeout": 0.6, "workers": 4,
            })
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "offline")
        self.assertEqual(data["summary"]["top_cve"]["id"], "CVE-2021-41773")
        self.assertEqual(data["host"]["services"][0]["port"], port)
        self.assertEqual(data["exploitation"]["status"], "not_requested")


if __name__ == "__main__":
    unittest.main()
