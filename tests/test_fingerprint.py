"""Fingerprinting tests using local loopback servers (no external traffic)."""

from __future__ import annotations

import unittest

from scopeproof.fingerprint import build_service_cpes, fingerprint_service, os_to_cpe
from tests.helpers import banner_server, local_http_server


class OsCpeTests(unittest.TestCase):
    def test_windows_server_2025(self):
        cpe, platform = os_to_cpe("Windows Server 2025 Datacenter")
        self.assertEqual(cpe, "cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*")
        self.assertEqual(platform, "windows")

    def test_ubuntu_and_unknown(self):
        self.assertEqual(os_to_cpe("Ubuntu 20.04")[0], "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*")
        self.assertEqual(os_to_cpe("Ubuntu")[0], None)
        self.assertEqual(os_to_cpe("")[1], "unknown")

    def test_iis_stack_inference_is_narrow(self):
        service = {"product": "Microsoft IIS", "version": "10.0", "confidence": "high", "platform": "windows"}
        cpes = build_service_cpes(service, "Windows Server 2025 Datacenter")
        self.assertEqual([c["role"] for c in cpes], ["service", "os", "stack"])
        self.assertIn(".net_framework:4.8.1", cpes[2]["cpe"])
        self.assertEqual(cpes[2]["source"], "inference")

        other = {"product": "Microsoft IIS", "version": "10.0", "confidence": "high", "platform": "windows"}
        cpes = build_service_cpes(other, "Windows Server 2019 Datacenter")
        self.assertEqual([c["role"] for c in cpes], ["service", "os"])


class HttpFingerprintTests(unittest.TestCase):
    def test_apache_banner_and_cpes(self):
        with local_http_server() as port:
            svc = fingerprint_service("127.0.0.1", port, timeout=1.0, os_hint="Ubuntu 20.04")
        self.assertEqual(svc["service"], "http")
        self.assertEqual(svc["product"], "Apache httpd")
        self.assertEqual(svc["version"], "2.4.49")
        self.assertEqual(svc["confidence"], "high")
        self.assertEqual(svc["platform"], "linux")
        self.assertIn("Apache/2.4.49 (Ubuntu)", svc["banner"])
        self.assertIn("Title: Apache2 Ubuntu Default Page: It works", svc["evidence"])
        cpes = {c["cpe"] for c in svc["cpes"]}
        self.assertIn("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", cpes)
        self.assertIn("cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:*:*:*:*", cpes)
        self.assertEqual(svc["cves"], [])
        self.assertEqual(svc["risk_label"], "none")


class BannerFingerprintTests(unittest.TestCase):
    def test_openssh_banner(self):
        with banner_server(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-3ubuntu0.13\r\n") as port:
            svc = fingerprint_service("127.0.0.1", port, timeout=1.0, os_hint="Ubuntu 20.04")
        self.assertEqual(svc["service"], "ssh")
        self.assertEqual(svc["product"], "OpenSSH")
        self.assertEqual(svc["version"], "8.2p1")
        self.assertEqual(svc["method"], "ssh-banner")
        cpes = {c["cpe"] for c in svc["cpes"]}
        self.assertIn("cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", cpes)
        self.assertEqual(svc["platform"], "linux")

    def test_vsftpd_banner(self):
        with banner_server(b"220 (vsFTPd 3.0.5)\r\n") as port:
            svc = fingerprint_service("127.0.0.1", port, timeout=1.0, os_hint="Ubuntu 20.04")
        self.assertEqual(svc["service"], "ftp")
        self.assertEqual(svc["product"], "vsftpd")
        self.assertEqual(svc["version"], "3.0.5")


if __name__ == "__main__":
    unittest.main()
