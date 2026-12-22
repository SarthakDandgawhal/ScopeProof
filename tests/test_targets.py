"""Tests for target validation, scope classification, and port-spec parsing."""

from __future__ import annotations

import unittest

from scopeproof.discovery import parse_ports
from scopeproof.targets import TargetError, ValidationError, is_lab_ip, resolve_target, validate_target


class TargetValidationTests(unittest.TestCase):
    def test_accepts_ip_hostname_and_localhost(self):
        self.assertEqual(validate_target("127.0.0.1").host, "127.0.0.1")
        spec = validate_target("Lab-Win2025.Corp.Test")
        self.assertEqual(spec.host, "lab-win2025.corp.test")
        self.assertFalse(spec.is_ip)
        self.assertEqual(validate_target("localhost").host, "localhost")
        self.assertEqual(validate_target("::1").version, 6)

    def test_rejects_urls_cidrs_lists_and_ports(self):
        for bad in ["http://example.test", "10.0.0.0/24", "a.test, b.test", "host:80", "a b", "", "999.1.1.1", "user@host"]:
            with self.subTest(bad=bad):
                with self.assertRaises(TargetError):
                    validate_target(bad)

    def test_resolve_ip_and_localhost(self):
        spec = validate_target("127.0.0.1")
        self.assertEqual(resolve_target(spec), "127.0.0.1")
        self.assertEqual(resolve_target(validate_target("localhost")), "127.0.0.1")


class ScopeClassificationTests(unittest.TestCase):
    def test_lab_ranges(self):
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.9", "192.0.2.10", "198.51.100.7", "203.0.113.4"]:
            self.assertTrue(is_lab_ip(ip), ip)

    def test_public_ranges(self):
        for ip in ["8.8.8.8", "1.1.1.1", "93.184.216.34"]:
            self.assertFalse(is_lab_ip(ip), ip)


class PortSpecTests(unittest.TestCase):
    def test_presets(self):
        self.assertEqual(len(parse_ports("top100")), 100)
        self.assertIn(80, parse_ports("web"))
        self.assertEqual(len(parse_ports("all")), 65535)
        self.assertEqual(parse_ports(None), parse_ports("top100"))

    def test_ranges_and_lists(self):
        self.assertEqual(parse_ports("80,443,8000-8002,443"), [80, 443, 8000, 8001, 8002])

    def test_invalid_specs(self):
        for bad in ["0", "70000", "90-80", "abc", "1-70000"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    parse_ports(bad)


if __name__ == "__main__":
    unittest.main()
