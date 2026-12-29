import unittest

from mail_proxy_report import coverage_reduced, read_report


class MailProxyReportTests(unittest.TestCase):
    def test_caddyfile_adapter_separator(self):
        from mail_proxy_report import caddyfile_input

        for ending in (b"\n", b"\r\n"):
            config = b"example.test" + ending
            self.assertEqual(caddyfile_input(config + b"---------- \t" + ending + b"{}"), config)
        for fixture in (b"example.test", b"a\n----------\nb\n----------\nc"):
            with self.assertRaises(ValueError):
                caddyfile_input(fixture)

    def test_requires_caddy_fixtures(self):
        from mail_proxy_report import validate_caddy_fixtures

        with self.assertRaises(ValueError):
            validate_caddy_fixtures([])

    def test_unread_locations_must_remain_or_be_resolved(self):
        from mail_proxy_report import missing_unread_locations

        first = [
            "2 times, such as in sample.conf:3 (option): is not read",
            "sample.conf:7 (other): is not read",
        ]
        second = ["sample.conf:3 (option): has an unresolved value"]
        self.assertEqual(missing_unread_locations("sample.conf", first, second), {(7, "other")})
        self.assertEqual(missing_unread_locations("sample.conf", first, second, {(7, "other")}), set())
        self.assertEqual(
            missing_unread_locations("sample.conf", first, ["sample.conf:3 (different): is not read"]),
            {(3, "option"), (7, "other")},
        )
        self.assertEqual(
            missing_unread_locations(
                "sample.conf",
                ["sample.conf: file is incomplete", "sample.conf:2: content is unresolved"],
                ["sample.conf: another file-level reason"],
            ),
            {(2, "")},
        )

    def test_artifact_coverage_and_evidence(self):
        bill = {
            "metadata": {"tools": {"components": []}},
            "components": [
                {
                    "type": "file",
                    "bom-ref": "artifact:1:sample",
                    "properties": [
                        {"name": "oyzu-cbom:coverage", "value": "partial"},
                        {"name": "oyzu-cbom:not-read", "value": "sample:3 (option) is unresolved"},
                    ],
                },
                {
                    "type": "cryptographic-asset",
                    "name": "TLS",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {
                            "cipherSuites": [{"name": "TLS_AES_128_GCM_SHA256"}, {"tlsGroups": ["X25519"]}],
                        },
                    },
                    "evidence": {
                        "occurrences": [
                            {"line": 3, "symbol": "tls", "additionalContext": "config"}
                        ]
                    },
                },
            ],
        }
        self.assertEqual(
            read_report(bill),
            (
                "partial",
                {("TLS", "asset", "protocol"), ("TLS", "group", "X25519"), ("TLS", "suite", "TLS_AES_128_GCM_SHA256")},
                {("TLS", 3, "tls", "config")},
                ["sample:3 (option) is unresolved"],
            ),
        )
        self.assertTrue(coverage_reduced("covered", "partial"))
        self.assertTrue(coverage_reduced("partial", "not-covered"))
        self.assertFalse(coverage_reduced("not-covered", "covered"))


if __name__ == "__main__":
    unittest.main()
