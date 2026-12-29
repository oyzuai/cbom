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
