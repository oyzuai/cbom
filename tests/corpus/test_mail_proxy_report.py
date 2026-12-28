import unittest

from mail_proxy_report import coverage_reduced, read_report


class MailProxyReportTests(unittest.TestCase):
    def test_artifact_coverage_and_evidence(self):
        bill = {
            "metadata": {"tools": {"components": []}},
            "components": [
                {
                    "type": "file",
                    "bom-ref": "artifact:1:sample",
                    "properties": [{"name": "oyzu-cbom:coverage", "value": "covered"}],
                },
                {
                    "type": "cryptographic-asset",
                    "name": "TLS",
                    "cryptoProperties": {"assetType": "protocol"},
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
            ("covered", {("TLS", "asset", "protocol")}, {("TLS", 3, "tls", "config")}),
        )
        self.assertTrue(coverage_reduced("covered", "partial"))
        self.assertTrue(coverage_reduced("partial", "not-covered"))
        self.assertFalse(coverage_reduced("not-covered", "covered"))


if __name__ == "__main__":
    unittest.main()
