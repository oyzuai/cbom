"""No releases, network or scanner needed."""
import unittest
import interfaces as api


class Interfaces(unittest.TestCase):
    def test_answers(self):
        sample = {"a": "MD5", "b": "said", "c": "silent", "d": "silent"}
        groups = api.measured(sample, ["c"])
        self.assertEqual(groups, {"a": "known", "b": "unknown", "c": "nothing", "d": "unknown"})

    def test_unsupported_and_generic_names(self):
        self.assertEqual(api.measured({"name": "Unknown cipher-CBC"}, []), {"name": "unknown"})
        self.assertEqual(api.native(["crypto_scalarmult_ed25519", "crypto_box_seedbytes"]),
                         {"crypto_scalarmult_ed25519": "unknown", "crypto_box_seedbytes": "nothing"})

    def test_exact_comparison(self):
        old = {"a": (10001, 20003)}
        api.guard(old, old)
        for new in ({}, {"a": (10000, 20003)}, {"a": (0, 0)}):
            with self.assertRaises(ValueError):
                api.guard(old, new)

    def test_bad_baseline(self):
        for row in ("| x | Class | 1 | 4 | -1 | 1 | 4 | -33.33% |",
                    "| x | Class | 1 | 4 | 1 | 1 | 2 | 100.00% |"):
            with self.assertRaises(ValueError):
                api.counts(row)

    def test_no_choices(self):
        self.assertEqual(api.share(0, 0), "—")

    def test_facts(self):
        for sample in ["x\nx\n", "x\n", "x\n|x\n", "x\n" * 20001, ""]:
            with self.assertRaises(ValueError):
                api.facts(sample, 2)

    def test_snapshot(self):
        rows = api.collect()
        self.assertEqual(set(key.split("-")[0] for key in rows),
                         {"java", "bc", "python", "go", "dotnet", "node", "openssl", "sodium"})
        self.assertEqual(api.page(rows), api.PAGE.read_text(encoding="utf8"))
        self.assertEqual(api.gaps(rows), api.GAPS.read_text(encoding="utf8"))
        self.assertEqual(len(api.counts(api.page(rows))), len(rows))


if __name__ == "__main__":
    unittest.main()
