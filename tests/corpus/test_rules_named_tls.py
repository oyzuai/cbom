"""Check the corpus comparison independently of the scanner binaries."""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "rules_named_tls", Path(__file__).with_name("rules-named-tls.py")
)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class Comparison(unittest.TestCase):
    def changes(self, before, after):
        reports = [
            {"rules": [dict(zip(("id", *proof.ANSWERS), ("tls10", *counts)))]}
            for counts in (before, after)
        ]
        output = io.StringIO()
        with (
            patch.object(proof.subprocess, "check_output", return_value=b"tests/corpus/file\0"),
            patch.object(proof, "scan", side_effect=reports),
            contextlib.redirect_stdout(output),
        ):
            proof.compare("before", "after")
        return output.getvalue()

    def test_a_break_cannot_turn_into_a_kept_answer(self):
        with self.assertRaises(AssertionError):
            self.changes((1, 0, 0), (0, 1, 0))

    def test_kept_and_open_changes_are_reported(self):
        output = self.changes((1, 1, 0), (1, 0, 1))
        self.assertIn("tests/corpus/file", output)
        self.assertIn("tls10 kept 1 -> 0", output)
        self.assertIn("tls10 unknown 0 -> 1", output)


if __name__ == "__main__":
    unittest.main()
