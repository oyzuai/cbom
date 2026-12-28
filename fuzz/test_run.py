#!/usr/bin/env python3
"""What the night makes of its finds, with a tool that is made up."""

import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import run

PANIC = b"thread '<unnamed>' panicked at src/crypto/material.rs:7:1:\nplanted\n"
SLOW = b"==1== ERROR: libFuzzer: timeout after 6 seconds\n"


def tool(content):
    """Slow for a large file with SLOW in it, and broken by a short one. OTHER breaks it elsewhere."""
    if b"OTHER" in content:
        return 77, PANIC.replace(b"planted", b"another")
    if b"QUOTES" in content:
        return 77, PANIC + SLOW
    if b"SAYS" in content:
        return 77, PANIC.replace(b"planted", SLOW.strip())
    if b"INLINE" in content:
        return 77, b"it said " + SLOW
    if b"BREAKS" in content or b"SLOW" in content and len(content) < 100:
        return 77, PANIC
    return (70, SLOW) if b"SLOW" in content else (0, b"")


class Night(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.made = None

        def again(_, *arguments, **__):
            if "-minimize_crash=1" in arguments:
                [into] = [each.split("=", 1)[1] for each in arguments if str(each).startswith("-exact_artifact_path=")]
                Path(into).write_bytes(self.made)
            code, said = tool(Path(arguments[-1]).read_bytes())
            return subprocess.CompletedProcess([], code, said)

        patched = patch.object(run, "again", again)
        patched.start()
        self.addCleanup(patched.stop)

    def shrunk(self, name, content, made):
        path = self.folder / name
        path.write_bytes(content)
        self.made = made
        return run.shrink("keys", run.Find("keys", path, time.monotonic() + 100)).path.read_bytes()

    def test_a_slow_file_stays_slow(self):
        large = b"\0SLOW" + bytes(1000)
        self.assertEqual(self.shrunk("timeout-1", large, b"\0SLOW"), large)
        smaller = b"\0SLOW" + bytes(200)
        self.assertEqual(self.shrunk("timeout-2", large, smaller), smaller)

    def test_a_crash_stays_the_same_crash(self):
        large = b"\0BREAKS" + bytes(1000)
        self.assertEqual(self.shrunk("crash-1", large, b"\0OTHER"), large)
        self.assertEqual(self.shrunk("crash-2", large, b"\0BREAKS"), b"\0BREAKS")

    def test_only_the_fuzzer_itself_says_that_a_file_is_slow(self):
        for content, how in {b"SLOW" + bytes(100): "timeout", b"QUOTES": "crash", b"SAYS": "crash", b"INLINE": "crash"}.items():
            path = self.folder / "crash-said"
            path.write_bytes(content)
            self.assertEqual(run.Find("keys", path, time.monotonic() + 100).how, how, content)

    def test_the_first_byte_comes_back_unless_the_find_began_there(self):
        self.assertEqual(self.shrunk("crash-1", b"\1" + bytes(1000) + b"BREAKS", b"\0BREAKS"), b"\1BREAKS")
        self.assertEqual(self.shrunk("crash-2", b"BREAKS" + bytes(1000), b"xBREAKS"), b"BBREAKS")
        self.assertEqual(self.shrunk("crash-3", b"\1BREAKS" + bytes(1000), b"BREAKS"), b"BREAKS")
        self.assertEqual(self.shrunk("crash-4", b"\1BREAKS", b""), b"\1BREAKS")

    def test_many_small_files_leave_room_for_a_larger_one(self):
        for number in range(30):
            (self.folder / f"crash-{number}").write_bytes(bytes(20))
        (self.folder / "crash-large").write_bytes(bytes(2000))
        (self.folder / "slow-unit-1").write_bytes(bytes(5))
        kept = run.smallest("keys", self.folder)
        self.assertEqual(len(kept), run.OF_EACH + 1)
        self.assertEqual(kept[-1].name, "crash-large")
        self.assertEqual(set(self.folder.iterdir()), set(kept))

    def test_an_open_alert_closes_only_once_its_file_was_read_well(self):
        def alert(content):
            path = self.folder / "crash-open"
            path.write_bytes(content)
            find = run.Find("keys", path, time.monotonic() + 100)
            return {"name": find.name, "help": f"base64 -d <<<'{find.packed}' | gunzip", "message": "m", "file": "src/a.rs", "line": 3}

        def names(alerts, seconds):
            about = run.report("keys", [], [], alerts, self.folder, "commit", time.monotonic() + seconds)
            return [each["ruleId"] for each in about["runs"][0]["results"]]

        broken, fixed = alert(b"\0BREAKS"), alert(b"\0") | {"name": "crash/keys/0"}
        self.assertEqual(names([broken, fixed], 100), [broken["name"]])
        self.assertEqual(names([broken, fixed], -1), [broken["name"], fixed["name"]])


if __name__ == "__main__":
    unittest.main()
