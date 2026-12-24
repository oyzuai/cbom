#!/usr/bin/env python3
"""Tests of what doesn't need a release: python3 watch/test_watch.py"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import box
import hello
import reader
import releases
import report
import watch


def found(name, *places, **properties):
    """A finding as our program writes it. A place is a location and what is said of it."""
    listed = [{"name": f"oyzu-cbom:{key.replace('_', '-')}", "value": value} for key, value in properties.items()]
    places = [{"location": location, "additionalContext": context} for location, context in places]
    return {"type": "cryptographic-asset", "name": name, "properties": listed, "evidence": {"occurrences": places}}


def file(*reasons):
    listed = [{"name": "oyzu-cbom:not-read", "value": reason} for reason in reasons]
    return {"type": "file", "name": "a", "properties": listed}


class Releases(unittest.TestCase):
    def test_newest_of_each_line(self):
        go = ["1.27", "1.27.5", "1.27.10", "1.28rc1", "1.28beta2", "1.26.12", "1.25.9"]
        self.assertEqual(releases.newest(go, {"lines": 2, "keep": 3}), ["1.28rc1", "1.27.10", "1.26.12"])
        self.assertEqual(releases.newest([*go, "1.28"], {"lines": 2, "keep": 1}), ["1.28"])

    def test_the_build_of_java_is_no_part_of_its_version(self):
        java = ["27+35", "27.0.1+8", "27.0.1.1+4", "27.0.1.1+3"]
        self.assertEqual(releases.newest(java, {"lines": 1}), ["27.0.1.1+4"])

    def test_names_that_are_no_versions(self):
        self.assertEqual(releases.newest(["../../etc", "1.2.3;id", "3.6.5"], {"lines": 2}), ["3.6.5"])

    def test_a_wrong_checksum_unpacks_nothing(self):
        with tempfile.TemporaryDirectory() as cache:
            with mock.patch.object(releases, "source", return_value=("https://x/y", "sha256", "00")):
                with mock.patch.object(releases, "fetch", return_value=b"not that"):
                    with self.assertRaisesRegex(ValueError, "checksum"):
                        releases.unpacked("go", "1.27.5", cache)
            self.assertEqual(list(Path(cache).iterdir()), [])


class Hello(unittest.TestCase):
    def test_what_openssl_sends(self):
        client = ["sh", "-c", 'exec openssl s_client -tls1_3 -groups X25519:P-256 -connect "127.0.0.1:$0"']
        offer = hello.read(hello.sent(client, {}))
        self.assertEqual(offer["groups"], ["X25519", "P-256"])
        self.assertEqual(offer["versions"], ["1.3"])
        self.assertIn("0x1301", offer["suites"])

    def test_a_client_that_never_connects(self):
        self.assertIsNone(hello.sent(["true"], {}))

    def test_something_else_than_tls(self):
        with self.assertRaises(ValueError):
            hello.read(b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n")


class Reader(unittest.TestCase):
    uses = {"use1": "a.One", "use2": "a.Two", "use12": "a.Twelve"}

    def test_the_three_answers(self):
        document = {"components": [found("AES", ("x", "own-call from main.use1")), file("x: uses a.Two, and what that does is not known")]}
        answers = reader.answers(document, self.uses)
        self.assertEqual(answers, {"a.One": "AES", "a.Two": "said", "a.Twelve": "silent"})

    def test_a_file_for_each_use(self):
        document = {"components": [found("AES", ("use12.js", "own-call from module")), file("use2.js: asks for \"x\"")]}
        answers = reader.answers(document, self.uses)
        self.assertEqual(answers, {"a.One": "silent", "a.Two": "said", "a.Twelve": "AES"})

    def test_being_there_is_no_answer(self):
        document = {"components": [found("SHA3-512", ("x", "library-name"), ("x", "linked from main.use1"))]}
        self.assertEqual(reader.answers(document, self.uses)["a.One"], "silent")

    def test_a_report_that_was_cut_short(self):
        document = {"components": [found("AES", ("x", "own-call from main.use1"), occurrences="21 in x, 20 listed")]}
        with self.assertRaises(ValueError):
            reader.answers(document, self.uses)

    def test_tls_groups(self):
        tls = found("TLS", ("client", "own-call"), groups_from="default")
        tls["cryptoProperties"] = {"protocolProperties": {"cipherSuites": [{"tlsGroups": ["X25519"]}]}}
        self.assertEqual(reader.groups({"components": [tls]}), ["X25519"])
        tls["properties"][0]["value"] = "config"
        self.assertIsNone(reader.groups({"components": [tls]}))


class Gaps(unittest.TestCase):
    def result(self, **more):
        return {"version": "2", "names": {"a": "AES", "b": "said"}, "untried": {}, "offers": {}, **more}

    def test_nothing_open(self):
        self.assertEqual(watch.gaps(self.result(), None, {}), [])

    def test_silence_needs_a_decision(self):
        result = self.result(names={"x.Sign": "silent", "x.Error": "silent"})
        self.assertEqual(watch.gaps(result, None, {"nothing": {"*.Error": "a text"}}), ["silent about x.Sign"])

    def test_wrong_groups(self):
        offers = {"tlskex=pq": {"groups": ["X"], "reader": ["X", "Y"]}, "nothing": {"groups": ["0x1234"], "reader": None}}
        gaps = watch.gaps(self.result(offers=offers), None, {})
        self.assertEqual(gaps[0], "wrong about what TLS offers with tlskex=pq set: Y")
        self.assertEqual(len(gaps), 3)

    def test_a_name_that_went_away(self):
        before = {"version": "1", "names": {"a": "AES", "b": "said", "c": "RSA"}}
        self.assertEqual(watch.gaps(self.result(), before, {}), ["c was there in 1"])
        self.assertEqual(watch.gaps(self.result(), before, {"gone": {"c": "removed"}}), [])


class Report(unittest.TestCase):
    def test_a_name_can_not_change_the_page(self):
        lines = "".join(report.together(["silent about a.`</details>\n# Checked | yes", "couldn't try x: [a](http://b)"]))
        self.assertEqual(lines.count("\n"), 2)
        for sign in ("</", "|", "]("):
            self.assertNotIn(sign, lines)


class Box(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.work = Path(self.folder.name)

    def test_it_has_no_network_and_none_of_our_settings(self):
        with mock.patch.dict("os.environ", {"A_SECRET": "x"}):
            text = box.run(["sh", "-c", "env; ls /sys/class/net /home /root 2>&1; cat /proc/net/dev"], self.work)
        self.assertNotIn("A_SECRET", text)
        self.assertNotIn("eth0", text)
        self.assertIn("cannot access '/home'", text)

    def test_it_writes_nowhere_else(self):
        given = self.work / "given"
        work = self.work / "work"
        given.mkdir()
        work.mkdir()
        box.run(["sh", "-c", f"echo a > /work/a; echo b > {given}/b || true; echo c > /usr/c || true"], work, [given])
        self.assertEqual([path.name for path in work.iterdir()], ["a"])
        self.assertEqual(list(given.iterdir()), [])
        self.assertFalse(Path("/usr/c").exists())

    def test_it_ends(self):
        with self.assertRaisesRegex(box.Failed, "more than 1 seconds"):
            box.run(["sleep", "30"], self.work, seconds=1)
        with self.assertRaisesRegex(box.Failed, "ended with 3"):
            box.run(["sh", "-c", "exit 3"], self.work)


if __name__ == "__main__":
    unittest.main()
