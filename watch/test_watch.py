#!/usr/bin/env python3
"""Tests of what doesn't need a release: python3 watch/test_watch.py"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import box
import cloud_tls
import hello
import publish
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
    def test_pq_watch_reports_unreviewed_releases(self):
        with mock.patch("builtins.print") as tell:
            watch.pq_to_check({"openssl": ["3.5.0", "99.0.0"], "java": ["24+36"]})
        tell.assert_called_once_with("OpenSSL 99.0.0: no reviewed post-quantum availability row")

    def test_defaults_watch_only_reports_a_release_without_a_row(self):
        with mock.patch.object(releases, "tags", return_value=["10_0_P2", "9_9_P1", "10_1_P1"]):
            self.assertEqual(releases.unverified_default("OpenSSH", [{"versions": ["10.0p2"]}]), "10.1p1")
            self.assertIsNone(releases.unverified_default("OpenSSH", [{"versions": ["10.0p2", "10.1p1"]}]))
        with mock.patch.object(releases, "tags", return_value=["v0.60.0", "v0.62.0"]):
            self.assertIsNone(releases.unverified_default("golang.org/x/crypto", [{"versions": ["v0.62.0"]}]))
        table = [{"versions": ["11.0.33", "11.0.33.1"]}]
        self.assertTrue(releases.default_checked(table, "11.0.33.1+2", java=True))
        self.assertFalse(releases.default_checked(table, "11.0.34+1", java=True))

    def test_policy_watch_distinguishes_table_changes_from_page_layout(self):
        table = b"<table><tr><td>MODERN</td><td>Yes</td></tr></table>"
        digest = cloud_tls.fingerprint(table)
        self.assertEqual(cloud_tls.fingerprint(b"banner" + table.replace(b"Yes", b" Yes  ")), digest)
        self.assertNotEqual(cloud_tls.fingerprint(table.replace(b"Yes", b"No")), digest)
        with self.assertRaises(ValueError):
            cloud_tls.fingerprint(b"no table")

    def test_cloudfront_watch_includes_the_service_lists_and_version_note(self):
        page = (b"<table><tr><td>policy</td></tr></table>"
                b"<ul><li>group-A<p>TLS 1.3 only</p></li></ul>")
        digest = cloud_tls.fingerprint(page, lists=True)
        for change in [page.replace(b"group-A", b"group-B"), page.replace(b"1.3", b"1.2")]:
            self.assertNotEqual(cloud_tls.fingerprint(change, lists=True), digest)
            self.assertEqual(cloud_tls.fingerprint(change), cloud_tls.fingerprint(page))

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


    def test_a_redirect_away_from_https(self):
        request = releases.urllib.request.Request("https://x/y")
        with self.assertRaisesRegex(ValueError, "away from https"):
            releases.OnlyHttps().redirect_request(request, None, 302, "", {}, "http://x/y")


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

    def test_the_program_has_the_decisions_about_go(self):
        self.assertIn("crypto/hmac.Equal", watch.decisions()["go"]["nothing"])
        self.assertIn("node", watch.decisions())

    def test_only_what_has_nothing_open_is_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name in ("watch", "knowledge"):
                shutil.copytree(watch.HERE.parent / name, folder / name, ignore=shutil.ignore_patterns("__pycache__"))
            path = folder / "watch/measured/go-1.27.json"
            good = json.loads(path.read_text())

            def checked(**changed):
                path.write_text(json.dumps({**good, **changed}))
                subprocess.run([sys.executable, folder / "watch/watch.py", "report"], check=True)
                return good["version"] in json.loads((folder / "knowledge/checked.json").read_text()).get("go", [])

            self.assertTrue(checked())
            # It is looked at anew, whatever the file says about itself.
            self.assertFalse(checked(names={**good["names"], "crypto/new.Sign": "silent"}, gaps=[]))
            self.assertFalse(checked(untried={"crypto/new": "why"}, gaps=[]))
            self.assertFalse(checked(gaps=["crypto/old.Sign was there in 1.27.4"]))
            self.assertTrue(checked(gaps=["silent about crypto/hmac.Equal"]))

    def test_what_is_written_follows_from_the_results(self):
        checked = json.loads((watch.KNOWLEDGE / "checked.json").read_text())
        for library, versions in checked.items():
            measured = [json.loads(path.read_text())["version"] for path in watch.MEASURED.glob(f"{library}-*.json")]
            self.assertLessEqual(set(versions), set(measured))

    def test_wrong_groups(self):
        offers = {"tlskex=pq": {"groups": ["X"], "reader": ["X", "Y"]}, "nothing": {"groups": ["0x1234"], "reader": None}}
        gaps = watch.gaps(self.result(offers=offers), None, {})
        self.assertEqual(gaps[0], "wrong about what TLS offers with tlskex=pq set: Y")
        self.assertEqual(len(gaps), 3)

    def test_a_name_that_went_away(self):
        before = {"version": "1", "names": {"a": "AES", "b": "said", "c": "RSA"}}
        self.assertEqual(watch.gaps(self.result(), before, {}), ["c was there in 1"])
        self.assertEqual(watch.gaps(self.result(), before, {"gone": {"c": "removed"}}), [])


class Run(unittest.TestCase):
    def test_a_publisher_that_can_not_be_reached(self):
        with tempfile.TemporaryDirectory() as folder:
            measured = Path(folder) / "measured"
            listed = mock.Mock(side_effect=lambda library, settings: ["1.27.5"] if library == "go" else 1 / 0)
            result = {"library": "go", "names": {}, "new": [], "gaps": []}
            arguments = mock.Mock(library=["java", "go"], release=None, again=False)
            with (mock.patch.object(watch, "MEASURED", measured), mock.patch.object(releases, "listed", listed),
                  mock.patch.object(watch, "measure", return_value=result), mock.patch.object(watch, "write")):
                self.assertEqual(watch.work(arguments), 1)
            self.assertEqual([path.name for path in measured.iterdir()], ["go-1.27.json"])

    def test_a_release_by_name(self):
        self.assertEqual(watch.named("java=25.0.5.1+2"), ("java", "25.0.5.1+2"))
        for text in ("go", "go=", "rust=1.99.1", "go=1.27.5;id", "go=--again", "go=../x"):
            with self.subTest(text), self.assertRaises(argparse.ArgumentTypeError):
                watch.named(text)


class Report(unittest.TestCase):
    def test_a_name_can_not_change_the_page(self):
        lines = "".join(report.together(["silent about a.`</details>\n# Checked | yes", "couldn't try x: [a](http://b)"]))
        self.assertEqual(lines.count("\n"), 2)
        for sign in ("</", "|", "]("):
            self.assertNotIn(sign, lines)


class Publish(unittest.TestCase):
    """What comes from the user that runs releases isn't trusted."""

    good = {"library": "go", "version": "1.27.6", "platform": "x", "offers": {}, "defaults": None, "settings": [],
            "names": {"a": "AES"}, "untried": {}, "new": [], "since": None, "gaps": []}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def put(self, name, value):
        (self.folder / name).write_text(value if isinstance(value, str) else json.dumps(value))

    def test_a_result(self):
        self.put("go-1.27.json", self.good)
        self.assertEqual(list(publish.results(self.folder)), ["go-1.27.json"])

    def test_the_results_that_we_have(self):
        self.assertGreater(len(publish.results(watch.MEASURED)), 10)

    def test_what_is_no_result(self):
        wrong = [{"library": "rust"}, {"version": "1.27.6\n# x"}, {"more": 1}, {"names": {"a": 1}}, {"offers": {"a": []}}]
        for name, value in [("run.sh", "id"), ("go-1.27.json", "[]"), *(("go-1.27.json", {**self.good, **one}) for one in wrong)]:
            self.put(name, value)
            with self.subTest(value), self.assertRaises(ValueError):
                publish.results(self.folder)
            (self.folder / name).unlink()

    def test_a_link(self):
        with tempfile.NamedTemporaryFile("w") as other:
            json.dump(self.good, other)
            other.flush()
            (self.folder / "go-1.27.json").symlink_to(other.name)
            with self.assertRaises(OSError):
                publish.results(self.folder)


class PullRequest(unittest.TestCase):
    """The whole way, with a repository in a folder in the place of GitHub."""

    def git(self, *arguments, at):
        return subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", *arguments],
                              cwd=at, check=True, capture_output=True, text=True).stdout.strip()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        ours = self.folder / "ours"
        shutil.copytree(watch.HERE, ours / "watch", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(watch.KNOWLEDGE, ours / "knowledge")
        self.git("init", "--quiet", "-b", "main", at=ours)
        self.git("add", ".", at=ours)
        self.git("commit", "--quiet", "-m", "a", at=ours)
        self.origin = self.folder / "origin.git"
        self.git("clone", "--quiet", "--bare", str(ours), str(self.origin), at=self.folder)
        self.opened, self.others, self.checked = [], [], []
        self.checkout = self.folder / "checkout"
        for patch in (mock.patch.object(publish, "ADDRESS", str(self.origin)), mock.patch.object(publish, "github", self.github),
                      mock.patch.object(publish, "CHECKOUT", self.checkout), mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"})):
            patch.start()
            self.addCleanup(patch.stop)

    def github(self, path, body=None):
        if path.startswith("actions/"):
            self.checked.append(body["ref"])
            return None
        if body:
            self.opened.append(body)
            return {"html_url": "x"}
        ours = [{"head": {"ref": one["head"], "repo": {"full_name": publish.REPOSITORY}}} for one in self.opened]
        return self.others + ours

    def fetched(self):
        """A new machine with main, and the results that wait."""
        shutil.rmtree(self.checkout, ignore_errors=True)
        self.git("clone", "--quiet", str(self.origin), str(self.checkout), at=self.folder)
        publish.take(publish.waiting())
        return self.checkout / "watch/measured/go-1.27.json"

    def measured(self, version):
        path = self.fetched()
        path.write_text(json.dumps({**json.loads(path.read_text()), "version": version}))
        results = self.folder / "results"
        shutil.rmtree(results, ignore_errors=True)
        publish.collect(path.parent, results)
        publish.publish(results)

    def test_from_a_release_to_a_pull_request(self):
        before = self.git("rev-parse", "main", at=self.origin)
        self.measured("1.27.5")
        self.assertEqual(self.opened, [], "nothing was new")
        self.measured("1.27.6")
        self.measured("1.27.7")
        self.assertEqual(len(self.opened), 1, "the second one goes with the first")
        branch = self.opened[0]["head"]
        self.assertEqual(self.checked, [branch, branch])
        self.assertEqual(self.git("rev-list", "--count", f"main..{branch}", at=self.origin), "2")
        changed = self.git("diff", "--name-only", "main", branch, at=self.origin).split()
        self.assertEqual(changed, ["WATCHED.md", "knowledge/checked.json", "watch/measured/go-1.27.json"])
        self.assertIn("| Go | 1.27.7 |", self.git("show", f"{branch}:WATCHED.md", at=self.origin))
        self.assertEqual(self.git("rev-parse", "main", at=self.origin), before)
        self.assertEqual(json.loads(self.fetched().read_text())["version"], "1.27.7")

    def test_programs_only_come_from_main(self):
        self.measured("1.27.6")
        other = self.folder / "other"
        self.git("clone", "--quiet", "-b", self.opened[0]["head"], str(self.origin), str(other), at=self.folder)
        (other / "watch/watch.py").write_text("raise SystemExit('bad')")
        self.git("commit", "--quiet", "-am", "b", at=other)
        self.git("push", "--quiet", at=other)
        self.fetched()
        self.assertNotIn("bad", (self.checkout / "watch/watch.py").read_text())
        self.measured("1.27.7")
        self.assertIn("| Go | 1.27.7 |", self.git("show", f"{self.opened[0]['head']}:WATCHED.md", at=self.origin))

    def test_a_pull_request_of_a_stranger_is_none_of_ours(self):
        ours = {"full_name": publish.REPOSITORY}
        for name, home in [("watch/results-1", {"full_name": "a/cbom"}), ("watch/results-1", None),
                           ("watch/results-$(id)", ours), ("watch/results-1\nreleases=x", ours), ("a", ours)]:
            self.others = [{"head": {"ref": name, "repo": home}}]
            self.assertEqual(publish.waiting(), "", name)

    def test_what_is_new(self):
        out = self.folder / "out"
        self.fetched()
        listed = mock.Mock(side_effect=lambda library, settings: {"go": ["1.27.6"], "node": ["26.15.1"]}.get(library) or 1 / 0)
        with (mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(out)}), mock.patch.object(releases, "listed", listed),
              mock.patch.object(watch, "defaults_to_check"), mock.patch.object(cloud_tls, "check") as policies,
              mock.patch.object(watch, "MEASURED", self.checkout / "watch/measured")):
            self.assertEqual(publish.look(False), 1, "some publishers couldn't be reached")
            self.assertEqual(out.read_text(), "releases=go=1.27.6\nbranch=\n")
            publish.look(True)
            self.assertEqual(policies.call_count, 2)
            self.assertIn("releases=go=1.27.6 node=26.15.1\n", out.read_text())


class Rules(unittest.TestCase):
    def test_the_rules_only_exempt_owners(self):
        owners = [{"actor_id": None, "actor_type": "OrganizationAdmin", "bypass_mode": "exempt"}]
        for name in ("main", "tags"):
            rule = json.loads((watch.HERE.parent / f".github/rulesets/only-owners-change-{name}.json").read_text())
            self.assertEqual((rule["enforcement"], rule["bypass_actors"]), ("active", owners))


class Workflows(unittest.TestCase):
    """What would be easy to undo by accident."""

    def setUp(self):
        self.files = {path.name: path.read_text() for path in (watch.HERE.parent / ".github/workflows").glob("*.yml")}

    def test_every_action_is_a_commit(self):
        for name, text in self.files.items():
            for used in re.findall(r"\buses: (\S+)", text):
                if used.startswith("./"):  # Our own, at the commit that the workflow is from.
                    continue
                self.assertRegex(used, r"^(actions/[a-z-]+|github/codeql-action/[a-z-]+|ossf/scorecard-action)@[0-9a-f]{40}$", name)

    def test_only_the_last_job_of_the_watch_may_write(self):
        text = self.files["watch.yml"]
        before, publishes = text.split("\n  publish:\n")
        self.assertNotIn("write", re.sub("#.*", "", before))
        self.assertNotIn("measure.sh", publishes)
        self.assertIn("\npermissions: {}\n", text)
        self.assertNotIn("pull_request:", text)

    def test_strangers_get_nothing(self):
        for name, text in self.files.items():
            for word in ("secrets.", "actions/cache"):
                self.assertNotIn(word, text, name)
            if name != "guard.yml":
                self.assertNotIn("pull_request_target", text, name)
            else:
                self.assertRegex(text, r"(?m)^  pull_request_target: # zizmor: ignore\[dangerous-triggers\] -- .+")
            if name not in ("guard.yml", "ai-review.yml"):
                self.assertNotIn("workflow_run", text, name)

    def test_ai_review_uses_main_and_splits_permissions(self):
        text = self.files["ai-review.yml"]
        self.assertIn("    workflows: [Contribution]\n    types: [completed]", text)
        self.assertIn("\npermissions: {}\n", text)
        jobs = dict(re.findall(r"(?ms)^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n")[1]))
        self.assertEqual(set(jobs), {"read", "ask", "say", "private"})
        for name, job in jobs.items():
            self.assertIn("github.event.repository.private != true", job)
            self.assertIn("github.ref == 'refs/heads/main'", job)
            self.assertEqual(job.count("uses: actions/checkout@"), 1)
            self.assertIn("          ref: ${{ github.sha }}\n          persist-credentials: false\n", job)
            self.assertNotRegex(job, r"(?m)^\s+(?:repository|submodules|lfs):")
            writes = set(re.findall(r"(?m)^      ([-a-z]+): write$", job))
            self.assertEqual(writes, {"ask": {"id-token"}, "say": {"statuses"},
                                      "private": {"security-events"}, "read": set()}[name])

    def test_guard_checks_out_only_main(self):
        text = self.files["guard.yml"]
        self.assertRegex(text, r"(?m)^  workflow_run:")
        self.assertIn("    workflows: [Contribution]\n    types: [completed]", text)
        self.assertIn("    types: [opened, synchronize, reopened, edited]", text)
        jobs = dict(re.findall(r"(?ms)^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n")[1]))
        self.assertEqual(set(jobs), {"route", "guard"})
        for job in jobs.values():
            self.assertEqual(len(re.findall(r"(?m)^\s*-?\s*uses:", job)), 1)
            self.assertRegex(job, r"(?m)^\s*- uses: actions/checkout@[0-9a-f]{40}\b")
            self.assertIn("\n        with:\n          ref: refs/heads/main\n          persist-credentials: false\n", job)
        self.assertNotRegex(text, r"(?m)^\s+repository:")
        self.assertNotRegex(text, r"(?m)^\s+(?:submodules|lfs):")
        for command in re.findall(r"(?m)^\s*run: (.+)$", text):
            self.assertRegex(command, r"^python3 -I \.github/checks/guard\.py (?:route|check|finish)$")

    def test_contribution_notifies_guard_on_review_without_running_its_check(self):
        text = self.files["contribution.yml"]
        self.assertIn("  pull_request_review:\n    types: [submitted, dismissed]", text)
        self.assertIn("    if: github.event_name == 'pull_request' && github.event.repository.private != true", text)

    def test_guard_queues_by_pull_request_and_head(self):
        self.assertIn("\n      group: guard-pr-${{ needs.route.outputs.number }}-${{ needs.route.outputs.head }}\n", self.files["guard.yml"])


@unittest.skipIf(os.getuid() == 0, "the box is only made by an ordinary user")
class Box(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.work = Path(self.folder.name)

    def test_it_has_no_network_and_none_of_our_settings(self):
        with mock.patch.dict("os.environ", {"A_SECRET": "x"}):
            text = box.run(["sh", "-c", "env; ls /home /root /etc 2>&1; cat /proc/net/dev; echo a > /dev/null"], self.work)
        self.assertNotIn("A_SECRET", text)
        self.assertNotIn("eth0", text)
        self.assertNotIn("passwd", text)
        self.assertIn("cannot access '/home'", text)

    def test_its_kernel_is_not_ours(self):
        self.assertNotEqual(box.run(["cat", "/proc/version"], self.work), Path("/proc/version").read_text())

    def test_it_writes_nowhere_else(self):
        given = self.work / "given"
        work = self.work / "work"
        given.mkdir()
        work.mkdir()
        box.run(["sh", "-c", f"echo a > /work/a; echo b > {given}/b || true; echo c > /usr/c || true"], work, [given])
        self.assertEqual([path.name for path in work.iterdir()], ["a"])
        self.assertEqual(list(given.iterdir()), [])
        self.assertFalse(Path("/usr/c").exists())

    def test_it_ends_and_leaves_nothing_running(self):
        with mock.patch.object(tempfile, "tempdir", self.folder.name):
            with self.assertRaisesRegex(box.Failed, "more than 2 seconds"):
                box.run(["sleep", "30"], self.work, seconds=2)
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                program, _, rest = path.read_bytes().partition(b"\0")
                self.assertFalse(b"runsc" in program and self.folder.name.encode() in rest, rest)
            except OSError:
                pass  # It ended while we looked.
        with self.assertRaisesRegex(box.Failed, "ended with 3"):
            box.run(["sh", "-c", "exit 3"], self.work)


if __name__ == "__main__":
    unittest.main()
