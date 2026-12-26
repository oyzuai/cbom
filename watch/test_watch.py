#!/usr/bin/env python3
"""Tests of what doesn't need a release: python3 watch/test_watch.py"""

import base64
import json
import os
import shutil
import subprocess
import sys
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

sys.path.insert(0, str(Path(__file__).parent / "service"))
import publish  # noqa: E402
import signin  # noqa: E402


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
            arguments = mock.Mock(library=["java", "go"], version=None, again=False)
            with (mock.patch.object(watch, "MEASURED", measured), mock.patch.object(releases, "listed", listed),
                  mock.patch.object(watch, "measure", return_value=result), mock.patch.object(watch, "write")):
                self.assertEqual(watch.work(arguments), 1)
            self.assertEqual([path.name for path in measured.iterdir()], ["go-1.27.json"])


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
        self.state, self.source, self.results = (self.folder / name for name in ("state", "source", "results"))
        for path in (self.state, self.source, self.results):
            path.mkdir()
        ours = self.folder / "ours"
        shutil.copytree(watch.HERE, ours / "watch", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(watch.KNOWLEDGE, ours / "knowledge")
        self.git("init", "--quiet", "-b", "main", at=ours)
        self.git("add", ".", at=ours)
        self.git("commit", "--quiet", "-m", "a", at=ours)
        self.origin = self.folder / "origin.git"
        self.git("clone", "--quiet", "--bare", str(ours), str(self.origin), at=self.folder)
        self.opened = []
        for patch in (mock.patch.object(publish, "ADDRESS", str(self.origin)), mock.patch.object(publish, "github", self.github)):
            patch.start()
            self.addCleanup(patch.stop)

    def github(self, path, body=None):
        if body:
            self.opened.append(body)
            return {"html_url": "x"}
        return [{"head": {"ref": one["head"], "repo": {"full_name": publish.REPOSITORY}}} for one in self.opened]

    def measured(self, version):
        """What the watch does with the source that it got."""
        publish.source(self.state, self.source)
        for path in (self.source / "watch/measured").iterdir():
            shutil.copy(path, self.results)
        path = self.results / "go-1.27.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "version": version}))
        publish.publish(self.state, self.results)

    def test_from_a_release_to_a_pull_request(self):
        before = self.git("rev-parse", "main", at=self.origin)
        self.measured("1.27.5")
        self.assertEqual(self.opened, [], "nothing was new")
        self.measured("1.27.6")
        self.measured("1.27.7")
        self.assertEqual(len(self.opened), 1, "the second one goes with the first")
        branch = self.opened[0]["head"]
        self.assertEqual(self.git("rev-list", "--count", f"main..{branch}", at=self.origin), "2")
        changed = self.git("diff", "--name-only", "main", branch, at=self.origin).split()
        self.assertEqual(changed, ["WATCHED.md", "knowledge/checked.json", "watch/measured/go-1.27.json"])
        self.assertIn("| Go | 1.27.7 |", self.git("show", f"{branch}:WATCHED.md", at=self.origin))
        self.assertEqual(self.git("rev-parse", "main", at=self.origin), before)
        publish.source(self.state, self.source)
        self.assertEqual(json.loads((self.source / "watch/measured/go-1.27.json").read_text())["version"], "1.27.7")

    def test_programs_only_come_from_main(self):
        self.measured("1.27.6")
        other = self.folder / "other"
        self.git("clone", "--quiet", "-b", self.opened[0]["head"], str(self.origin), str(other), at=self.folder)
        (other / "watch/watch.py").write_text("raise SystemExit('bad')")
        self.git("commit", "--quiet", "-am", "b", at=other)
        self.git("push", "--quiet", at=other)
        publish.source(self.state, self.source)
        self.assertNotIn("bad", (self.source / "watch/watch.py").read_text())
        self.measured("1.27.7")
        self.assertIn("| Go | 1.27.7 |", self.git("show", f"{self.opened[0]['head']}:WATCHED.md", at=self.origin))


class SignIn(unittest.TestCase):
    """The answers are those that GitHub's documentation describes, and not real ones."""

    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        (cls.folder / "app").write_text("12345\n")
        cls.openssl("genrsa", "-out", "key", "2048")

    @classmethod
    def openssl(cls, *arguments, **more):
        return subprocess.run(["openssl", *arguments], cwd=cls.folder, check=True, capture_output=True, **more).stdout

    def setUp(self):
        self.asked = []
        self.here = {"id": 7, "permissions": dict(signin.NEEDS)}
        self.reached = [{"full_name": signin.REPOSITORY}]
        self.rules = [{"type": "pull_request", "ruleset_id": 1}, {"type": "update", "ruleset_id": 2}]
        self.ruleset = {"current_user_can_bypass": "never"}
        self.tags = {**self.rule("only-owners-change-tags"), "id": 3, "current_user_can_bypass": "never"}
        patch = mock.patch.object(signin, "ask", self.ask)
        patch.start()
        self.addCleanup(patch.stop)

    def rule(self, name):
        return json.loads((watch.HERE / f"service/rules/{name}.json").read_text())

    def ask(self, path, bearer, body=None):
        self.asked.append((path, body))
        path = path.removeprefix(f"repos/{signin.REPOSITORY}/").split("?")[0]
        return {"installation": self.here, "installation/repositories": {"repositories": self.reached},
                "app/installations/7/access_tokens": {"token": f"token-{len(self.asked)}"},
                "rules/branches/main": self.rules, "rulesets/2": self.ruleset, "rulesets/3": self.tags,
                "rulesets": [{"id": 1, "target": "branch", "enforcement": "active"}, self.tags]}[path]

    def refused(self, why):
        with self.assertRaisesRegex(signin.Refused, why):
            signin.sign_in(self.folder, write=True)
        rights = [body["permissions"] for _, body in self.asked if body]
        self.assertNotIn("contents", [name for one in rights for name in one], "no key that can do something")

    def test_a_key_that_can_only_do_what_the_step_needs(self):
        self.assertTrue(signin.sign_in(self.folder, write=False).startswith("token-"))
        self.assertEqual(self.asked[-1][1], {"repositories": ["cbom"], "permissions": {"contents": "read", "pull_requests": "read"}})
        signin.sign_in(self.folder, write=True)
        self.assertEqual(self.asked[-1][1]["permissions"], {"contents": "write", "pull_requests": "write"})

    def test_only_while_a_rule_keeps_it_off_main(self):
        for answer in ({"current_user_can_bypass": "exempt"}, {"current_user_can_bypass": None}, {}):
            self.ruleset = answer
            self.refused("can never bypass")
            self.asked = []
        self.rules = self.rules[:1]
        self.refused("no rule keeps the App from changing main")

    def test_only_while_a_rule_keeps_it_off_tags(self):
        some = {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}}
        less = {"ref_name": {"include": ["~ALL"], "exclude": ["refs/tags/x"]}}
        whole = self.tags
        for change in ({"enforcement": "disabled"}, {"target": "branch"}, {"conditions": some}, {"conditions": less},
                       {"rules": whole["rules"][:2]}, {"current_user_can_bypass": "exempt"}, {"current_user_can_bypass": None}):
            self.tags = {**whole, **change}
            self.asked = []
            self.refused("from every tag")

    def test_the_rules_only_exempt_owners(self):
        owners = [{"actor_id": None, "actor_type": "OrganizationAdmin", "bypass_mode": "exempt"}]
        for name in ("main", "tags"):
            rule = self.rule(f"only-owners-change-{name}")
            self.assertEqual((rule["enforcement"], rule["bypass_actors"]), ("active", owners))

    def test_an_app_that_can_do_or_reach_more(self):
        self.reached.append({"full_name": "oyzuai/platform"})
        self.refused("only be installed on oyzuai/cbom, and is on oyzuai/cbom, oyzuai/platform")
        self.asked = []
        self.here["permissions"]["administration"] = "write"
        self.refused("has the permissions")

    def test_the_signature_is_right(self):
        text, _, signature = signin.statement(self.folder).rpartition(".")
        header, body = (json.loads(base64.urlsafe_b64decode(part + "==")) for part in text.split("."))
        self.assertEqual((header["alg"], body["iss"]), ("RS256", "12345"))
        self.assertLess(body["exp"] - body["iat"], 600)
        self.openssl("rsa", "-in", "key", "-pubout", "-out", "public")
        (self.folder / "signature").write_bytes(base64.urlsafe_b64decode(signature + "=="))
        self.openssl("dgst", "-sha256", "-verify", "public", "-signature", "signature", input=text.encode())

    def test_half_a_key(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "app").write_text("1")
            (Path(folder) / "key").write_text("-----BEGIN RSA PRIVATE KEY-----\n")
            with self.assertRaisesRegex(signin.Refused, "all of it"):
                signin.statement(Path(folder))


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
