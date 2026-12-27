import os
import subprocess
import tempfile
import unittest

import contribution

GOOD = """## What it does
Reads more.

## AI use
- [ ] No AI wrote any part of this change
- [x] AI helped, and here is which tool and what it did:
  Some tool wrote the tests.

## Before you send it
- [x] I have read every line of this change and can explain it without asking an AI
- [x] I ran the checks in CONTRIBUTING.md and they pass
- [X] I wrote this description and will answer the review myself
- [x] Every commit is signed off by me (`git commit -s`)

## On behalf of a company?
"""


class Text(unittest.TestCase):
    def said(self, body):
        return " ".join(contribution.about_text(body))

    def test_a_form_that_is_filled_in(self):
        self.assertEqual(self.said(GOOD), "")
        self.assertEqual(self.said(GOOD.replace("\n", "\r\n")), "")

    def test_no_form(self):
        self.assertIn("AI use", self.said(""))
        self.assertIn("Before you send it", self.said(""))

    def test_none_or_both_boxes_for_ai(self):
        self.assertIn("exactly one", self.said(GOOD.replace("[x] AI", "[ ] AI")))
        self.assertIn("exactly one", self.said(GOOD.replace("[ ] No AI", "[x] No AI")))

    def test_ai_without_saying_which(self):
        self.assertIn("which tool", self.said(GOOD.replace("  Some tool wrote the tests.\n", "")))
        self.assertIn("which tool", self.said(GOOD.replace("Some tool wrote the tests.", "<!-- which tool -->")))

    def test_each_promise(self):
        for promise in ("I have read", "I ran", "I wrote", "Every commit"):
            text = GOOD.replace(f"[x] {promise}", f"[ ] {promise}").replace(f"[X] {promise}", f"[ ] {promise}")
            self.assertIn(promise.lower(), self.said(text))

    def test_boxes_in_a_comment_are_none(self):
        self.assertIn("missing", self.said(f"<!-- {GOOD} -->"))


class Commit(unittest.TestCase):
    def said(self, name, email, message):
        return " ".join(contribution.about_commit("0" * 40, name, email, message))

    def test_signed_by_its_author(self):
        self.assertEqual(self.said("Ada", "ada@example.com", "Do\n\nSigned-off-by: Ada <Ada@example.com>"), "")
        self.assertEqual(self.said("Claude Monet", "c@example.com", "Do\n\nSigned-off-by: Claude Monet <c@example.com>"), "")

    def test_not_signed_or_by_someone_else(self):
        self.assertIn("isn't signed", self.said("Ada", "ada@example.com", "Do"))
        self.assertIn("isn't signed", self.said("Ada", "ada@example.com", "Do\n\nSigned-off-by: Bob <bob@example.com>"))
        self.assertIn("isn't signed", self.said("Ada", "ada@example.com", "Talks of Signed-off-by: Ada <ada@example.com>"))

    def test_a_tool_cannot_sign(self):
        self.assertIn("tool", self.said("Claude", "noreply@anthropic.com", "Do\n\nSigned-off-by: Claude <noreply@anthropic.com>"))
        both = "Do\n\nSigned-off-by: Ada <ada@example.com>\nSigned-off-by: Copilot <copilot@github.com>"
        self.assertIn("tool", self.said("Ada", "ada@example.com", both))


class Whole(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("base")

    def git(self, *command):
        settings = ("-c", "user.name=Ada", "-c", "user.email=ada@example.com", "-c", "commit.gpgsign=false")
        return subprocess.run(["git", *settings, *command], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()

    def commit(self, *options):
        self.git("commit", "-q", "--allow-empty", "-m", *options)
        return self.git("rev-parse", "HEAD")

    def event(self, commit, **changes):
        pull = {"user": {"type": "User"}, "body": GOOD, "base": {"sha": self.base},
                "head": {"sha": commit, "repo": {"full_name": "ada/cbom"}}}  # fmt: skip
        return {"repository": {"full_name": "oyzuai/cbom"}, "pull_request": pull | changes}

    def test_every_commit_is_looked_at(self):
        first = self.commit("one\n\nwith text", "-s")
        self.assertEqual(contribution.problems(self.event(first)), [])
        bad = self.commit("two")
        last = self.commit("three", "-s")
        found = contribution.problems(self.event(last))
        self.assertEqual(len(found), 2)
        self.assertIn(bad[:12], found[0])
        self.assertIn("--signoff", found[1])

    def test_a_name_starts_no_line_of_its_own(self):
        self.git("-c", "user.name=Ada\r::error::Hello", "commit", "-q", "--allow-empty", "-m", "one")
        found = contribution.problems(self.event(self.git("rev-parse", "HEAD")))
        self.assertIn("\n::error::", found[0])
        self.assertEqual([contribution.plain(problem).count("\n") for problem in found], [0, 0])
        self.assertNotIn("\x1b", contribution.plain("a\x1b[31m\u2028::error::b"))
        self.assertEqual(len(contribution.plain("a\u2028::error::b").splitlines()), 1)

    def test_a_merge_needs_no_line(self):
        self.git("checkout", "-q", "-b", "work")
        self.commit("one", "-s")
        self.git("checkout", "-q", "main")
        self.base = self.commit("on main, by us")
        self.git("checkout", "-q", "work")
        self.git("merge", "-q", "--no-edit", "main")
        self.assertEqual(contribution.problems(self.event(self.git("rev-parse", "HEAD"))), [])

    def test_an_app_and_a_deleted_fork(self):
        head = self.commit("one", "-s")
        self.assertIn("person", contribution.problems(self.event(head, user={"type": "Bot"}))[0])
        self.assertIn("AI use", " ".join(contribution.problems(self.event(head, body=None, head={"sha": head, "repo": None}))))

    def test_our_own_are_not_asked(self):
        head = self.commit("one")
        ours = {"sha": head, "repo": {"full_name": "oyzuai/cbom"}}
        self.assertEqual(contribution.problems(self.event(head, body=None, head=ours)), [])


if __name__ == "__main__":
    unittest.main()
