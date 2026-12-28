import base64
import gzip
from io import StringIO
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fuzz_find
from review_transport import recipient


def find(name="crash-1", content=b"\0secret"):
    return {"target": "keys", "name": name, "breaks_again": True, "said": "panicked at secret",
            "file": base64.b64encode(gzip.compress(content, mtime=0)).decode()}


class FuzzFind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.key, cls.certificate = recipient(Path(folder.name))

    def test_only_the_key_opens_it_and_its_size_says_nothing(self):
        nothing = fuzz_find.locked([], self.certificate)
        one = fuzz_find.locked([find()], self.certificate)
        self.assertEqual(len(nothing), len(one))
        self.assertNotIn("secret", one)
        log = "".join(f"2026-12-27T18:00:00.0000000Z {line}\n" for line in ["##[group]Run", *one.splitlines(), "end"])
        self.assertEqual(fuzz_find.opened(log, self.key), [find()])
        self.assertEqual(fuzz_find.opened(nothing, self.key), [])
        with TemporaryDirectory() as folder, self.assertRaises(subprocess.CalledProcessError):
            fuzz_find.opened(one, recipient(Path(folder))[0])

    def test_a_file_without_room_is_named(self):
        large = find("crash-2", os.urandom(fuzz_find.SIZE))
        opened = fuzz_find.opened(fuzz_find.locked([large, find()], self.certificate), self.key)
        self.assertEqual(opened, [large | {"file": None}, find()])

    def test_the_job_says_nothing_else(self):
        with TemporaryDirectory() as folder:
            here = Path(folder)
            (here / "artifacts/keys").mkdir(parents=True)

            sizes = []

            def quick():
                self.assertNotIn("CERTIFICATE", os.environ)
                sizes.append(len(os.environ.get("ROOM", "")))
                if len(sizes) < 3:
                    return True
                print("keys: FOUND secret")
                (here / "artifacts/keys/crash-1").write_bytes(b"\0secret")
                return False

            run = SimpleNamespace(HERE=here, TARGETS={"keys": {}}, quick=quick,
                                  again=lambda *_: SimpleNamespace(returncode=77, stdout=b"panicked at secret"))
            env = {"CERTIFICATE": base64.b64encode(self.certificate).decode()}
            waits = []
            with (patch.dict(sys.modules, run=run), patch.dict(os.environ, env), patch.object(fuzz_find, "sleep", waits.append),
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(fuzz_find.main(["answer"]), 0)
                self.assertEqual(sizes, [0, 336, 672])
                os.environ.update(env)
                run.again = lambda *_: 1 / 0
                self.assertEqual(fuzz_find.main(["answer"]), 1)
        # It takes equally long with a find, without one and when it goes wrong.
        self.assertEqual(len(waits), 2)
        self.assertTrue(all(fuzz_find.WHOLE - 60 < wait <= fuzz_find.WHOLE for wait in waits))
        self.assertTrue(out.getvalue().startswith(fuzz_find.BEGIN))
        self.assertNotIn("secret", out.getvalue() + err.getvalue())
        self.assertEqual(fuzz_find.opened(out.getvalue(), self.key), [find()])

    def test_not_even_a_program_that_it_starts_is_heard(self):
        code = ("import fuzz_find, subprocess, sys\n"
                "with fuzz_find.silence(): subprocess.run('echo secret; echo secret >&2', shell=True)\nprint('after')")
        done = subprocess.run([sys.executable, "-B", "-c", code], cwd=Path(__file__).parent, capture_output=True, text=True)
        self.assertEqual((done.stdout, done.stderr), ("after\n", ""))

    def test_the_branch_of_the_pull_request_is_used(self):
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()):
            answers = [b'{"head": {"ref": "fix"}}', b'{"workflow_run_id": 7}']
            with (patch.object(fuzz_find, "gh_api", side_effect=answers) as api,
                  patch.object(fuzz_find, "job_log"), patch.object(fuzz_find, "opened", return_value=[])):
                fuzz_find.ask_again(1, "1" * 40, Path(folder))
        self.assertEqual(api.call_args.args[1]["ref"], "fix")

    def test_what_comes_back_stays_in_the_folder(self):
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()):
            with (patch.object(fuzz_find, "gh_api", return_value=b'{"workflow_run_id": 7}') as api,
                  patch.object(fuzz_find, "job_log"), patch.object(fuzz_find, "opened", return_value=[find("../../x")])):
                fuzz_find.ask_again(1, "1" * 40, Path(folder) / "out", "main")
            self.assertEqual(json.loads(json.dumps(api.call_args.args[1]))["inputs"]["pull"], "1")
            self.assertEqual({path.name for path in (Path(folder) / "out").iterdir()}, {"keys-______x", "keys-______x.txt"})

    def test_a_question_without_an_answer_does_not_lose_the_key(self):
        answers = [subprocess.CalledProcessError(1, "gh"), b"", b'{"status": "in_progress"}', b'{"status": "completed"}',
                   b'{"jobs": [{"id": 5, "name": "Show what is open", "conclusion": "success"}]}', b"log"]
        with patch.object(fuzz_find, "gh_api", side_effect=answers), patch.object(fuzz_find, "sleep") as wait:
            self.assertEqual(fuzz_find.job_log(7, "Show what is open"), "log")
        self.assertEqual(wait.call_count, 3)


def alert(number, about):
    return {"number": number, "created_at": "2026-12-27T19:00:00Z", "rule": {"id": "crash/keys/0123", "help": about},
            "most_recent_instance": {"commit_sha": "1" * 40, "message": {"text": "panicked at secret"},
                                     "location": {"path": "src/a.rs", "start_line": 3}}}


class Open(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.key, self.certificate = recipient(self.folder)

    def shown(self, alerts):
        """What the job writes, and how long it waits."""
        env = {"CERTIFICATE": base64.b64encode(self.certificate).decode(), "GITHUB_API_URL": "https://api.example",
               "GITHUB_REPOSITORY": "a/b", "GITHUB_TOKEN": "token"}
        api = SimpleNamespace(pages=lambda *_, **query: self.asked.append(query) or iter([alerts[:1], alerts[1:]]),
                              get=lambda path: next(one for one in alerts if path.endswith(f"/{one['number']}")))
        self.asked, waits = [], []
        with (patch.dict(os.environ, env), patch.object(fuzz_find, "GitHub", return_value=api),
              patch.object(fuzz_find, "sleep", waits.append),
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            code = fuzz_find.main(["answer-open"])
        self.assertTrue(all(fuzz_find.WHOLE_OPEN - 30 < wait <= fuzz_find.WHOLE_OPEN for wait in waits))
        self.assertEqual(len(waits), 1)
        self.assertNotIn("secret", out.getvalue() + err.getvalue())
        return code, out.getvalue()

    def test_what_is_open_comes_back_with_its_file(self):
        packed = find()["file"]
        code, text = self.shown([alert(3, f"At 1:\n\n```\nbase64 -d <<<'{packed}' | gunzip > found\n```"),
                                 alert(4, "# 9 bytes are too many to put here.")])
        self.assertEqual(code, 0)
        self.assertEqual(self.asked, [{"state": "open", "tool_name": "Fuzzing", "ref": "refs/heads/main"}])
        with (patch.object(fuzz_find, "gh_api", return_value=b'{"workflow_run_id": 7}') as api,
              patch.object(fuzz_find, "job_log", return_value=text), patch.object(fuzz_find, "recipient",
              return_value=(self.key, self.certificate)), redirect_stdout(StringIO())):
            self.assertEqual(fuzz_find.main(["--open", str(self.folder / "out")]), 0)
        self.assertEqual((api.call_args.args[0], api.call_args.args[1]["ref"]),
                         ("actions/workflows/fuzz-open.yml/dispatches", "main"))
        out = self.folder / "out"
        self.assertEqual((out / "crash_keys_0123-3").read_bytes(), b"\0secret")
        self.assertIn("panicked at secret\nsrc/a.rs:3", (out / "crash_keys_0123-3.txt").read_text())
        self.assertIn("too many", (out / "crash_keys_0123-4.txt").read_text())
        self.assertFalse((out / "crash_keys_0123-4").exists())

    def test_the_log_is_the_same_length_with_nothing_open_and_says_no_more_when_it_fails(self):
        self.assertEqual(len(self.shown([])[1]), len(self.shown([alert(3, "secret")])[1]))
        self.assertEqual(self.shown([{"number": "secret"}]), (1, ""))

    def test_one_of_the_two_is_asked(self):
        for wrong in (["x"], ["--open", "--pull", "1", "--commit", "1" * 40, "x"], ["--pull", "1", "x"]):
            with self.subTest(wrong), self.assertRaises(SystemExit), redirect_stderr(StringIO()):
                fuzz_find.main(wrong)


if __name__ == "__main__":
    unittest.main()
