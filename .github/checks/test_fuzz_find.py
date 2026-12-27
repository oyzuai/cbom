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
                fuzz_find.ask(1, "1" * 40, Path(folder))
        self.assertEqual(api.call_args.args[1]["ref"], "fix")

    def test_what_comes_back_stays_in_the_folder(self):
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()):
            with (patch.object(fuzz_find, "gh_api", return_value=b'{"workflow_run_id": 7}') as api,
                  patch.object(fuzz_find, "job_log"), patch.object(fuzz_find, "opened", return_value=[find("../../x")])):
                fuzz_find.ask(1, "1" * 40, Path(folder) / "out", "main")
            self.assertEqual(json.loads(json.dumps(api.call_args.args[1]))["inputs"]["pull"], "1")
            self.assertEqual({path.name for path in (Path(folder) / "out").iterdir()}, {"keys-______x", "keys-______x.txt"})


if __name__ == "__main__":
    unittest.main()
