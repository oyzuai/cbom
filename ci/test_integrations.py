"""Run locally with pre-commit, PyYAML and a current oyzu-cbom on PATH."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class Integrations(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.project = self.home / "project"
        self.project.mkdir()
        self.sample = self.project / "example.py"
        self.sample.write_text("# initially empty\n")

    def test_hook_at_local_tag(self):
        repo = self.home / "hooks"
        repo.mkdir()
        manifest = ".pre-commit-hooks.yaml"
        shutil.copy(ROOT / manifest, repo / manifest)
        for path in [repo, self.project]:
            subprocess.run(["git", "init", "-q"], cwd=path, check=True)
        subprocess.run(["git", "add", manifest], cwd=repo, check=True)
        subprocess.run(["git", "-c", "user.name=Example", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "local fixture"], cwd=repo, check=True)
        subprocess.run(["git", "tag", "v0.0.0-test"], cwd=repo, check=True)
        config = {"repos": [{"repo": repo.as_uri(), "rev": "v0.0.0-test",
                             "hooks": [{"id": "oyzu-cbom"}]}]}
        (self.project / ".pre-commit-config.yaml").write_text(yaml.safe_dump(config))
        subprocess.run(["oyzu-cbom", "scan", "--source", ".", "--output", ".cbom-baseline.cdx.json"],
                       cwd=self.project, check=True)
        baseline = self.project / ".cbom-baseline.cdx.json"
        original = baseline.read_bytes()
        self.sample.write_text("import hashlib\nhashlib.sha256()\n")
        subprocess.run(["git", "add", "."], cwd=self.project, check=True)
        run = subprocess.run(["pre-commit", "run", "--all-files"], cwd=self.project,
                             env=dict(os.environ, PRE_COMMIT_HOME=str(self.home / "cache")),
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("SHA-256", run.stdout)
        self.assertIn("New finding", run.stdout)
        self.assertEqual(original, baseline.read_bytes())

    @unittest.skipUnless(os.name == "posix", "GitLab Linux runner")
    def test_gitlab_checks_archive_and_keeps_reports_on_rule_failure(self):
        job = yaml.safe_load((ROOT / "ci/gitlab.yml").read_text())["oyzu-cbom"]
        archive = self.home / "release.tar.gz"
        with tarfile.open(archive, "w:gz", compresslevel=1) as out:
            out.add(shutil.which("oyzu-cbom"), arcname="oyzu-cbom-1.2.3-x86_64-linux/oyzu-cbom")
        curl = self.home / "curl"
        curl.write_text('#!/bin/sh\ncat "$FIXTURE"\n')
        curl.chmod(0o755)
        self.sample.write_text("import hashlib\nhashlib.md5()\n")
        rules = self.home / "sample.jsonl"
        rules.write_text(json.dumps({"id": "sample", "because": "Test gate", "algorithm": "MD5"}))

        def run(digest):
            env = dict(os.environ, PATH=str(self.home) + os.pathsep + os.environ["PATH"],
                       FIXTURE=str(archive), CBOM_VERSION="1.2.3", CBOM_SHA256=digest, CBOM_RULES=str(rules))
            return subprocess.run(["sh", "-ec", job["script"][0]], cwd=self.project, env=env)
        self.assertNotEqual(run("0" * 64).returncode, 0)
        self.assertFalse((self.project / "cbom-reports").exists())
        self.assertEqual(run(hashlib.sha256(archive.read_bytes()).hexdigest()).returncode, 3)
        self.assertEqual(job["artifacts"]["when"], "always")
        for name in ("cyclonedx", "sarif"):
            path = job["artifacts"]["reports"][name]
            self.assertTrue(json.loads((self.project / path).read_bytes()))


if __name__ == "__main__":
    unittest.main()
