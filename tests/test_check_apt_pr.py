"""Local Git trees only, with no remote, account or commit."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_apt_transport import fixture, sha

from scripts import apt_release
from scripts import check_apt_pr as guard


class PullRequestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.git("init", "--quiet", "--object-format=sha1")
        self.base = self.tree()
        self.requests = self.repo / "apt-releases"
        self.requests.mkdir()

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    def tree(self):
        self.git("add", "--force", "--all", ".")
        return self.git("write-tree")

    def request(self):
        doc = fixture(self.work / "source", b"1")
        selected = sha(b"demo")
        data = {
            "format": apt_release.FORMAT,
            "delivery": doc,
            "previous": None,
            "tested": None,
            "acceptance": None,
            "resume_first": None,
            "asset_size": 123,
            "asset_sha256": sha(b"archive"),
            "groups": {
                "selected": selected,
                "candidates": {selected: [doc["objects"][0]["sha256"]]},
            },
        }
        raw = json.dumps(data).encode()
        file = self.requests / (sha(raw) + ".json")
        file.write_bytes(raw)
        return file

    def test_new_valid_request_and_unrelated_edit(self):
        self.request()
        added = self.tree()
        self.assertEqual(guard.check(self.repo, self.base, added), 1)
        (self.repo / "notes.md").write_text("ordinary change")
        self.assertEqual(guard.check(self.repo, added, self.tree()), 0)

    def test_modified_deleted_and_renamed_history(self):
        file = self.request()
        prior = self.tree()
        file.write_bytes(file.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "cannot be changed"):
            guard.check(self.repo, prior, self.tree())
        file = file.rename(file.with_name(sha(file.read_bytes()) + ".json"))
        with self.assertRaisesRegex(ValueError, "cannot be changed"):
            guard.check(self.repo, prior, self.tree())
        file.unlink()
        with self.assertRaisesRegex(ValueError, "cannot be changed"):
            guard.check(self.repo, prior, self.tree())

    def test_bad_digest_and_matching_digest_with_bad_schema(self):
        path = self.request()
        path.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            guard.check(self.repo, self.base, self.tree())
        path.rename(self.requests / (sha(b"{}") + ".json"))
        with self.assertRaisesRegex(ValueError, "Invalid APT request"):
            guard.check(self.repo, self.base, self.tree())

    def test_request_links_and_non_request_files_rejected(self):
        file = self.requests / (sha(b"link") + ".json")
        file.symlink_to("../unrelated")
        with self.assertRaisesRegex(ValueError, "regular"):
            guard.check(self.repo, self.base, self.tree())
        file.unlink()
        (self.requests / "readme.md").write_text("no")
        with self.assertRaisesRegex(ValueError, "regular"):
            guard.check(self.repo, self.base, self.tree())

    def test_forced_add_and_renamed_binary_or_key(self):
        for relative, raw in (
            ("pkg.DEb", b"x"),
            ("asset/snapshot.tar", b"x"),
            ("private-keys-v1.d/anything", b"x"),
            ("secring.gpg", b"x"),
            ("public.gpg", b"\x99\x00\x12\x04public"),
            ("some.p8", b"x"),
            ("copy.txt", b"!<arch>\ndebian-binary   "),
            ("renamed", b"prefix\n-----BEGIN " + b"PGP PRIVATE KEY BLOCK-----"),
            ("renamed", b"\x95\x00\x12\x04synthetic"),
            ("renamed", b"\xc5\x12\x04synthetic"),
            ("renamed\n::warning::", b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"),
        ):
            with self.subTest(path=relative):
                file = self.repo / relative
                file.parent.mkdir(exist_ok=True)
                file.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "cannot be tracked"):
                    guard.check(self.repo, self.base, self.tree())
                file.unlink()

    def test_no_untrusted_git_parameters(self):
        with patch.object(guard, "_git") as call:
            for rev in ("--help", "HEAD", "abc;echo", "a" * 40 + "\n"):
                with self.assertRaises(ValueError):
                    guard.check(self.repo, rev, self.base)
            call.assert_not_called()

    def test_workflow_does_not_grant_write_or_use_secrets(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/check-apt.yml"
        text = path.read_text()
        self.assertIn("pull_request:", text)
        self.assertIn("contents: read", text)
        self.assertEqual(text.count("persist-credentials: false"), 2)
        for forbidden in (
            "pull_request_target:",
            "secrets.",
            ": write",
            "environment:",
        ):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("$" + "{{", text.split("run: |", 1)[1])
