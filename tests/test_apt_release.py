"""No network, credentials, external cli or real trust anchors."""

import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_apt_transport import Fake, fixture, sha

from scripts import apt_release as app


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.requests = self.work / "approved"
        self.requests.mkdir()
        self.env = patch.dict(
            os.environ,
            {
                "APT_TESTING_KEY_SHA256": sha(b"testing"),
                "APT_TESTING_SIGNER": "B" * 40,
                "APT_STABLE_KEY_SHA256": sha(b"stable"),
                "APT_STABLE_SIGNER": "C" * 40,
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.backend = Fake()

    def sample(self, version="one", action="testing", previous=None, tested=None):
        folder = self.work / (version + action)
        channel = "testing" if action in ("testing", "renew-testing") else "stable"
        base = (
            app.load(self.requests, previous)["delivery"]["objects"][-1]["sha256"]
            if previous
            else "empty"
        )
        doc = fixture(folder / "root", version.encode(), base, channel=channel)
        key = channel.encode()
        (folder / "public.gpg").write_bytes(key)
        doc.update(
            action=action,
            channel=channel,
            key_sha256=sha(key),
            signing_fingerprint=("B" if channel == "testing" else "C") * 40,
        )
        for row in doc["objects"]:
            row["key"] = row["key"].replace("/testing/", "/" + channel + "/")
        (folder / "delivery.json").write_text(json.dumps(doc))
        out = self.work / ("out-" + folder.name)
        groups = {
            "selected": sha(key + version.encode())
            if action.startswith("renew")
            else sha(version.encode()),
            "candidates": {sha(version.encode()): [doc["objects"][0]["sha256"]]},
        }
        with patch.object(app.apt_candidates, "from_snapshot", return_value=groups):
            identity = app.prepare(
                folder, out, self.requests, folder / "request.json", previous, tested
            )
        name = identity + ".json"
        shutil.copyfile(out / name, self.requests / name)
        return identity, out / "snapshot.tar"

    def test_manifest_bound_to_approved_bytes(self):
        first, asset = self.sample()
        self.assertEqual(
            app.check(self.requests, first)["asset_sha256"], app.digest(asset)
        )
        (self.requests / (first + ".json")).write_text("{}")
        for bad in ("../abc", first.upper(), first):
            self.assertRaises(ValueError, app.check, self.requests, bad)

    def test_reject_mixed_actions(self):
        first, _ = self.sample()
        self.assertRaises(ValueError, self.sample, "other", "testing", first)
        self.assertRaises(ValueError, self.sample, "other", "renew-testing", first)
        self.assertRaises(ValueError, self.sample, "untested", "promote", None, first)
        self.assertRaises(ValueError, self.sample, "one", "promote", None, None)

    def test_repeat_and_promote_exact_bytes(self):
        first, asset = self.sample()
        promote, stable = self.sample("one", "promote", tested=first)
        with patch.object(app.apt_verify, "verify"):
            self.assertFalse(app.process(self.requests, first, asset)["published"])
            self.assertRaises(
                ValueError, app.process, self.requests, promote, stable, self.backend
            )
            self.assertRaises(
                ValueError,
                app.process,
                self.requests,
                promote,
                stable,
                self.backend,
                promote,
            )
            self.assertFalse(self.backend.sent)
            self.assertEqual(
                app.process(self.requests, first, asset, self.backend, first)[
                    "written"
                ],
                10,
            )
            self.assertEqual(
                app.process(self.requests, first, asset, self.backend, first)[
                    "written"
                ],
                0,
            )
            self.assertEqual(
                app.process(self.requests, promote, stable, self.backend, promote)[
                    "written"
                ],
                10,
            )
        self.assertTrue(self.backend.sent[-1].startswith("apt/stable/"))
        self.assertTrue(self.backend.sent[-1].endswith("/InRelease"))

    def test_pins_and_failed_verification_precede_writes(self):
        first, asset = self.sample()
        with patch.object(
            app.apt_verify, "verify", side_effect=ValueError("invalid signature")
        ):
            self.assertRaisesRegex(
                ValueError,
                "signature",
                app.process,
                self.requests,
                first,
                asset,
            )
        for bad in ("", "C" * 40):
            with patch.dict(os.environ, {"APT_TESTING_SIGNER": bad}):
                self.assertRaisesRegex(
                    ValueError,
                    "trust",
                    app.process,
                    self.requests,
                    first,
                    asset,
                    self.backend,
                )
        self.assertFalse(self.backend.sent)

    def test_unsafe_members_rejected_even_with_matching_asset_hash(self):
        first, asset = self.sample()
        req = app.load(self.requests, first)
        with asset.open("ab") as stream:
            stream.write(b"changed")
        self.assertRaises(ValueError, app.unpack, req, asset, self.work)
        for i, (name, kind) in enumerate(
            [
                ("../escape", tarfile.REGTYPE),
                ("public.gpg", tarfile.SYMTYPE),
                ("root/ota/file", tarfile.REGTYPE),
                ("public.gpg", tarfile.REGTYPE),
            ]
        ):
            stage = self.work / str(i)
            stage.mkdir()
            with tarfile.open(asset, "w") as out:
                obj = tarfile.TarInfo(name)
                obj.type = kind
                obj.size = len(b"testing")
                for _ in range(2):
                    out.addfile(obj, io.BytesIO(b"testing"))
            req.update(asset_sha256=app.digest(asset), asset_size=asset.stat().st_size)
            self.assertRaises(ValueError, app.unpack, req, asset, stage)
        self.assertFalse((self.work / "escape").exists())

    def test_pending_approval_does_not_extend_validity(self):
        expired = {
            "date": "Wed, 01 Jan 2020 00:00:00 UTC",
            "valid-until": "Fri, 01 Jan 2021 00:00:00 UTC",
        }
        self.assertRaises(ValueError, app.issued, expired)
        self.assertEqual(app.issued(expired, allow_expired=True).year, 2020)

    def test_workflow_is_separate_and_manual(self):
        text = (
            Path(__file__).resolve().parents[1] / ".github/workflows/publish-apt.yml"
        ).read_text()
        self.assertIn("workflow_dispatch:", text)
        for trigger in ("push:", "workflow_run:", "pull_request:", "schedule:"):
            self.assertNotIn(trigger, text)
        self.assertIn("environment: release-publishing", text)
        self.assertIn("group: tos-apt-production", text)
        self.assertIn("github.ref == 'refs/heads/master'", text)
        self.assertNotIn("secrets.TOS_ACCESS_KEY_ID", text)
        self.assertNotIn("secrets.TOS_SECRET_ACCESS_KEY", text)
        self.assertLess(
            text.index("apt_release verify"), text.index("secrets.APT_TOS_ACCESS")
        )
        self.assertLess(
            text.index("apt_release verify"), text.index("apt_release publish")
        )
