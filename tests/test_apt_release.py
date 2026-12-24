"""No network, credentials, external cli or real trust anchors."""

import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch

from test_apt_transport import Fake, fixture, sha

from scripts import apt_expiry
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

    def sample(
        self,
        version="one",
        action="testing",
        previous=None,
        tested=None,
        change=None,
        *,
        dates=None,
    ):
        folder = self.work / (version + action)
        channel = "testing" if action in ("testing", "renew-testing") else "stable"
        base = (
            app.load(self.requests, previous)["delivery"]["objects"][-1]["sha256"]
            if previous
            else "empty"
        )
        doc = fixture(
            folder / "root", version.encode(), base, channel=channel, dates=dates
        )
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
            "selected": None if action.startswith("renew") else sha(version.encode()),
            "candidates": {sha(version.encode()): [doc["objects"][0]["sha256"]]},
        }
        receipt = None
        if tested and change != "omit":
            fixture_doc = app.load(self.requests, tested)["delivery"]
            receipt = self.work / "client.json"
            rows = [{"architecture": "arm64", "sha256": doc["objects"][0]["sha256"]}]
            data = {
                "channel": "testing",
                "target": doc["target"],
                "endpoint": "https://software.xiao-r.com/apt/testing/ubuntu",
                "expected": version,
                "candidate": version,
                "inrelease_sha256": fixture_doc["objects"][-1]["sha256"],
                "key_sha256": fixture_doc["key_sha256"],
                "packages": rows,
                "steps": [{"step": "install", "version": version, "installed": rows}],
                "private": "never include this",
            }
            if change:
                data.update(change)
            receipt.write_text(json.dumps(data))
        with patch.object(app.apt_candidates, "from_snapshot", return_value=groups):
            identity = app.prepare(
                folder,
                out,
                self.requests,
                folder / "request.json",
                previous,
                tested,
                receipt,
            )
        name = identity + ".json"
        shutil.copyfile(out / name, self.requests / name)
        return identity, out / "snapshot.tar"

    def test_receipt_required_and_bound(self):
        first, _ = self.sample()
        for change in (
            "omit",
            {"channel": "stable"},
            {"target": "ubuntu/resolute/arm64/lyrical"},
            {"candidate": "wrong"},
            {"steps": []},
            {"packages": []},
            {"key_sha256": "0" * 64},
            {"inrelease_sha256": "0" * 64},
            {"endpoint": "http://localhost"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.sample("one", "promote", tested=first, change=change)
        promoted, _ = self.sample("one", "promote", tested=first)
        request = app.check(self.requests, promoted)
        self.assertNotIn("never include this", json.dumps(request))
        self.assertEqual(
            request["acceptance"]["report"], app.digest(self.work / "client.json")
        )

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

    def test_renew_to_long_term_preserves_pool_and_can_promote(self):
        first, asset = self.sample()
        app.process(self.requests, first, asset, self.backend, first)
        self.backend.sent.clear()
        dates = "Date: Fri, 01 Jan 2021 00:00:00 UTC\n"
        renewal, signed = self.sample(
            action="renew-testing", previous=first, dates=dates
        )
        app.process(self.requests, renewal, signed, self.backend, renewal)
        self.assertTrue(self.backend.sent[-1].endswith("/InRelease"))
        self.assertFalse(any("/pool/" in key for key in self.backend.sent))
        promote, stable = self.sample(action="promote", tested=renewal, dates=dates)
        app.process(self.requests, promote, stable, self.backend, promote)
        with (
            patch.object(apt_expiry, "fetch", side_effect=self.backend.fetch),
            patch("builtins.print") as log,
        ):
            self.assertEqual(apt_expiry.monitor(self.requests), 0)
            self.assertEqual(
                [c.args[1] for c in log.call_args_list], ["no index expiry"] * 2
            )
            self.backend.data[self.backend.sent[-1]] += b"changed"
            self.assertEqual(apt_expiry.monitor(self.requests), 1)

    def test_invalid_or_non_increasing_dates_never_mean_long_term(self):
        date = "Wed, 01 Jan 2020 00:00:00 UTC"
        for fields in (
            {},
            {"date": ""},
            {"date": date[:-4]},
            {"date": date + " trailing"},
            {"date": date, "valid-until": ""},
            {"date": date, "valid-until": date},
            {"date": date, "valid-until": date + "\nextra"},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                app.issued(fields, allow_expired=True)

    def test_explicit_expiry_still_enforces_reserves(self):
        now = datetime.now(timezone.utc)
        fields = {"date": format_datetime(now - timedelta(days=1))}
        for reserve in (timedelta(hours=1), timedelta(days=3)):
            fields["valid-until"] = format_datetime(now + reserve)
            app.issued(fields)
            with self.assertRaises(ValueError):
                app.issued(fields, minimum=reserve)

    def test_pending_approval_does_not_extend_validity(self):
        expired = {
            "date": "Wed, 01 Jan 2020 00:00:00 UTC",
            "valid-until": "Fri, 01 Jan 2021 00:00:00 UTC",
        }
        self.assertRaises(ValueError, app.issued, expired)
        self.assertEqual(app.issued(expired, allow_expired=True).year, 2020)

    def test_expiry_observer_binds_live_entry_to_approved_release(self):
        self.sample()
        entry = (
            self.work / "onetesting" / "root" / "dists" / "noble" / "InRelease"
        ).read_bytes()
        with (
            patch.object(apt_expiry, "fetch", return_value=entry) as fetch,
            patch("builtins.print"),
        ):
            self.assertEqual(apt_expiry.monitor(self.requests), 0)
            fetch.return_value = entry + b"x"
            self.assertEqual(apt_expiry.monitor(self.requests), 1)
            fetch.return_value = entry
            with patch.object(
                app, "issued", side_effect=ValueError("near expiry")
            ) as issued:
                self.assertEqual(apt_expiry.monitor(self.requests), 1)
                self.assertEqual(issued.call_args.kwargs["minimum"].days, 3)

    def test_expiry_checked_immediately_before_switch(self):
        first, asset = self.sample()
        with (
            patch.object(app, "issued", side_effect=[None, ValueError("expiry")]),
            self.assertRaisesRegex(ValueError, "expiry"),
        ):
            app.process(self.requests, first, asset, self.backend, first)
        self.assertEqual(len(self.backend.sent), 9)
        self.assertFalse(any(name.endswith("/InRelease") for name in self.backend.sent))

    def test_resign_after_interrupted_first_upload(self):
        first, _ = self.sample()
        req = app.load(self.requests, first)
        doc = req["delivery"]
        for row in doc["objects"][:-1]:
            self.backend.data[row["key"]] = (
                self.work / "onetesting" / "root" / row["path"]
            ).read_bytes()
        path = self.work / "onetesting"
        for row in doc["objects"][-3:]:
            obj = path / "root" / row["path"]
            raw = (
                obj.read_bytes()
                .replace(b"Sun, 01 Jan 2040", b"Tue, 01 Jan 2041")
                .replace(b"example ", b"example2 ")
            )
            obj.write_bytes(raw)
            row.update(size=len(raw), sha256=sha(raw))
        (path / "delivery.json").write_text(json.dumps(doc))
        out = self.work / "re-signed"
        with patch.object(
            app.apt_candidates, "from_snapshot", return_value=req["groups"]
        ):
            identity = app.prepare(
                path, out, self.requests, path / "request.json", resume_first=first
            )
        name = identity + ".json"
        shutil.copyfile(out / name, self.requests / name)
        args = self.requests, identity, out / "snapshot.tar", self.backend, identity
        key = doc["objects"][-2]["key"]
        original = self.backend.data[key]
        self.backend.data[key] = b"unexpected"
        with self.assertRaisesRegex(RuntimeError, "Unexpected fixed"):
            app.process(*args)
        self.assertFalse(self.backend.sent)
        self.backend.data[key] = original
        self.assertEqual(app.process(*args)["written"], 3)
        self.assertEqual(app.process(*args)["written"], 0)
        with (
            self.assertRaisesRegex(ValueError, "same initial"),
            patch.object(
                app.apt_candidates, "from_snapshot", return_value=req["groups"]
            ),
        ):
            app.prepare(
                path,
                self.work / "unchanged",
                self.requests,
                path / "request.json",
                resume_first=identity,
            )

    def test_workflow_is_separate_and_manual(self):
        text = (
            Path(__file__).resolve().parents[1] / ".github/workflows/publish-apt.yml"
        ).read_text()
        self.assertIn("workflow_dispatch:", text)
        for trigger in ("push:", "workflow_run:", "pull_request:", "schedule:"):
            self.assertNotIn(trigger, text)
        self.assertEqual(text.count("environment: apt-publishing"), 2)
        self.assertNotIn("vars.APT_TOS_ROLE_TRN", text)
        self.assertNotIn("secrets.", text.replace("secrets.APT_TOS_ROLE_TRN", ""))
        self.assertNotIn("release-publishing", text)
        normal, check = text.split("  apt-preflight:\n")
        self.assertIn("inputs.request_sha256 != 'preflight'", normal)
        self.assertIn("inputs.request_sha256 == 'preflight'", check)
        self.assertNotIn("apt_release publish", check)
        self.assertNotIn("contents: write", check)
        self.assertNotIn("id-token: write", normal.split("  apt-publish:\n")[0])
        for part in (normal, check):
            self.assertEqual(part.count("id-token: write"), 1)
            self.assertEqual(
                part.count("APT_TOS_ROLE_TRN: ${{ secrets.APT_TOS_ROLE_TRN }}"), 1
            )
            self.assertIn("refs/heads/master", part)
            self.assertLess(part.index("sha256sum -c"), part.index("scripts.apt_oidc"))
            self.assertIn("trap 'rm -f --", part)
        self.assertLess(
            check.index("scripts.apt_oidc"),
            check.index("scripts.apt_transport preflight"),
        )
        self.assertIn("group: tos-apt-production", text)
        self.assertIn("github.ref == 'refs/heads/master'", text)
        self.assertNotIn("secrets.TOS_ACCESS_KEY_ID", text)
        self.assertNotIn("secrets.TOS_SECRET_ACCESS_KEY", text)
        self.assertLess(
            text.index("apt_release verify"), text.index("scripts.apt_oidc")
        )
        self.assertLess(
            text.index("apt_release verify"), text.index("apt_release publish")
        )
