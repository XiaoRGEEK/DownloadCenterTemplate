"""Synthetic, unsigned fixtures. Never contact TOS, invoke tosutil or use credentials."""

import gzip
import hashlib
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import apt_transport as tx
from scripts.apt_verify import IMMUTABLE, REVALIDATE

JOB = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_REPOSITORY": "XiaoRGEEK/DownloadCenterTemplate",
    "GITHUB_REF": "refs/heads/master",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_JOB": "apt-publish",
    "GITHUB_WORKFLOW_REF": "XiaoRGEEK/DownloadCenterTemplate/.github/workflows/publish-apt.yml@refs/heads/master",
    "TOS_BUCKET": "software2",
}
PROBE = "tos://software2/apt/testing/ubuntu/dists/resolute/InRelease"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(root, version, base="empty", channel="testing", dates=None):
    """Only exercise the transport after the separate signature-verification step."""
    dist = "dists/noble/"
    index = dist + "main/binary-arm64/"
    rows = []

    def add(name, raw, policy=IMMUTABLE):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        rows.append(
            {
                "path": name,
                "key": f"apt/{channel}/ubuntu/" + name,
                "size": len(raw),
                "sha256": sha(raw),
                "cache_control": policy,
            }
        )

    deb = b"fake-deb-" + version
    plain = (
        f"Package: xr-demo\nVersion: 1.0-{version.decode()}\nArchitecture: arm64\n"
        f"Filename: pool/{sha(deb)}.deb\nSize: {len(deb)}\nSHA256: {sha(deb)}\n\n"
    ).encode()
    zipped = gzip.compress(plain, mtime=0)
    add(f"pool/{sha(deb)}.deb", deb)
    for algo in ("SHA256", "SHA512"):
        for checksum, raw in sorted(
            (hashlib.new(algo.lower(), body).hexdigest(), body)
            for body in (plain, zipped)
        ):
            add(f"{index}by-hash/{algo}/{checksum}", raw)
    add(index + "Packages", plain, REVALIDATE)
    add(index + "Packages.gz", zipped, REVALIDATE)
    if dates is None:
        dates = "Date: Wed, 01 Jan 2020 00:00:00 UTC\nValid-Until: Sun, 01 Jan 2040 00:00:00 UTC\n"
    release = (
        f"Origin: XiaoRGEEK\nSuite: {channel}\nCodename: noble\n"
        f"{dates}"
        "Components: main\nArchitectures: arm64\nAcquire-By-Hash: yes\nSHA256:\n"
        f" {sha(plain)} {len(plain)} main/binary-arm64/Packages\n"
        f" {sha(zipped)} {len(zipped)} main/binary-arm64/Packages.gz\n"
    ).encode()
    signature = (
        b"-----BEGIN PGP SIGNATURE-----\nexample "
        + version
        + b"\n-----END PGP SIGNATURE-----\n"
    )
    envelope = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
    add(dist + "Release.gpg", signature, REVALIDATE)
    add(dist + "Release", release, REVALIDATE)
    add(dist + "InRelease", envelope + release + signature, REVALIDATE)
    return {
        "format": "xr-apt-delivery-v1",
        "target": "ubuntu/noble/arm64/jazzy",
        "action": "testing" if channel == "testing" else "promote",
        "channel": channel,
        "head": sha(version),
        "base_inrelease": base,
        "key_sha256": "a" * 64,
        "signing_fingerprint": "B" * 40,
        "objects": rows,
    }


class Fake:
    def __init__(self):
        self.data = {}
        self.sent = []
        self.public = []

    def read(self, key):
        return sha(self.data[key]) if key in self.data else None

    def fetch(self, key):
        if key not in self.data:
            raise ValueError("Missing object")
        return self.data[key]

    def put(self, source, row, previous):
        key = row["key"]
        if self.read(key) != previous:
            raise RuntimeError("changed")
        self.data[key] = source.read_bytes()
        self.sent.append(key)

    def verify_public(self, row):
        if self.read(row["key"]) != row["sha256"]:
            raise RuntimeError("public object mismatch")
        self.public.append(row["key"])


class TransportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.runner = root.resolve() / "runner"
        self.tool = self.runner / "apt-tools/tosutil"
        self.config = self.runner / "apt-home/.tosutilconfig"
        for file, mode in [(self.tool, 0o700), (self.config, 0o600)]:
            file.parent.mkdir(mode=0o700, parents=True)
            file.write_bytes(b"mock-only")
            file.chmod(mode)
        environment = patch.dict(
            os.environ,
            {
                **JOB,
                "RUNNER_TEMP": str(self.runner),
                "HOME": "/unused",
                "PATH": "/untrusted",
                "GH_TOKEN": "must-never-appear",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "must-never-appear",
                "TOS_ACCESS_KEY_ID": "must-never-appear",
                "HTTPS_PROXY": "must-never-appear",
            },
            clear=True,
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.source = root / "first"
        self.doc = fixture(self.source, b"1")
        self.rows = self.doc["objects"]
        self.keys = [row["key"] for row in self.rows]
        self.deb = self.rows[0]
        self.entry = self.keys[-1]
        self.next = root / "next"
        self.upgrade = fixture(self.next, b"2", self.rows[-1]["sha256"])
        self.store = Fake()
        for name in ("subprocess.run", "http.client.HTTPSConnection", "time.sleep"):
            guard = patch(name, side_effect=AssertionError("offline tests only"))
            guard.start()
            self.addCleanup(guard.stop)

    def run_first(self):
        return tx.publish(self.source, self.doc, self.store)

    def test_active_packages_come_from_pinned_entry_and_by_hash(self):
        self.run_first()
        row = self.rows[-5]
        by_hash = (
            row["key"].removesuffix("Packages") + "by-hash/SHA256/" + row["sha256"]
        )
        del self.store.data[row["key"]]
        with patch.object(self.store, "fetch", wraps=self.store.fetch) as fetch:
            tx.confirm_active(self.store, self.doc)
            self.assertEqual(
                [call.args[0] for call in fetch.call_args_list], [self.entry, by_hash]
            )
        self.store.data[by_hash] += b"x"
        with self.assertRaisesRegex(ValueError, "approved bytes"):
            tx.confirm_active(self.store, self.doc)
        self.store.data[self.entry] += b"x"
        with patch.object(self.store, "fetch", wraps=self.store.fetch) as fetch:
            with self.assertRaisesRegex(ValueError, "InRelease"):
                tx.confirm_active(self.store, self.doc)
            fetch.assert_called_once_with(self.entry)

    def test_active_proof_rejects_substituted_and_unindexed_pool(self):
        self.run_first()
        other = self.upgrade["objects"][0]
        for debs in (
            [other],
            [{**self.deb, "size": 1}],
            sorted([self.deb, other], key=lambda r: r["path"]),
        ):
            forged = {**self.doc, "objects": debs + self.rows[1:]}
            with self.subTest(debs=debs), self.assertRaisesRegex(ValueError, "pool"):
                tx.confirm_active(self.store, forged)

    def test_active_proof_rejects_reused_entry_with_different_indexes(self):
        self.run_first()
        self.rows[1:-3] = self.upgrade["objects"][1:-3]
        with self.assertRaisesRegex(ValueError, "Release SHA256"):
            tx.confirm_active(self.store, self.doc)

    def test_fetch_limits_and_qualified_paths(self):
        index = self.keys[1]
        self.assertIn("/by-hash/SHA256/", index)
        for denied in (
            self.keys[0],
            self.keys[3],
            self.keys[-5],
            self.keys[-2],
            self.entry + "?x",
        ):
            with self.subTest(key=denied), self.assertRaises(ValueError):
                tx.Tos().fetch(denied)

        def cli(args, **kwargs):
            self.assertIs(kwargs["preexec_fn"], tx._limit_index_file)
            self.assertIn(
                args[2], ["tos://software2/" + val for val in (self.entry, index)]
            )
            Path(args[3]).write_bytes(b"body")
            return subprocess.CompletedProcess(args, 0, b"")

        with patch.object(tx, "_job"), patch("subprocess.run", side_effect=cli):
            self.assertEqual(tx.Tos().fetch(self.entry), b"body")
            self.assertEqual(tx.Tos().fetch(index), b"body")
            with (
                patch.object(tx.apt_verify, "LIMIT", 3),
                self.assertRaisesRegex(ValueError, "size"),
            ):
                tx.Tos().fetch(index)

    def test_upload_order_full_readback_replay_and_retention(self):
        self.assertEqual(self.run_first()["written"], 10)
        self.assertEqual(self.keys, self.store.sent)
        self.assertEqual(self.keys, self.store.public)
        self.assertTrue(self.run_first()["replayed"])
        self.assertEqual(self.store.sent, self.keys)
        self.assertEqual(self.store.public, self.keys * 2)
        tx.publish(self.next, self.upgrade, self.store)
        for row in self.rows[:-5]:
            self.assertEqual(self.store.read(row["key"]), row["sha256"])
        with self.assertRaisesRegex(RuntimeError, "Stale"):
            self.run_first()

    def test_manifest_and_tree_checked_before_backend_access(self):
        with patch.object(self.store, "read", side_effect=AssertionError("preflight")):
            self.deb["key"] = "ota/unsafe"
            with self.assertRaises(ValueError):
                self.run_first()
            self.deb["key"] = self.keys[0]
            self.rows[-1], self.rows[-2] = self.rows[-2], self.rows[-1]
            with self.assertRaises(ValueError):
                self.run_first()
            self.rows[-1], self.rows[-2] = self.rows[-2], self.rows[-1]
            (self.source / self.deb["path"]).write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                self.run_first()

    def test_no_overwrite_or_implicit_takeover(self):
        for key in (self.keys[0], self.keys[4], self.keys[6], self.entry):
            with self.subTest(key=key):
                self.store.data = {key: b"other"}
                with self.assertRaises(RuntimeError):
                    self.run_first()
                self.assertEqual(self.store.sent, [])
                self.assertEqual(self.store.data[key], b"other")

    def test_interrupted_and_lost_ack_retries(self):
        original = self.store.put
        for name in (self.keys[-3], self.entry):

            def lose_ack(source, row, previous, name=name):
                original(source, row, previous)
                if row["key"] == name:
                    raise TimeoutError("unknown result")

            with (
                patch.object(self.store, "put", lose_ack),
                self.assertRaises(TimeoutError),
            ):
                self.run_first()
        self.assertTrue(self.run_first()["replayed"])
        self.assertEqual(self.store.sent, self.keys)
        del self.store.data[self.keys[0]]
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            self.run_first()

    def test_wrong_remote_bytes_and_public_failure_keep_old_entry(self):
        self.run_first()
        original = self.store.put

        def corrupt(source, row, previous):
            original(source, row, previous)
            if row["path"].endswith("/Packages"):
                self.store.data[row["key"]] = b"corrupt"

        with (
            patch.object(self.store, "put", corrupt),
            self.assertRaisesRegex(RuntimeError, "readback"),
        ):
            tx.publish(self.next, self.upgrade, self.store)
        self.assertEqual(self.store.read(self.entry), self.upgrade["base_inrelease"])
        with (
            patch.object(self.store, "verify_public", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            tx.publish(self.next, self.upgrade, self.store)
        self.assertEqual(self.store.read(self.entry), self.upgrade["base_inrelease"])

    def test_entry_changed_during_transfer(self):
        def race(row):
            if row["key"] == self.keys[-2]:
                self.store.data[self.entry] = b"other publisher"

        with (
            patch.object(self.store, "verify_public", race),
            self.assertRaisesRegex(RuntimeError, "changed"),
        ):
            self.run_first()
        self.assertEqual(self.store.data[self.entry], b"other publisher")

    def test_scope_and_job_guards(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            self.assertRaisesRegex(RuntimeError, "controlled"),
        ):
            tx.Tos().read(self.entry)
        for key in (
            "ota/latest.yml",
            "apt/testing/ubuntu/../Release",
            self.entry + "?k=1",
            self.entry.replace("noble", "bullseye"),
            self.entry.replace("testing", "preview"),
            self.entry.replace("noble", "%2e%2e"),
            "tos://other/" + self.entry,
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                tx.Tos().read(key)

    def test_only_explicit_control_job_context_passes(self):
        with patch.dict(os.environ, JOB, clear=True):
            tx._job()
            for field in JOB:
                with (
                    self.subTest(field=field),
                    patch.dict(os.environ, {field: "other"}),
                    self.assertRaises(RuntimeError),
                ):
                    tx._job()

    def assert_private_execution(self, args, kwargs):
        home = str(self.config.parent)
        self.assertEqual(args[0], str(self.tool))
        self.assertEqual(args[-1], "-conf=" + str(self.config))
        self.assertEqual(kwargs["cwd"], home)
        self.assertEqual(kwargs["umask"], 0o077)
        self.assertEqual(
            kwargs["env"], {"HOME": home, "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        )
        self.assertNotIn("must-never-appear", repr((args, kwargs)))

    def test_tos_stat_and_authenticated_readback(self):
        def cli(args, **kwargs):
            self.assert_private_execution(args, kwargs)
            self.assertEqual(args[2], "tos://software2/" + self.entry)
            if args[1] == "cp":
                Path(args[3]).write_bytes(b"object")
                self.assertEqual(args[-2], "-vchecksum")
            return subprocess.CompletedProcess(args, 0, b"")

        with patch.object(tx, "_job"), patch("subprocess.run", side_effect=cli):
            self.assertEqual(tx.Tos().read(self.entry), sha(b"object"))
        for raw in (
            b"Status [404]",
            b"Status [403]",
            b"Status [404] NoSuchBucket",
            b"Status [500] Status [404]",
            b"timed out",
        ):
            result = subprocess.CompletedProcess([], 1, raw)
            with patch.object(tx, "_job"), patch("subprocess.run", return_value=result):
                if raw == b"Status [404]":
                    self.assertIsNone(tx.Tos().read(self.entry))
                else:
                    with self.assertRaises(RuntimeError):
                        tx.Tos().read(self.entry)

    def test_preflight_stat_only_distinguishes_absent_denied_and_uncertain(self):
        with patch.dict(os.environ, GITHUB_JOB="apt-preflight"):
            for rc, output, expected in [
                (0, b"Object summary", "HTTP 200"),
                (1, b"Status [404] NoSuchKey", "HTTP 404"),
                (1, b"Status [403] AccessDenied", "HTTP 403"),
                (1, b"Status [404] NoSuchBucket", "bucket unavailable"),
                (1, b"Status [500] Status [404]", "stat failed"),
                (0, b"Status [404]", "stat failed"),
            ]:
                result = subprocess.CompletedProcess(
                    [], rc, output + b" private-diagnostic"
                )
                stdout = io.StringIO()
                with (
                    self.subTest(output=output),
                    patch("subprocess.run", return_value=result) as call,
                    redirect_stdout(stdout),
                ):
                    if expected in ("HTTP 200", "HTTP 404"):
                        tx.main(["preflight"])
                        message = stdout.getvalue()
                    else:
                        with self.assertRaises(SystemExit) as failure:
                            tx.main(["preflight"])
                        message = str(failure.exception)
                    self.assertIn(expected, message)
                    self.assertNotIn("private-diagnostic", message)
                    call.assert_called_once()
                    args = call.call_args.args[0]
                    self.assert_private_execution(args, call.call_args.kwargs)
                    self.assertEqual(args[1:-1], ["stat", PROBE])

    def test_preflight_cannot_override_context_command_or_key(self):
        with patch("subprocess.run") as call:
            with self.assertRaises(SystemExit):
                tx.main(["preflight"])
            with patch.dict(os.environ, GITHUB_JOB="apt-preflight"):
                for field in JOB:
                    with (
                        self.subTest(field=field),
                        patch.dict(os.environ, {field: "other"}),
                        self.assertRaises(SystemExit),
                    ):
                        tx.main(["preflight"])
                for argv in (
                    [],
                    ["publish"],
                    ["preflight", "cp"],
                    ["preflight", PROBE],
                ):
                    with self.assertRaises(SystemExit):
                        tx.main(argv)
                for args in [
                    ("stat", PROBE.replace("testing", "stable")),
                    ("stat", PROBE, "-conf=/tmp/other"),
                    ("cp", "local", PROBE),
                ]:
                    with self.assertRaises(RuntimeError):
                        tx._run(*args, preflight=True)
                with self.assertRaises(RuntimeError):
                    tx.Tos().read(self.entry)
                with self.assertRaises(RuntimeError):
                    tx.Tos().put(self.source / self.deb["path"], self.deb, None)
            with self.assertRaises(RuntimeError):
                tx._run("stat", PROBE, "-conf=/tmp/other")
            call.assert_not_called()

    def test_runner_paths_permissions_and_ownership_fail_closed(self):
        def reject():
            with self.assertRaisesRegex(RuntimeError, "runner files"):
                tx.Tos().read(self.entry)

        with patch("subprocess.run") as call:
            with patch.dict(os.environ, RUNNER_TEMP="relative"):
                reject()
            with patch("os.geteuid", return_value=os.geteuid() + 1):
                reject()
            for path in (self.tool, self.config, self.tool.parent, self.config.parent):
                current = path.stat().st_mode & 0o777
                path.chmod(current | 0o040)
                reject()
                path.chmod(current)
                moved = path.rename(path.with_name("moved"))
                path.symlink_to(moved)
                reject()
                path.unlink()
                moved.rename(path)
            link = self.runner / "link"
            os.link(self.config, link)
            reject()
            link.unlink()
            self.config.write_bytes(b"")
            reject()
            self.config.unlink()
            reject()
            call.assert_not_called()

    def test_tos_precondition_and_upload_arguments(self):
        path = self.source / self.deb["path"]
        tos = tx.Tos()
        with patch.object(tx, "_job"), patch.object(tx, "_run") as run:
            with (
                patch.object(tos, "read", return_value="f" * 64),
                self.assertRaises(RuntimeError),
            ):
                tos.put(path, self.deb, None)
            with self.assertRaises(ValueError):
                tos.put(path, self.deb, "f" * 64)
            run.assert_not_called()
            with patch.object(tos, "read", return_value=None):
                tos.put(path, self.deb, None)
            args = run.call_args.args
            self.assertEqual(args[0], "cp")
            self.assertEqual(
                args[2:],
                (
                    "tos://software2/" + self.keys[0],
                    "-vchecksum",
                    "-meta=sha256:" + self.deb["sha256"],
                    "-cacheControl=" + IMMUTABLE,
                ),
            )

    def test_https_origin_policy_range_and_retry(self):
        data = (self.source / self.deb["path"]).read_bytes()

        def response(status, raw, headers):
            return Mock(status=status, read=io.BytesIO(raw).read, getheader=headers.get)

        conn = Mock()
        headers = {
            "Content-Length": str(len(data)),
            "Cache-Control": "public, max-age=31536000, immutable",
        }
        conn.getresponse.side_effect = [
            response(200, data, {**headers, "Cache-Control": "no-cache"}),
            response(200, data, headers),
            response(206, data[:1], {"Content-Range": f"bytes 0-0/{len(data)}"}),
        ]
        with (
            patch.object(tx, "_job"),
            patch("http.client.HTTPSConnection", return_value=conn) as https,
            patch("time.sleep") as sleep,
        ):
            tx.Tos().verify_public(self.deb)
            sleep.assert_called_once()
            https.assert_called_with("software.xiao-r.com", timeout=60)
            conn.request.assert_called_with(
                "GET",
                "/" + self.deb["key"],
                headers={"Accept-Encoding": "identity", "Range": "bytes=0-0"},
            )
