"""Synthetic offline fixtures. Only the Linux gpgv/dpkg process boundary is mocked."""

import gzip
import hashlib
import subprocess
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import apt_verify as apt


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.key = self.tmp / "trusted.gpg"
        self.key.write_bytes(b"\x99synthetic keyring")
        self.pin = sha(self.key.read_bytes())
        self.fpr = "A" * 40
        self.control = (
            b"Package: xr-car\nVersion: 1.0\nArchitecture: arm64\nDepends: libc6\n"
        )
        self.status = (
            f"[GNUPG:] VALIDSIG {self.fpr} date 123 0 4 0 1 8 00 {self.fpr}\n".encode()
        )
        self.plain = None
        self.returncode = 0
        mock = patch.object(apt.subprocess, "run", side_effect=self.command)
        self.process = mock.start()
        self.addCleanup(mock.stop)
        self.render()

    def command(self, args, **kwargs):
        if args[0] == "gpgv":
            ring = args[args.index("--keyring") + 1]
            self.assertEqual(ring.parent, Path(kwargs["env"]["GNUPGHOME"]))
            self.assertEqual(ring.read_bytes(), self.key.read_bytes())
            if "--output" in args:
                self.assertEqual(args[-1], self.dist / "InRelease")
                args[args.index("--output") + 1].write_bytes(self.plain or self.release)
            else:
                self.assertEqual(
                    args[-2:], (self.dist / "Release.gpg", self.dist / "Release")
                )
            return subprocess.CompletedProcess(
                args, self.returncode, stdout=self.status
            )
        if args[0] == "dpkg-deb":
            self.assertEqual(args[1], "--field")
            self.assertTrue(args[2].is_file())
            return subprocess.CompletedProcess(args, 0, stdout=self.control)
        self.assertEqual(args, ("dpkg", "--compare-versions", "1.0", "eq", "1.0-0"))
        return subprocess.CompletedProcess(args, 0)

    def render(
        self,
        *,
        start=-1,
        end=2,
        modify=None,
        compress=gzip.compress,
        extra_release=b"",
        bad_hash=False,
        equivalent=False,
    ):
        self.source = self.tmp / f"case-{len(list(self.tmp.iterdir()))}"
        self.dist = self.source / "dists/bullseye"
        self.index = self.dist / "main/binary-arm64"
        self.index.mkdir(parents=True)
        pool = self.source / "pool"
        pool.mkdir()
        packages = b""
        for version in ["1.0", "1.0-0"] if equivalent else ["1.0"]:
            raw = b"synthetic DEB " + version.encode()
            file = pool / f"{sha(raw)}.deb"
            file.write_bytes(raw)
            self.deb = file
            packages += self.control.replace(b"1.0", version.encode())
            packages += (
                f"Filename: pool/{file.name}\nSize: {len(raw)}\n"
                f"SHA256: {sha(raw)}\nSHA512: {hashlib.sha512(raw).hexdigest()}\n\n"
            ).encode()
        if modify:
            packages = modify(packages)
        (self.index / "Packages").write_bytes(packages)
        (self.index / "Packages.gz").write_bytes(compress(packages))
        now = datetime.now(timezone.utc)
        release = (
            "Origin: XiaoRGEEK\nSuite: testing\nCodename: bullseye\n"
            "Architectures: arm64\nComponents: main\nAcquire-By-Hash: yes\n"
            f"Date: {format_datetime(now + timedelta(days=start))}\n"
        )
        if end is not None:
            release += f"Valid-Until: {format_datetime(now + timedelta(days=end))}\n"
        for algo in ("SHA256", "SHA512"):
            copies = self.index / "by-hash" / algo
            copies.mkdir(parents=True)
            release += algo + ":\n"
            for name in ("Packages", "Packages.gz"):
                data = (self.index / name).read_bytes()
                digest = hashlib.new(algo.lower(), data).hexdigest()
                (copies / digest).write_bytes(data)
                if bad_hash and algo == "SHA512":
                    digest = "0" * 128
                release += f" {digest}  {len(data)} main/binary-arm64/{name}\n"
        self.release = release.encode() + extra_release
        (self.dist / "Release").write_bytes(self.release)
        signature = (
            b"-----BEGIN PGP SIGNATURE-----\nexample\n-----END PGP SIGNATURE-----\n"
        )
        (self.dist / "Release.gpg").write_bytes(signature)
        (self.dist / "InRelease").write_bytes(
            b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
            + self.release
            + signature
        )
        self.doc = {
            "format": "xr-apt-delivery-v1",
            "target": "debian/bullseye/arm64",
            "action": "testing",
            "channel": "testing",
            "head": "c" * 64,
            "base_inrelease": "empty",
            "key_sha256": self.pin,
            "signing_fingerprint": self.fpr,
            "objects": [],
        }
        files = sorted(pool.iterdir()) + sorted(self.index.glob("by-hash/*/*"))
        fixed = [self.index / "Packages", self.index / "Packages.gz"]
        fixed += [self.dist / name for name in ("Release.gpg", "Release", "InRelease")]
        for file in files + fixed:
            path = file.relative_to(self.source).as_posix()
            data = file.read_bytes()
            self.doc["objects"].append(
                {
                    "path": path,
                    "key": "apt/testing/debian/" + path,
                    "size": len(data),
                    "sha256": sha(data),
                    "cache_control": apt.REVALIDATE if file in fixed else apt.IMMUTABLE,
                }
            )

    def check(self):
        apt.verify(self.doc, self.source, self.key, self.pin, self.fpr)

    def test_complete_tree_and_both_signatures(self):
        self.check()
        self.assertEqual(
            [call.args[0][0] for call in self.process.call_args_list],
            ["gpgv", "gpgv", "dpkg-deb"],
        )

    def test_shape_rejected_before_running_tools(self):
        with self.assertRaises(ValueError):
            apt.read(b'{"head":1,"head":2}')
        for change in (
            lambda d: d.update(target="debian/other/arm64"),
            lambda d: d.update(channel="stable"),
            lambda d: d.update(action="renew-testing"),
            lambda d: d.update(base_inrelease=None),
            lambda d: d.update(credential="forbidden"),
            lambda d: d["objects"][0].update(size=True),
            lambda d: d["objects"][0].update(
                path="../other", key="apt/testing/debian/../other"
            ),
            lambda d: d["objects"][0].update(key="apt/stable/debian/pool/other.deb"),
            lambda d: d["objects"][1].update(cache_control=apt.REVALIDATE),
            lambda d: d["objects"][2].update(size=1),
            lambda d: d["objects"].reverse(),
            lambda d: d["objects"].pop(),
        ):
            d = deepcopy(self.doc)
            change(d)
            with self.assertRaises(ValueError):
                apt.validate(d)
        self.process.assert_not_called()

    def test_approved_pins_are_independent_of_the_handoff(self):
        for key, signer in (("d" * 64, self.fpr), (self.pin, "C" * 40)):
            with self.assertRaises(ValueError):
                apt.verify(self.doc, self.source, self.key, key, signer)
        self.key.write_bytes(b"\x99wrong")
        with self.assertRaises(ValueError):
            self.check()
        self.process.assert_not_called()

    def test_unexpected_symlink_or_changed_object(self):
        for item in (self.source / ".extra", self.index / "other"):
            item.mkdir()
            with self.assertRaises(ValueError):
                self.check()
            item.rmdir()
        target = self.deb.rename(self.tmp / "outside")
        self.deb.symlink_to(target)
        with self.assertRaises(ValueError):
            self.check()
        self.deb.unlink()
        self.deb.write_bytes(b"x" * target.stat().st_size)
        with self.assertRaises(ValueError):
            self.check()
        self.process.assert_not_called()

    def test_signer_digest_expiry_status_and_plaintext(self):
        valid = self.status
        for bad in (
            b"",
            valid + valid,
            valid.replace(b" 8 00", b" 2 00"),
            valid.replace(self.fpr.encode(), b"C" * 40),
            valid + b"[GNUPG:] EXPKEYSIG test\n",
            valid + b"[GNUPG:] REVKEYSIG test\n",
        ):
            self.status = bad
            with self.assertRaises(ValueError):
                self.check()
        self.status = valid
        self.returncode = 1
        with self.assertRaises(ValueError):
            self.check()
        self.returncode = 0
        self.plain = b"different"
        with self.assertRaisesRegex(ValueError, "plaintext"):
            self.check()

    def test_no_index_expiry_still_requires_both_signatures(self):
        self.render(start=-730, end=None)
        self.check()
        self.assertEqual(self.process.call_count, 3)
        self.status += b"[GNUPG:] EXPKEYSIG test\n"
        with self.assertRaisesRegex(ValueError, "signature"):
            self.check()

    def test_release_time_scope_and_indexes(self):
        for options in (
            {"start": 1},
            {"start": 1, "end": None},
            {"start": -2, "end": -1},
            {"end": None, "extra_release": b"Valid-Until:\n"},
            {"end": None, "extra_release": b"Valid-Until: invalid\n"},
            {"extra_release": b"valid-UNTIL: Sun, 01 Jan 2040 00:00:00 UTC\n"},
            {"extra_release": b"dAtE: Wed, 01 Jan 2020 00:00:00 UTC\n"},
            {"extra_release": b"sUite: testing\n"},
            {"bad_hash": True},
            {"compress": lambda _: gzip.compress(b"other")},
            {"compress": lambda _: b"not-gzip"},
        ):
            self.render(**options)
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check()

    def test_real_sha512_required_for_by_hash_path(self):
        row = self.doc["objects"][3]
        original = self.source / row["path"]
        changed = original.with_name("0" * 128)
        original.rename(changed)
        row["path"] = changed.relative_to(self.source).as_posix()
        row["key"] = "apt/testing/debian/" + row["path"]
        apt.validate(self.doc)
        with self.assertRaisesRegex(ValueError, "SHA512"):
            self.check()

    def test_packages_must_match_pool_and_actual_control(self):
        for old, new in (
            (b"Package: xr-car", b"Package: xr-other"),
            (b"Version: 1.0", b"Version: 2.0"),
            (b"arm64", b"all"),
            (b"arm64", b"amd64"),
            (b"libc6", b"libfoo"),
            (b"SHA256: ", b"SHA256: 0"),
            (b"SHA512: ", b"SHA512: 0"),
            (b"Filename: pool/", b"Filename: ../pool/"),
            (b"Size: ", b"Size: 9"),
        ):
            self.render(modify=lambda data, old=old, new=new: data.replace(old, new))
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.check()
        self.render(equivalent=True)
        with self.assertRaisesRegex(ValueError, "equivalent"):
            self.check()
