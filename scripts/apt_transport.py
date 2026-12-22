"""Transport for an independently approved, verified APT handoff. No CLI.

The protected release-publishing job must serialize all writers to apt/ through
tos-apt-production. The stat/cp sequence is not an atomic object-store CAS.
Retries rerun the same approved handoff, never a blind retry of a failed PUT.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

if __package__:
    from . import apt_verify
else:
    import apt_verify


_REPO = "XiaoRGEEK/DownloadCenterTemplate"
_HOST = "software.xiao-r.com"
_KEY = re.compile(
    r"apt/(?:testing|stable)/"
    r"(?:(?:debian|ubuntu)/pool/[a-f0-9]{64}\.deb|"
    r"(?:debian/dists/bullseye|ubuntu/dists/(?:resolute|noble))/"
    r"(?:InRelease|Release(?:\.gpg)?|main/binary-arm64/"
    r"(?:Packages(?:\.gz)?|by-hash/(?:SHA256/[a-f0-9]{64}|SHA512/[a-f0-9]{128}))))"
)


def _destination(key):
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("Invalid APT object key")
    return "tos://software2/" + key


def _job():
    # Defense in depth. Authorization belongs to the protected workflow.
    expected = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": _REPO,
        "GITHUB_REF": "refs/heads/master",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_JOB": "apt-publish",
        "GITHUB_WORKFLOW_REF": f"{_REPO}/.github/workflows/publish-apt.yml@refs/heads/master",
    }
    if (
        any(os.getenv(k) != v for k, v in expected.items())
        or os.getenv("TOS_BUCKET", "software2") != "software2"
    ):
        raise RuntimeError("TOS transport requires the controlled APT job")


def _limit_index_file():
    # Executed only in the Linux runner's download subprocess. Also cap writes
    # to disk, before the bounded Python read or any metadata parsing.
    import resource

    resource.setrlimit(resource.RLIMIT_FSIZE, (apt_verify.LIMIT, apt_verify.LIMIT))


def _run(*args, index_only=False):
    _job()
    try:
        result = subprocess.run(
            ["tosutil", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=1800 if args[0] == "cp" else 60,
            preexec_fn=_limit_index_file if index_only else None,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Cannot complete tosutil operation") from exc
    if result.returncode == 0:
        return True
    # Never treat a credential, endpoint, permission or download error as absence.
    if (
        args[0] == "stat"
        and re.findall(rb"Status \[(\d+)\]", result.stdout) == [b"404"]
        and b"NoSuchBucket" not in result.stdout
        and b"AccessDenied" not in result.stdout
    ):
        return False
    raise RuntimeError(f"tosutil {args[0]} failed")


def _sha(stream):
    value = hashlib.sha256()
    for block in iter(lambda: stream.read(1 << 20), b""):
        value.update(block)
    return value.hexdigest()


def _directives(value):
    return sorted(item.strip().lower() for item in value.split(","))


def _public(row):
    key = row["key"]
    _destination(key)
    _job()
    connection = http.client.HTTPSConnection(_HOST, timeout=60)
    try:
        headers = {"Accept-Encoding": "identity"}
        connection.request("GET", "/" + key, headers=headers)
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Content-Length") != str(row["size"])
            or _directives(response.getheader("Cache-Control", ""))
            != _directives(row["cache_control"])
            or _sha(response) != row["sha256"]
        ):
            raise RuntimeError(f"Public HTTPS object or cache policy mismatch: {key}")
        if key.endswith(".deb"):
            connection.request(
                "GET", "/" + key, headers={**headers, "Range": "bytes=0-0"}
            )
            response = connection.getresponse()
            if (
                response.status != 206
                or response.getheader("Content-Range") != f"bytes 0-0/{row['size']}"
                or len(response.read(2)) != 1
            ):
                raise RuntimeError(f"Public HTTPS Range mismatch: {key}")
    finally:
        connection.close()


class Tos:
    """Only the APT subset of software2 and its fixed HTTPS endpoint."""

    def fetch(self, key: str) -> bytes:
        """Fetch only a current entry or its SHA256-addressed index from the origin."""
        uri = _destination(key)
        if not key.endswith("/InRelease") and "/by-hash/SHA256/" not in key:
            raise ValueError("Only InRelease or SHA256 by-hash indexes can be fetched")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "index"
            _run("cp", uri, str(path), "-vchecksum", index_only=True)
            with path.open("rb") as stream:
                raw = stream.read(apt_verify.LIMIT + 1)
        if not 0 < len(raw) <= apt_verify.LIMIT:
            raise ValueError("Invalid remote APT index size")
        return raw

    def read(self, key: str) -> str | None:
        uri = _destination(key)
        if not _run("stat", uri):
            return None
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "remote"
            _run("cp", uri, str(path), "-vchecksum")
            with path.open("rb") as stream:
                return _sha(stream)

    def put(self, source: Path, row: dict, previous: str | None) -> None:
        key = row["key"]
        uri = _destination(key)
        permanent = "/pool/" in key or "/by-hash/" in key
        policy = apt_verify.IMMUTABLE if permanent else apt_verify.REVALIDATE
        if row["cache_control"] != policy or (permanent and previous is not None):
            raise ValueError("Invalid cache policy or immutable overwrite")
        _job()
        with tempfile.TemporaryDirectory() as temp:
            # Upload only private staged bytes matching the signed-off digest.
            path = Path(temp) / source.name
            if source.is_symlink() or not source.is_file():
                raise ValueError("Expected a regular APT object")
            shutil.copyfile(source, path)
            with path.open("rb") as stream:
                sha = _sha(stream)
            if sha != row["sha256"] or path.stat().st_size != row["size"]:
                raise ValueError(f"Local APT bytes changed: {key}")
            if self.read(key) != previous:
                raise RuntimeError(f"TOS object changed before upload: {key}")
            _run(
                "cp",
                str(path),
                uri,
                "-vchecksum",
                f"-meta=sha256:{sha}",
                f"-cacheControl={policy}",
            )

    def verify_public(self, row: dict) -> None:
        for attempt in range(3):
            try:
                _public(row)
                return
            except (OSError, http.client.HTTPException, RuntimeError):
                if attempt == 2:
                    raise
                time.sleep(2**attempt)


def _bound(raw, row):
    apt_verify.require(
        0 < len(raw) == row["size"] <= apt_verify.LIMIT
        and hashlib.sha256(raw).hexdigest() == row["sha256"],
        f"Active metadata differs from approved bytes: {row['path']}",
    )


def confirm_active(backend, doc: dict) -> dict:
    """Bind an approved, previously verified InRelease to the actual current pool.

    The trust anchor is the digest of the entire historical clearsigned entry.
    This neither authenticates a new signer nor downloads any package payload.
    """
    apt_verify.validate(doc)
    require = apt_verify.require
    rows = doc["objects"]
    entry = backend.fetch(rows[-1]["key"])
    _bound(entry, rows[-1])

    # Only the exact GPG cleartext form used by our signer is supported.
    header, _, body = entry.replace(b"\r\n", b"\n").partition(b"\n\n")
    plain, marker, signature = body.partition(b"-----BEGIN PGP SIGNATURE-----\n")
    require(
        header == b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256"
        and marker
        and plain.endswith(b"\n")
        and signature.rstrip().endswith(b"-----END PGP SIGNATURE-----"),
        "Invalid historical InRelease envelope",
    )
    release = b"\n".join(line.removeprefix(b"- ") for line in plain.split(b"\n"))
    _bound(release, rows[-2])
    fields = apt_verify._fields(release)
    _, suite, arch = doc["target"].split("/")[:3]
    expected = {
        "origin": "XiaoRGEEK",
        "suite": doc["channel"],
        "codename": suite,
        "architectures": arch,
        "components": "main",
        "acquire-by-hash": "yes",
    }
    require(
        all(fields.get(k) == v for k, v in expected.items()),
        "Wrong active Release target",
    )
    checks = [
        [row["sha256"], str(row["size"]), row["path"].removeprefix(f"dists/{suite}/")]
        for row in rows[-5:-3]
    ]
    actual = [line.split() for line in fields.get("sha256", "").strip().splitlines()]
    require(sorted(actual) == sorted(checks), "Active Release SHA256 mismatch")

    index = rows[-5]
    key = index["key"].removesuffix("Packages") + "by-hash/SHA256/" + index["sha256"]
    packages = backend.fetch(key)
    _bound(packages, index)
    pool = {row["path"]: row for row in rows[:-9]}
    seen = set()
    for paragraph in packages.rstrip(b"\n").split(b"\n\n"):
        item = apt_verify._fields(paragraph)
        name, version = item.get("package", ""), item.get("version", "")
        require(
            re.fullmatch("[a-z0-9][a-z0-9+.-]+", name)
            and re.fullmatch("[0-9][0-9a-zA-Z.+:~-]*", version)
            and item.get("architecture") in (arch, "all")
            and (name, version) not in seen,
            "Invalid or duplicate active package version",
        )
        seen.add((name, version))
        row = pool.pop(item.get("filename"), None)
        require(
            row
            and item.get("size") == str(row["size"])
            and item.get("sha256") == row["sha256"],
            "Active Packages differs from declared pool",
        )
    require(not pool, "Unindexed DEB in historical pool")
    return fields


def publish(
    source: Path, doc: dict, backend, *, before_switch=None, recovery=None
) -> dict:
    """Publish only after prior approval, trusted key matching and signature verification."""
    apt_verify.validate(doc)
    rows = doc["objects"]
    apt_verify._tree(source, rows)
    entry = rows[-1]
    base = None if doc["base_inrelease"] == "empty" else doc["base_inrelease"]
    active = backend.read(entry["key"])
    replayed = active == entry["sha256"]
    if not replayed and active != base:
        raise RuntimeError("Stale InRelease base")

    # Inspect all objects before changing any. A partial first publication may
    # resume only if already present fixed names match this exact snapshot.
    previous = {entry["key"]: active}
    for row in rows[:-1]:
        key = row["key"]
        previous[key] = backend.read(key)
        if previous[key] == row["sha256"]:
            continue
        if replayed:
            raise RuntimeError(f"Published entry has inconsistent objects: {key}")
        if previous[key] is not None:
            if row["cache_control"] == apt_verify.IMMUTABLE:
                raise RuntimeError(f"Immutable object conflict: {key}")
            if active is None and (recovery or {}).get(key) != previous[key]:
                raise RuntimeError(f"Unexpected fixed object under empty base: {key}")

    written = 0
    for row in rows:
        key = row["key"]
        if row is entry:
            if before_switch:
                before_switch()
            if backend.read(key) != active:
                raise RuntimeError("InRelease changed during publication")
        if previous[key] != row["sha256"]:
            backend.put(source / row["path"], row, previous[key])
            written += 1
            if backend.read(key) != row["sha256"]:
                raise RuntimeError(f"TOS readback failed: {key}")
        backend.verify_public(row)
    return {
        "target": doc["target"],
        "channel": doc["channel"],
        "head": doc["head"],
        "base_inrelease": doc["base_inrelease"],
        "inrelease": entry["sha256"],
        "written": written,
        "reused": len(rows) - written,
        "replayed": replayed,
    }
