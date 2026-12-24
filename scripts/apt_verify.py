"""Offline checks for xr-apt-delivery-v1. Requires gpgv and dpkg on the receiver.

The caller supplies separately trusted key material and an approved handoff.
This module does not authorize a transaction, contact a remote, or install DEBs.
"""

import gzip
import hashlib
import json
import os
import re
import subprocess
import tempfile
import zlib
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path

TARGETS = (
    "debian/bullseye/arm64",
    "ubuntu/noble/arm64/jazzy",
    "ubuntu/resolute/arm64/lyrical",
)
CHANNEL = {
    "testing": "testing",
    "renew-testing": "testing",
    "promote": "stable",
    "withdraw": "stable",
    "renew-stable": "stable",
}
IMMUTABLE = "public,max-age=31536000,immutable"
REVALIDATE = "no-cache,max-age=0,must-revalidate"
LIMIT = 16 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(raw: bytes) -> dict:
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON key")
        return result

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def _sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def validate(doc: dict) -> None:
    """Validate all object names, ordering and policies before using any paths."""
    fields = {
        "format",
        "target",
        "action",
        "channel",
        "head",
        "base_inrelease",
        "key_sha256",
        "signing_fingerprint",
        "objects",
    }
    require(isinstance(doc, dict) and set(doc) == fields, "Invalid delivery fields")
    require(
        doc["format"] == "xr-apt-delivery-v1" and doc["target"] in TARGETS,
        "Unknown target or format",
    )
    action, channel = doc["action"], doc["channel"]
    require(
        isinstance(action, str) and action in CHANNEL and CHANNEL[action] == channel,
        "Invalid action or channel",
    )
    require(
        _sha(doc["head"]) and _sha(doc["key_sha256"]), "Invalid request or key digest"
    )
    base = doc["base_inrelease"]
    require(
        _sha(base) or (base == "empty" and action in ("testing", "promote")),
        "Invalid base",
    )
    signer = doc["signing_fingerprint"]
    require(
        isinstance(signer, str) and re.fullmatch("[0-9A-F]{40}|[0-9A-F]{64}", signer),
        "Invalid signer",
    )
    system, codename, arch = doc["target"].split("/")[:3]
    dist = f"dists/{codename}/"
    index = dist + f"main/binary-{arch}/"
    rows = doc["objects"]
    require(isinstance(rows, list) and len(rows) >= 10, "Incomplete APT inventory")
    for pos, row in enumerate(rows):
        require(
            isinstance(row, dict)
            and set(row) == {"path", "key", "size", "sha256", "cache_control"},
            "Invalid object fields",
        )
        path = row["path"]
        require(
            isinstance(path, str) and row["key"] == f"apt/{channel}/{system}/{path}",
            "Invalid object key",
        )
        require(
            type(row["size"]) is int and row["size"] > 0 and _sha(row["sha256"]),
            "Invalid size or digest",
        )
        policy = IMMUTABLE if pos < len(rows) - 5 else REVALIDATE
        require(row["cache_control"] == policy, "Invalid cache policy")

    paths = [row["path"] for row in rows]
    require(len(paths) == len(set(paths)), "Duplicate path")
    require(paths[:-9] == sorted(paths[:-9]), "Invalid pool order")
    for row in rows[:-9]:
        require(row["path"] == f"pool/{row['sha256']}.deb", "Invalid pool path")
    fixed = [index + "Packages", index + "Packages.gz"]
    fixed.extend(dist + name for name in ("Release.gpg", "Release", "InRelease"))
    require(paths[-5:] == fixed, "Invalid fixed index paths or order")
    require(paths[-9:-5] == sorted(paths[-9:-5]), "Invalid by-hash order")

    def pairs(items):
        return sorted((r["sha256"], r["size"]) for r in items)

    for algo, group in (("SHA256", rows[-9:-7]), ("SHA512", rows[-7:-5])):
        require(pairs(group) == pairs(rows[-5:-3]), "Inconsistent by-hash copies")
        for row in group:
            suffix = row["sha256"] if algo == "SHA256" else "[0-9a-f]{128}"
            require(
                re.fullmatch(
                    re.escape(index + "by-hash/" + algo + "/") + suffix, row["path"]
                ),
                "Invalid by-hash path",
            )


def _tree(root, rows):
    expected = {}
    for row in rows:
        path = root / row["path"]
        while path != root:
            expected.setdefault(path.parent, set()).add(path.name)
            path = path.parent
    for folder in sorted(expected, key=lambda p: len(p.parts)):
        require(not folder.is_symlink() and folder.is_dir(), "Invalid APT directory")
        require(
            {p.name for p in folder.iterdir()} == expected[folder],
            "Unexpected or missing APT entries",
        )
    pool = {}
    for row in rows:
        path = root / row["path"]
        require(not path.is_symlink() and path.is_file(), "Expected regular APT object")
        limit = 2 << 30 if row["path"].startswith("pool/") else LIMIT
        require(path.stat().st_size == row["size"] <= limit, "Invalid APT object size")
        sha, long_hash = hashlib.sha256(), hashlib.sha512()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                sha.update(block)
                long_hash.update(block)
        require(sha.hexdigest() == row["sha256"], "APT object SHA256 mismatch")
        if row["path"].startswith("pool/"):
            pool[row["path"]] = (str(row["size"]), row["sha256"], long_hash.hexdigest())
        elif "/by-hash/SHA512/" in row["path"]:
            require(path.name == long_hash.hexdigest(), "Invalid SHA512 copy")
    return pool


def _run(*args, home=None, codes=(0,)):
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath)}
    if home:
        env["GNUPGHOME"] = str(home)
    try:
        result = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Could not run {args[0]}") from exc
    require(result.returncode in codes, f"{args[0]} verification failed")
    return result


def _signatures(dist, key_bytes, signer):
    for file, kind in (("InRelease", b"SIGNED MESSAGE"), ("Release.gpg", b"SIGNATURE")):
        raw = (dist / file).read_bytes()
        require(
            raw.startswith(b"-----BEGIN PGP " + kind + b"-----\n")
            and raw.count(b"-----BEGIN PGP SIGNATURE-----") == 1
            and raw.rstrip().endswith(b"-----END PGP SIGNATURE-----"),
            "Invalid signature envelope",
        )
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        ring = home / "trusted.gpg"
        ring.write_bytes(key_bytes)
        plain = home / "plain"
        for args in (
            ("--output", plain, dist / "InRelease"),
            (dist / "Release.gpg", dist / "Release"),
        ):
            result = _run(
                "gpgv", "--keyring", ring, "--status-fd", "1", *args, home=home
            )
            status = [
                line.split()
                for line in result.stdout.splitlines()
                if line.startswith(b"[GNUPG:] ")
            ]
            valid = [s for s in status if s[1:2] == [b"VALIDSIG"]]
            bad = {
                b"EXPKEYSIG",
                b"EXPSIG",
                b"REVKEYSIG",
                b"BADSIG",
                b"ERRSIG",
                b"NO_PUBKEY",
                b"KEYEXPIRED",
                b"SIGEXPIRED",
            }
            require(
                not any(len(s) > 1 and s[1] in bad for s in status),
                "Invalid or expired signature",
            )
            require(
                len(valid) == 1
                and len(valid[0]) >= 11
                and valid[0][2] == signer.encode()
                and valid[0][9] == b"8",
                "Expected one pinned SHA256 signature",
            )
        require(
            plain.is_file() and plain.read_bytes() == (dist / "Release").read_bytes(),
            "InRelease plaintext mismatch",
        )


def _fields(raw):
    result = {}
    key = None
    for line in raw.decode("utf-8").rstrip("\n").split("\n"):
        require(
            line and not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", line),
            "Invalid Deb822 paragraph",
        )
        if line.startswith((" ", "\t")):
            require(key is not None, "Unexpected continuation")
            result[key] += "\n" + line.strip()
        else:
            name, sep, value = line.partition(":")
            key = name.lower()
            require(
                sep
                and re.fullmatch("[a-z0-9][a-z0-9+_.-]*", key)
                and key not in result,
                "Invalid or duplicate field",
            )
            result[key] = value.strip()
    return result


def _timestamp(value):
    # The email parser alone accepts trailing junk and folded field values.
    stamp = parsedate_to_datetime(value)
    canonical = re.sub(r" (UTC|GMT)$", " +0000", value)
    require(
        stamp.tzinfo is not None and format_datetime(stamp) == canonical,
        "Invalid Release dates",
    )
    return stamp


def issued(fields, allow_expired=False, minimum=timedelta()):
    """Check Date on every snapshot. Only an absent Valid-Until means no expiry."""
    try:
        start = _timestamp(fields["date"])
        end = _timestamp(fields["valid-until"]) if "valid-until" in fields else None
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise ValueError("Invalid Release dates") from exc
    now = datetime.now(timezone.utc)
    require(
        start <= now
        and (end is None or (start < end and (allow_expired or now + minimum < end))),
        "Release expired or not yet valid",
    )
    return start


def _indexes(dist, channel, arch):
    release = _fields((dist / "Release").read_bytes())
    expected = {
        "origin": "XiaoRGEEK",
        "suite": channel,
        "codename": dist.name,
        "architectures": arch,
        "components": "main",
        "acquire-by-hash": "yes",
    }
    require(
        all(release.get(k) == v for k, v in expected.items()),
        "Wrong Release target or channel",
    )
    issued(release)
    index = dist / f"main/binary-{arch}"
    files = {name: (index / name).read_bytes() for name in ("Packages", "Packages.gz")}
    for algo in ("SHA256", "SHA512"):
        checks = []
        for name, raw in files.items():
            digest = hashlib.new(algo.lower(), raw).hexdigest()
            copy = index / "by-hash" / algo / digest
            require(copy.is_file() and copy.read_bytes() == raw, "Wrong by-hash copy")
            checks.append([digest, str(len(raw)), f"main/binary-{arch}/{name}"])
        actual = [
            line.split() for line in release.get(algo.lower(), "").strip().splitlines()
        ]
        require(sorted(actual) == sorted(checks), f"Release {algo} mismatch")
    plain = files["Packages"]
    try:
        with gzip.open(index / "Packages.gz", "rb") as stream:
            require(
                stream.read(len(plain) + 1) == plain,
                "Packages.gz differs from Packages",
            )
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError("Invalid compressed index") from exc
    return plain


def _packages(root, raw, pool, arch):
    versions = {}
    for paragraph in raw.rstrip(b"\n").split(b"\n\n"):
        fields = _fields(paragraph)
        path = fields.get("filename")
        require(path in pool, "Missing or duplicated pool file")
        size, sha, long_hash = pool.pop(path)
        require(
            fields.get("size") == size and fields.get("sha256") == sha,
            "Package size or SHA256 mismatch",
        )
        require(fields.get("sha512", long_hash) == long_hash, "Package SHA512 mismatch")
        name, version = fields.get("package", ""), fields.get("version", "")
        require(
            re.fullmatch("[a-z0-9][a-z0-9+.-]+", name)
            and re.fullmatch("[0-9][0-9a-zA-Z.+:~-]*", version),
            "Invalid package identity",
        )
        require(
            fields.get("architecture") in (arch, "all"), "Wrong package architecture"
        )
        for old in versions.setdefault(name, []):
            result = _run(
                "dpkg", "--compare-versions", old, "eq", version, codes=(0, 1)
            )
            require(result.returncode == 1, "Duplicate or equivalent package version")
        versions[name].append(version)
        actual = _fields(_run("dpkg-deb", "--field", root / path).stdout)
        for key in ("package", "version", "architecture", "depends", "pre-depends"):
            require(
                actual.get(key, "").split() == fields.get(key, "").split(),
                f"DEB {key} mismatch",
            )
    require(not pool, "Unindexed pool file")


def verify(doc: dict, source: Path, key: Path, key_sha256: str, signer: str) -> None:
    """Require a complete local tree, independent trust pins and a current signed Release."""
    validate(doc)
    require(
        doc["key_sha256"] == key_sha256 and doc["signing_fingerprint"] == signer,
        "Wrong trust pins",
    )
    require(
        not key.is_symlink() and key.is_file() and 0 < key.stat().st_size <= LIMIT,
        "Invalid trusted keyring",
    )
    key_bytes = key.read_bytes()
    require(
        key_bytes
        and key_bytes[0] & 0x80
        and hashlib.sha256(key_bytes).hexdigest() == key_sha256,
        "Keyring SHA256 or binary format mismatch",
    )
    pool = _tree(source, doc["objects"])
    _, codename, arch = doc["target"].split("/")[:3]
    root = source.resolve()
    dist = root / "dists" / codename
    _signatures(dist, key_bytes, signer)
    _packages(root, _indexes(dist, doc["channel"], arch), pool, arch)
