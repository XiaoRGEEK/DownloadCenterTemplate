"""Read Git trees directly, never execute files from a proposed APT request."""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import apt_release

REQUEST = re.compile(rb"apt-releases/([0-9a-f]{64})\.json")
PRIVATE = re.compile(rb"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----")
BLOCKED = (
    b".deb",
    b".ddeb",
    b".udeb",
    b".key",
    b".p8",
    b".pem",
    b".p12",
    b".pfx",
    b".kbx",
    b".gpg",
    b".pgp",
    b".asc",
)
NAMES = {
    b"snapshot.tar",
    b"id_ed25519",
    b"id_ecdsa",
    b"id_rsa",
    b"id_dsa",
}


def _git(repo, *args):
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ).stdout


def _tree(repo, revision):
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Expected a full Git object ID")
    tree = {}
    for record in _git(repo, "ls-tree", "-rz", "--full-tree", revision).split(b"\0"):
        if record:
            metadata, path = record.split(b"\t", 1)
            mode, kind, oid = metadata.split()
            tree[path] = (mode, kind, oid.decode("ascii"))
    return tree


def _requests(tree):
    result = {}
    for path, item in tree.items():
        if path.split(b"/", 1)[0].lower() != b"apt-releases":
            continue
        match = REQUEST.fullmatch(path)
        if not match or item[:2] != (b"100644", b"blob"):
            raise ValueError(
                "Only regular apt-releases/<sha256>.json files are allowed"
            )
        result[path] = item
    return result


def _secret_packet(raw):
    """Detect a binary OpenPGP secret key or subkey at the start of an export."""
    if len(raw) < 7:
        return False
    if raw[0] in (0xC5, 0xC7):
        # Current-format packet tag, then a one-, two- or five-octet length.
        offset = 6 if raw[1] == 255 else 3 if 192 <= raw[1] < 224 else 2
    elif raw[0] & 0xFC in (0x94, 0x9C):
        # Legacy packet header. The last two bits determine the length encoding.
        offset = (2, 3, 5, 1)[raw[0] & 3]
    else:
        return False
    return raw[offset] in (2, 3, 4, 5, 6)


def _guard(path, data):
    parts = path.lower().split(b"/")
    name = parts[-1]
    if (
        name in NAMES
        or name.endswith(BLOCKED)
        or {b".gnupg", b".ssh", b"private-keys-v1.d"}.intersection(parts)
        or PRIVATE.search(data)
        or _secret_packet(data)
        or data.startswith(b"!<arch>\ndebian-binary")
    ):
        # Never print a PR-controlled path or any matching private content.
        raise ValueError("DEB, snapshot archive or key material cannot be tracked")


def check(repo, base, merge):
    before = _requests(_tree(repo, base))
    tree = _tree(repo, merge)
    after = _requests(tree)
    if any(after.get(path) != item for path, item in before.items()):
        raise ValueError("Approved APT requests cannot be changed, renamed or deleted")
    added = sorted(after.keys() - before.keys())
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for path, (_, kind, oid) in tree.items():
            # Read blobs by Git ID, never follow links or use repository paths on disk.
            raw = _git(repo, "cat-file", "blob", oid) if kind == b"blob" else b""
            _guard(path, raw)
            if path in after:
                if len(raw) > 8 << 20:
                    raise ValueError("Oversized APT request")
                (directory / path.split(b"/")[1].decode("ascii")).write_bytes(raw)
        for path in added:
            apt_release.check(directory, REQUEST.fullmatch(path)[1].decode("ascii"))
    return len(added)


if __name__ == "__main__":
    try:
        count = check(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(f"APT pull request rejected: {error}") from None
    print(f"Checked {count} new APT request(s)")
