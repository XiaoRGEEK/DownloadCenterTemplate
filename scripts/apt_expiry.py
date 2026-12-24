"""Observe live InRelease bytes against approved requests without cloud credentials."""

import hashlib
import http.client
from datetime import timedelta
from email.utils import parsedate_to_datetime

from . import apt_release as app
from . import apt_verify


def fetch(key):
    # The key is constructed and checked by apt_verify.validate, not user input.
    conn = http.client.HTTPSConnection("software.xiao-r.com", timeout=25)
    try:
        conn.request(
            "GET",
            "/" + key,
            headers={"Accept-Encoding": "identity", "Cache-Control": "no-cache"},
        )
        reply = conn.getresponse()
        app.require(reply.status == 200, "Missing live InRelease")
        raw = reply.read(apt_verify.LIMIT + 1)
        app.require(len(raw) <= apt_verify.LIMIT, "Oversized InRelease")
        return raw
    finally:
        conn.close()


def inspect(raw, approved):
    item = approved.get(hashlib.sha256(raw).hexdigest())
    app.require(item is not None, "Unrecognized live entry")
    header, _, body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")
    text, marker, _ = body.partition(b"-----BEGIN PGP SIGNATURE-----\n")
    app.require(
        header == b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256" and marker,
        "Invalid envelope",
    )
    release = b"\n".join(line.removeprefix(b"- ") for line in text.split(b"\n"))
    app.require(hashlib.sha256(release).hexdigest() == item, "Release text mismatch")
    fields = apt_verify._fields(release)
    app.issued(fields, minimum=timedelta(days=3))
    if "valid-until" not in fields:
        return None
    return parsedate_to_datetime(fields["valid-until"]).isoformat()


def monitor(directory):
    entries = {}
    for path in directory.glob("*.json"):
        rows = app.load(directory, path.stem)["delivery"]["objects"]
        entry = rows[-1]
        entries.setdefault(entry["key"], {})[entry["sha256"]] = rows[-2]["sha256"]
    failed = False
    for key, approved in sorted(entries.items()):
        try:
            expiry = inspect(fetch(key), approved)
            print(key, f"expires {expiry}" if expiry else "no index expiry")
        except (OSError, ValueError, http.client.HTTPException):
            failed = True
            print(
                f"::error::{key} missing, inconsistent, expired, or renewal due within 72 hours"
            )
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(monitor(app.REQUESTS))
