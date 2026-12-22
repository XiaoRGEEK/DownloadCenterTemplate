"""APT handoff for the dedicated, protected workflow. All preparation is offline."""

import argparse
import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import apt_candidates, apt_transport, apt_verify

REQUESTS = Path("apt-releases")
FORMAT = "xr-apt-request-v1"
LIMIT = 2 << 30


def require(ok, message):
    if not ok:
        raise ValueError(message)


def token(value):
    require(
        isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
        "Invalid SHA-256",
    )
    return value


def digest(file):
    sha = hashlib.sha256()
    with file.open("rb") as src:
        for data in iter(lambda: src.read(1 << 20), b""):
            sha.update(data)
    return sha.hexdigest()


def load(directory, identity):
    path = directory / (token(identity) + ".json")
    require(
        not directory.is_symlink()
        and not path.is_symlink()
        and path.is_file()
        and path.stat().st_size <= 8 << 20,
        "Missing or invalid approved request",
    )
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == identity, "Request digest mismatch")
    req = apt_verify.read(raw)
    require(
        isinstance(req, dict)
        and set(req)
        == {
            "format",
            "delivery",
            "asset_sha256",
            "asset_size",
            "previous",
            "tested",
            "acceptance",
            "resume_first",
            "groups",
        }
        and req["format"] == FORMAT,
        "Invalid APT request",
    )
    token(req["asset_sha256"])
    require(
        type(req["asset_size"]) is int and 0 < req["asset_size"] < LIMIT,
        "Invalid asset size",
    )
    apt_verify.validate(req["delivery"])
    apt_candidates.validate_groups(req["delivery"], req["groups"])
    return req


def pool(doc):
    return {row["sha256"] for row in doc["objects"][:-9]}


def acceptance(receipt):
    """Project the independent installer report to public digests only."""
    if receipt is None:
        return None
    require(
        not receipt.is_symlink()
        and receipt.is_file()
        and receipt.stat().st_size <= 1 << 20,
        "Missing installation report",
    )
    raw = receipt.read_bytes()
    report = apt_verify.read(raw)
    require(isinstance(report, dict), "Invalid client report")
    steps = report.get("steps")
    require(
        report.get("channel") == "testing"
        and isinstance(report.get("target"), str)
        and report.get("endpoint")
        == "https://software.xiao-r.com/apt/testing/" + report["target"].split("/")[0]
        and isinstance(steps, list)
        and 1 <= len(steps) <= 2
        and all(isinstance(s, dict) for s in steps)
        and [s.get("step") for s in steps] == ["install", "upgrade"][: len(steps)]
        and steps[-1].get("version")
        == report.get("expected")
        == report.get("candidate")
        and isinstance(report.get("expected"), str)
        and report["expected"]
        and isinstance(report.get("packages"), list)
        and report["packages"]
        and all(
            isinstance(p, dict) and p.get("architecture") in ("arm64", "all")
            for p in report["packages"]
        )
        and steps[-1].get("installed") == report["packages"],
        "Need a successful HTTPS testing installation report",
    )
    return {
        "target": report["target"],
        "inrelease": token(report.get("inrelease_sha256")),
        "key": token(report.get("key_sha256")),
        "installed": sorted(token(p.get("sha256")) for p in report["packages"]),
        "report": hashlib.sha256(raw).hexdigest(),
    }


def check(directory, identity):
    req = load(directory, identity)
    doc = req["delivery"]
    prior_groups = tested_groups = None
    before = set()
    if doc["base_inrelease"] == "empty":
        require(req["previous"] is None, "Unexpected previous request")
        if req["resume_first"] is not None:
            failed = load(directory, req["resume_first"])
            prior_doc = failed["delivery"]
            require(
                all(
                    doc[k] == prior_doc[k]
                    for k in (
                        "target",
                        "head",
                        "channel",
                        "action",
                        "base_inrelease",
                        "key_sha256",
                        "signing_fingerprint",
                    )
                )
                and req["groups"] == failed["groups"]
                and doc["objects"][-1]["sha256"] != prior_doc["objects"][-1]["sha256"],
                "Recovery must re-sign the same initial snapshot",
            )
    else:
        require(req["resume_first"] is None, "Recovery requires an empty initial entry")
        prior = load(directory, req["previous"])
        prior_groups = prior["groups"]
        old = prior["delivery"]
        require(
            old["target"] == doc["target"]
            and old["channel"] == doc["channel"]
            and old["objects"][-1]["sha256"] == doc["base_inrelease"],
            "Wrong predecessor",
        )
        before = pool(old)
    require(
        doc["objects"][-1]["sha256"] != doc["base_inrelease"], "Unchanged entry point"
    )
    after = pool(doc)
    action = doc["action"]
    if action == "promote":
        reference = load(directory, req["tested"])
        tested_groups = reference["groups"]
        tested = reference["delivery"]
        require(
            tested["target"] == doc["target"]
            and tested["channel"] == "testing"
            and before < after <= pool(tested),
            "Promotion must add only tested DEBs",
        )
        proof = req["acceptance"]
        require(
            isinstance(proof, dict)
            and set(proof) == {"target", "key", "inrelease", "installed", "report"}
            and proof["target"] == tested["target"]
            and proof["key"] == tested["key_sha256"]
            and proof["inrelease"] == tested["objects"][-1]["sha256"]
            and proof["installed"]
            == sorted(req["groups"]["candidates"][req["groups"]["selected"]])
            and token(proof["report"]),
            "Promotion requires the matching testing client receipt",
        )
    else:
        require(req["acceptance"] is None, "Only promotions accept a client receipt")
        require(req["tested"] is None, "Only promotions accept testing evidence")
        if action == "testing":
            require(before < after, "Testing history must be append-only")
        elif action == "withdraw":
            require(after < before, "Withdrawal cannot add DEBs or empty the channel")
        else:
            require(after == before, "Renewal changed the package set")
    apt_candidates.validate(doc, req["groups"], prior_groups, tested_groups)
    return req


def members(doc):
    return {
        "public.gpg": (None, doc["key_sha256"]),
        **{
            "root/" + row["path"]: (row["size"], row["sha256"])
            for row in doc["objects"]
        },
    }


def prepare(
    folder,
    output,
    directory,
    snapshot,
    previous=None,
    tested=None,
    receipt=None,
    resume_first=None,
):
    """Emit a review request and a flat, uncompressed, data-only TAR outside Git."""
    public = folder / "delivery.json"
    require(
        not folder.is_symlink()
        and not public.is_symlink()
        and public.is_file()
        and public.stat().st_size <= 8 << 20,
        "Invalid delivery",
    )
    doc = apt_verify.read(public.read_bytes())
    apt_verify.validate(doc)
    groups = apt_candidates.from_snapshot(snapshot, doc)
    apt_verify._tree(folder / "root", doc["objects"])
    require(
        not output.exists() and not output.is_symlink(), "Use a new output directory"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "files"
        stage.mkdir()
        asset = stage / "snapshot.tar"
        with tarfile.open(asset, "w", format=tarfile.GNU_FORMAT) as archive:
            for name, (size, sha) in members(doc).items():
                path = folder / name
                require(
                    not path.is_symlink() and path.is_file() and digest(path) == sha,
                    "Unexpected package bytes",
                )
                info = tarfile.TarInfo(name)
                info.size = path.stat().st_size
                require(
                    info.size == size
                    if size is not None
                    else 0 < info.size <= 16 << 20,
                    "Unexpected member length",
                )
                with path.open("rb") as stream:
                    archive.addfile(info, stream)
        req = {
            "format": FORMAT,
            "delivery": doc,
            "groups": groups,
            "previous": previous,
            "tested": tested,
            "acceptance": acceptance(receipt),
            "resume_first": resume_first,
            "asset_size": asset.stat().st_size,
            "asset_sha256": digest(asset),
        }
        raw = (json.dumps(req, sort_keys=True, indent=2) + "\n").encode()
        identity = hashlib.sha256(raw).hexdigest()
        (stage / (identity + ".json")).write_bytes(raw)
        for ref in (previous, tested, resume_first):
            if ref is not None:
                load(directory, ref)
                name = token(ref) + ".json"
                shutil.copyfile(directory / name, stage / name)
        check(stage, identity)
        for ref in {previous, tested, resume_first} - {None}:
            (stage / (ref + ".json")).unlink()
        stage.rename(output)
    return identity


def unpack(req, asset, stage):
    require(
        not asset.is_symlink()
        and asset.is_file()
        and asset.stat().st_size == req["asset_size"]
        and digest(asset) == req["asset_sha256"],
        "Wrong asset size or SHA-256",
    )
    expected = members(req["delivery"])
    with tarfile.open(asset, "r:") as archive:
        for entry in archive:
            require(
                entry.name in expected and entry.isreg() and not entry.issparse(),
                "Unexpected, repeated or unsafe TAR member",
            )
            size, sha = expected.pop(entry.name)
            require(
                entry.size == size if size is not None else 0 < entry.size <= 16 << 20,
                "Wrong TAR member size",
            )
            destination = stage / entry.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(entry) as src, destination.open("xb") as out:
                shutil.copyfileobj(src, out)
            require(digest(destination) == sha, "TAR member digest mismatch")
    require(not expected, "Incomplete TAR")


def pins(channel):
    prefix = "APT_" + channel.upper()
    return os.environ.get(prefix + "_KEY_SHA256"), os.environ.get(prefix + "_SIGNER")


def issued(fields, allow_expired=False, minimum=timedelta()):
    try:
        start, end = (
            parsedate_to_datetime(fields[key]) for key in ("date", "valid-until")
        )
        now = datetime.now(timezone.utc)
        require(
            start <= now and start < end and (allow_expired or now + minimum < end),
            "Release expired or not yet valid",
        )
        return start
    except (TypeError, KeyError, OverflowError) as exc:
        raise ValueError("Invalid Release dates") from exc


def process(directory, identity, asset, backend=None, verified=None):
    req = check(directory, identity)
    doc = req["delivery"]
    trust = pins(doc["channel"])
    other = pins("stable" if doc["channel"] == "testing" else "testing")
    require(
        all(trust) and trust[0] != other[0] and trust[1] != other[1],
        "Missing or shared APT trust pins",
    )
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        unpack(req, asset, stage)
        require(
            (doc["key_sha256"], doc["signing_fingerprint"]) == trust,
            "Untrusted release key",
        )
        if backend is None:
            apt_verify.verify(doc, stage / "root", stage / "public.gpg", *trust)
            return {"verified": identity, "channel": doc["channel"], "published": False}
        # A separate runner already parsed these exact bytes before any TOS credentials.
        require(verified == identity, "Missing independent verification result")
        entry = doc["objects"][-1]
        # An environment approval may have been waiting longer than the signed TTL.
        release = stage / "root" / doc["objects"][-2]["path"]
        fields = apt_verify._fields(release.read_bytes())
        reserve = timedelta(hours=1)
        stamp = issued(fields, minimum=reserve)
        testing_fields = None
        if req["previous"] and backend.read(entry["key"]) != entry["sha256"]:
            predecessor = apt_transport.confirm_active(
                backend, load(directory, req["previous"])["delivery"]
            )
            require(
                stamp > issued(predecessor, allow_expired=True),
                "Release timestamp must advance",
            )
        if doc["action"] == "promote":
            tested = load(directory, req["tested"])["delivery"]
            require(
                (tested["key_sha256"], tested["signing_fingerprint"]) == other,
                "Untrusted testing channel",
            )
            testing_fields = apt_transport.confirm_active(backend, tested)
            issued(testing_fields, minimum=reserve)
            rows = tested["objects"]
            for row in [rows[-1], *rows[:-9]]:
                require(
                    backend.read(row["key"]) == row["sha256"], "Testing source changed"
                )

        def before_switch():
            if testing_fields is not None:
                active = tested["objects"][-1]
                require(
                    backend.read(active["key"]) == active["sha256"],
                    "Testing source changed before promotion",
                )
                issued(testing_fields, minimum=reserve)
            issued(fields, minimum=reserve)

        recovery = {}
        if req["resume_first"] is not None:
            failed = load(directory, req["resume_first"])["delivery"]
            recovery = {r["key"]: r["sha256"] for r in failed["objects"][-5:-1]}
        result = apt_transport.publish(
            stage / "root", doc, backend, before_switch=before_switch, recovery=recovery
        )
        return dict(result, request=identity, published=True)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare", allow_abbrev=False)
    prep.add_argument("folder", type=Path)
    prep.add_argument("output", type=Path)
    prep.add_argument("--snapshot", required=True, type=Path)
    prep.add_argument("--previous")
    prep.add_argument("--tested")
    prep.add_argument(
        "--receipt",
        type=Path,
        help="Private HTTPS client report, required for promotion",
    )
    prep.add_argument(
        "--resume-first",
        help="Previously approved interrupted first request, re-signed without changing packages",
    )
    for name in ("check", "verify", "publish"):
        cmd = commands.add_parser(name)
        cmd.add_argument("identity")
        if name != "check":
            cmd.add_argument("asset", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        print(
            prepare(
                args.folder,
                args.output,
                REQUESTS,
                args.snapshot,
                args.previous,
                args.tested,
                args.receipt,
                args.resume_first,
            )
        )
    elif args.command == "check":
        doc = check(REQUESTS, args.identity)["delivery"]
        print(args.identity, doc["target"], doc["action"], len(pool(doc)), "DEBs")
    else:
        backend = None
        if args.command == "publish":
            apt_transport._job()
            backend = apt_transport.Tos()
        print(
            json.dumps(
                process(
                    REQUESTS,
                    args.identity,
                    args.asset,
                    backend,
                    os.getenv("VERIFIED_REQUEST"),
                ),
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
