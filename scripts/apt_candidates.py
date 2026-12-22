"""Project local APT requests to public digest groups, then check whole-candidate changes."""

import hashlib
import json
import re
from pathlib import Path

from . import apt_verify
from .apt_verify import require


def _sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def _groups(groups):
    require(
        isinstance(groups, dict) and set(groups) == {"selected", "candidates"},
        "Invalid groups",
    )
    require(groups["selected"] is None or _sha(groups["selected"]), "Invalid selection")
    rows = groups["candidates"]
    require(isinstance(rows, dict) and rows, "Missing candidates")
    for key, packages in rows.items():
        require(
            _sha(key) and isinstance(packages, list) and packages, "Invalid candidate"
        )
        require(
            all(_sha(sha) for sha in packages) and len(set(packages)) == len(packages),
            "Invalid or repeated DEB digest",
        )
    return rows


def validate_groups(doc, groups):
    """Check a single reviewed handoff, including one cited as historical evidence."""
    apt_verify.validate(doc)
    rows = _groups(groups)
    selected = groups["selected"]
    if doc["action"].startswith("renew-"):
        require(selected is None, "Renewal cannot select a candidate")
    elif doc["action"] == "withdraw":
        require(
            selected is not None and selected not in rows, "Candidate is not withdrawn"
        )
    else:
        require(selected in rows, "Selected candidate missing")
    require(
        {sha for packages in rows.values() for sha in packages}
        == {item["sha256"] for item in doc["objects"][:-9]},
        "Candidate union differs from pool",
    )


def validate(doc, groups, previous=None, tested=None):
    """Confirm the exact transition, preserving every other candidate and shared DEB."""
    validate_groups(doc, groups)
    require(
        (previous is None) == (doc["base_inrelease"] == "empty"),
        "Wrong predecessor groups",
    )
    expected = {} if previous is None else _groups(previous).copy()
    selected, current = groups["selected"], groups["candidates"]
    action = doc["action"]
    if action == "promote":
        testing = _groups(tested)
        require(
            testing.get(selected) == current[selected],
            "Promotion differs from tested candidate",
        )
    else:
        require(tested is None, "Unexpected testing evidence")
    if action in ("testing", "promote"):
        require(selected not in expected, "Candidate already present")
        expected[selected] = current[selected]
    elif action == "withdraw":
        require(selected in expected, "Candidate absent from predecessor")
        del expected[selected]
    require(
        current == expected, "Unexpected candidate addition, removal or replacement"
    )


def _packages(rows, target):
    require(isinstance(rows, list) and rows, "Empty candidate")
    names = set()
    for item in rows:
        require(
            isinstance(item, dict)
            and set(item)
            == {"package", "version", "architecture", "size", "filename", "sha256"},
            "Invalid package fields",
        )
        name, version = item["package"], item["version"]
        require(
            isinstance(name, str)
            and re.fullmatch("[a-z0-9][a-z0-9+.-]+", name)
            and name not in names,
            "Invalid or duplicate package",
        )
        names.add(name)
        require(
            isinstance(version, str)
            and re.fullmatch("[0-9][0-9a-zA-Z.+:~-]*", version)
            and item["architecture"] in ("all", target.split("/")[2])
            and item["filename"]
            == "{package}_{version}_{architecture}.deb".format_map(item),
            "Invalid package identity",
        )
        require(
            type(item["size"]) is int and item["size"] > 0 and _sha(item["sha256"]),
            "Invalid DEB metadata",
        )
    # public.json is encoded by the producer with sorted keys, 2-space indent and a final LF.
    public = {
        "format": "xr-release-public-v1",
        "target": target,
        "entry": rows[0]["package"],
        "packages": rows,
    }
    return hashlib.sha256(
        (json.dumps(public, sort_keys=True, indent=2) + "\n").encode()
    ).hexdigest()


def from_snapshot(path: Path, doc: dict) -> dict:
    """Read local request.json once. Never export the ledger or non-channel candidates."""
    apt_verify.validate(doc)
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 8 << 20,
        "Invalid request file",
    )
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == doc["head"], "Snapshot HEAD mismatch")
    req = apt_verify.read(raw)
    require(
        isinstance(req, dict)
        and set(req)
        == {
            "format",
            "target",
            "action",
            "channel",
            "base",
            "candidate",
            "tested",
            "stable",
            "packages",
        }
        and req["format"] == "xr-release-local-snapshot-v1",
        "Invalid local snapshot",
    )
    require(
        all(req[k] == doc[k] for k in ("target", "action", "channel")),
        "Wrong snapshot target or action",
    )
    require(req["base"] == "empty" or _sha(req["base"]), "Invalid local predecessor")
    tested, stable = req["tested"], req["stable"]
    require(
        isinstance(tested, dict)
        and tested
        and isinstance(stable, list)
        and all(_sha(k) and k in tested for k in stable)
        and stable == sorted(set(stable)),
        "Invalid local candidate ledger",
    )
    known = {}
    for key, rows in tested.items():
        require(
            _sha(key) and key == _packages(rows, req["target"]),
            "Candidate manifest SHA-256 mismatch",
        )
        for item in rows:
            require(
                known.setdefault(item["sha256"], item) == item,
                "Conflicting package identity",
            )
    selected = req["candidate"]
    require(
        selected is None or (_sha(selected) and selected in tested),
        "Invalid local selection",
    )
    active = tested if req["channel"] == "testing" else stable
    groups = {
        "selected": selected,
        "candidates": {key: [p["sha256"] for p in tested[key]] for key in active},
    }
    validate_groups(doc, groups)
    pool = doc["objects"][:-9]
    require(
        all(known[p["sha256"]]["size"] == p["size"] for p in pool), "Wrong DEB size"
    )
    expected = sorted((known[p["sha256"]] for p in pool), key=lambda p: p["filename"])
    require(
        req["packages"] == expected
        and all(type(p["size"]) is int for p in req["packages"]),
        "Snapshot packages differ from selected channel",
    )
    return groups
