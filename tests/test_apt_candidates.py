"""Synthetic candidate ledgers and handoffs. No signing, network or uploads."""

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from test_apt_transport import fixture, sha

from scripts import apt_candidates as groups
from scripts.apt_verify import IMMUTABLE


def package(name):
    return {
        "package": name,
        "version": "1.0",
        "architecture": "arm64",
        "sha256": sha(name.encode()),
        "size": len(name),
        "filename": name + "_1.0_arm64.deb",
    }


def identity(rows):
    public = {
        "format": "xr-release-public-v1",
        "target": "ubuntu/noble/arm64/jazzy",
        "entry": rows[0]["package"],
        "packages": rows,
    }
    return sha((json.dumps(public, sort_keys=True, indent=2) + "\n").encode())


class CandidateTransitions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "request.json"
        self.base = fixture(self.path.parent / "root", b"synthetic")
        self.shared = package("xr-shared")
        self.car = [package("xr-car"), self.shared]
        self.arm = [package("xr-arm"), self.shared]
        self.standby = [package("xr-standby")]
        self.a, self.b, self.c = map(identity, (self.car, self.arm, self.standby))
        self.tested = {self.a: self.car, self.b: self.arm, self.c: self.standby}

    def group(self, selected, *keys):
        return {
            "selected": selected,
            "candidates": {k: [p["sha256"] for p in self.tested[k]] for k in keys},
        }

    def handoff(self, action, *keys, first=False):
        channel = "testing" if action in ("testing", "renew-testing") else "stable"
        doc = deepcopy(self.base)
        doc.update(
            action=action,
            channel=channel,
            base_inrelease="empty" if first else "a" * 64,
        )
        pool = {p["sha256"]: p for k in keys for p in self.tested[k]}
        doc["objects"] = [
            {
                "sha256": h,
                "path": "pool/" + h + ".deb",
                "size": pool[h]["size"],
                "key": "apt/testing/ubuntu/pool/" + h + ".deb",
                "cache_control": IMMUTABLE,
            }
            for h in sorted(pool)
        ] + doc["objects"][-9:]
        for row in doc["objects"]:
            row["key"] = row["key"].replace("/testing/", f"/{channel}/")
        return doc

    def project(self, doc, req):
        raw = json.dumps(req).encode()
        self.path.write_bytes(raw)
        return groups.from_snapshot(self.path, dict(doc, head=sha(raw)))

    def local(self):
        return {
            "format": "xr-release-local-snapshot-v1",
            "base": "a" * 64,
            "action": "promote",
            "channel": "stable",
            "target": self.base["target"],
            "candidate": self.a,
            "tested": deepcopy(self.tested),
            "stable": [self.a],
            "packages": deepcopy(self.car),
        }

    def test_stable_projection_excludes_testing_only_ledger(self):
        req = self.local()
        doc = self.handoff("promote", self.a, first=True)
        result = self.project(doc, req)
        self.assertEqual(result, self.group(self.a, self.a))
        self.assertNotIn(self.c, json.dumps(result))
        self.assertNotIn("xr-standby", json.dumps(result))
        groups.validate(doc, result, None, self.group(self.c, self.a, self.b, self.c))
        with self.assertRaisesRegex(ValueError, "HEAD"):
            groups.from_snapshot(self.path, doc)

    def test_local_projection_rejects_bad_bindings(self):
        doc = self.handoff("promote", self.a, first=True)
        for change in (
            lambda q: q.update(action="testing"),
            lambda q: q.update(channel="testing"),
            lambda q: q.update(target="debian/bullseye/arm64"),
            lambda q: q.update(candidate=self.c),
            lambda q: q.update(base="../other"),
            lambda q: q.update(extra="private"),
            lambda q: q.update(stable=[self.a, self.a]),
            lambda q: q["packages"].pop(),
            lambda q: q["packages"][0].update(size=float(q["packages"][0]["size"])),
            lambda q: q["tested"][self.a][0].update(version="2"),
            lambda q: q["tested"][self.a][0].update(sha256="d" * 64),
            lambda q: q["tested"][self.a].reverse(),
        ):
            req = self.local()
            change(req)
            self.assertRaises(ValueError, self.project, doc, req)
        doc["objects"][0]["size"] += 1
        self.assertRaisesRegex(ValueError, "size", self.project, doc, self.local())

    def test_complete_testing_promotion_and_renewal(self):
        first = self.group(self.a, self.a)
        second = self.group(self.b, self.a, self.b)
        groups.validate(self.handoff("testing", self.a, first=True), first)
        groups.validate(self.handoff("testing", self.a, self.b), second, first)
        groups.validate(self.handoff("promote", self.a, self.b), second, first, second)
        renew = self.group(None, self.a, self.b)
        for action in ("renew-stable", "renew-testing"):
            doc = self.handoff(action, self.a, self.b)
            groups.validate(doc, renew, second)
            self.assertRaises(ValueError, groups.validate, doc, second, second)
            self.assertRaises(ValueError, groups.validate, doc, renew, first)

    def test_partial_or_reassigned_promotion_is_rejected(self):
        doc = self.handoff("promote", self.a, self.b)
        first = self.group(self.a, self.a)
        second = self.group(self.b, self.a, self.b)
        split = deepcopy(second)
        split["candidates"][self.b].pop()
        # The shared dependency remains in the pool. A set-only check would miss this.
        groups.validate_groups(doc, split)
        self.assertRaises(ValueError, groups.validate, doc, split, first, second)
        self.assertRaises(ValueError, groups.validate, doc, second, first, split)
        self.assertRaises(ValueError, groups.validate, doc, second, first, None)
        self.assertRaises(ValueError, groups.validate, doc, second, first, first)
        self.assertRaises(ValueError, groups.validate, doc, second, second, second)
        self.assertRaises(
            ValueError, groups.validate, doc, second, first, self.group(self.c, self.c)
        )

    def test_withdraw_only_selected_and_preserve_shared_dependencies(self):
        previous = self.group(self.c, self.a, self.b, self.c)
        doc = self.handoff("withdraw", self.b, self.c)
        current = self.group(self.a, self.b, self.c)
        groups.validate(doc, current, previous)
        self.assertRaises(ValueError, groups.validate, doc, current, previous, previous)
        self.assertRaises(
            ValueError,
            groups.validate,
            doc,
            self.group(self.b, self.b, self.c),
            previous,
        )
        self.assertRaises(
            ValueError,
            groups.validate,
            self.handoff("withdraw", self.b),
            self.group(self.a, self.b),
            previous,
        )
        current["candidates"][self.b].remove(self.shared["sha256"])
        self.assertRaises(ValueError, groups.validate, doc, current, previous)
        # Even with a matching pool, withdrawal cannot silently rewrite another candidate.
        doc["objects"] = [
            r for r in doc["objects"] if r["sha256"] != self.shared["sha256"]
        ]
        self.assertRaises(ValueError, groups.validate, doc, current, previous)

    def test_unknown_fields_missing_extra_and_duplicate_members(self):
        doc = self.handoff("testing", self.a, first=True)
        valid = self.group(self.a, self.a)
        for bad in (
            None,
            {},
            dict(valid, review="extra"),
            dict(valid, selected=None),
            dict(valid, selected=[]),
            dict(valid, candidates=[]),
            dict(valid, candidates={}),
            self.group(self.a, self.a, self.b),
            self.group(self.a, self.b),
        ):
            self.assertRaises(ValueError, groups.validate, doc, bad)
        for members in ([1], {}, [], ["a" * 63], ["a" * 64, "a" * 64], [["a" * 64]]):
            self.assertRaises(
                ValueError,
                groups.validate,
                doc,
                dict(valid, candidates={self.a: members}),
            )
        self.assertRaises(ValueError, groups.validate, doc, valid, valid)
        self.assertRaises(ValueError, groups.validate, doc, valid, None, valid)
