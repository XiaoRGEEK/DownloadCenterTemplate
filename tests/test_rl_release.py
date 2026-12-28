"""Offline checks for the signed RL release and its immutable files."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import validate_release as validate


class RLReleaseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.feed = root / validate.RL_FEED
        self.feed.parent.mkdir(parents=True)
        self.manifest = root / "releases/xr-rl-1.2.3.json"
        self.manifest.parent.mkdir()
        self.release = {
            "schema": 2, "channel": "public", "appId": "com.xiaorgeek.xr-rl-platform",
            "version": "1.2.3", "artifacts": {},
        }
        self.assets = []
        for target, ext in (("win-x64", "exe"), ("mac-arm64", "zip"), ("win-x64-portable", "zip")):
            name = f"XiaoRGEEK-RL-1.2.3-{target}.{ext}"
            self.release["artifacts"][target] = {"name": name, "bytes": 47, "sha256": "a" * 64}
            self.assets.append({"name": name, "tos_key": f"ota/xr-rl/{name}", "size": 47, "sha256": "a" * 64})
        result = subprocess.run(["node", "-e", """
          const crypto = require('node:crypto')
          const k = crypto.generateKeyPairSync('ed25519')
          console.log(JSON.stringify({
            pub: k.publicKey.export({type: 'spki', format: 'der'}).toString('base64'),
            sig: crypto.sign(null, require('node:fs').readFileSync(0), k.privateKey).toString('base64')
          }))
        """], input=json.dumps(self.release, separators=(",", ":")).encode(), capture_output=True, check=True)
        signed = json.loads(result.stdout)
        self.envelope = {"signature": signed["sig"], "release": self.release}
        self.feed.write_text(json.dumps(self.envelope, sort_keys=True))
        self.manifest.write_text(json.dumps({"tag": "xr-rl-1.2.3", "title": "RL",
            "target_commitish": "master", "schema_version": 1, "assets": self.assets}))
        override = patch.multiple(validate, ROOT=root, RL_PUBLISHER=signed["pub"])
        override.start()
        self.addCleanup(override.stop)

    def test_public_metadata_matches_all_three(self):
        self.assertEqual(validate.validate_release_manifests(), (3, validate.rl_public_objects()))

    def test_signature_digest_channel_and_path(self):
        def corrupt(field):
            value = copy.deepcopy(self.envelope)
            field(value)
            self.feed.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                validate.rl_public_objects()
        corrupt(lambda item: item.update(signature="A" * 86 + "=="))
        corrupt(lambda item: item["release"].update(channel="internal"))
        corrupt(lambda item: item["release"]["artifacts"].pop("win-x64-portable"))
        corrupt(lambda item: item["release"]["artifacts"]["mac-arm64"].update(bytes=49))
        corrupt(lambda item: item["release"]["artifacts"]["win-x64"].update(name="../../escape.exe"))

    def test_refuses_different_immutable_file_or_deleted_feed(self):
        data = json.loads(self.manifest.read_text())
        data["assets"][1]["sha256"] = "0" * 64
        self.manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "assets differ"):
            validate.rl_public_objects()
        self.feed.unlink()
        with self.assertRaisesRegex(ValueError, "requires"):
            validate.rl_public_objects()
        self.manifest.unlink()
        self.assertEqual(validate.rl_public_objects(), set())

    def test_publication_order_and_permissions(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        deploy = (workflows / "deploy-tos.yml").read_text()
        self.assertIn("environment: release-publishing", deploy)
        self.assertIn("RL feed requires the matching new Release manifest", deploy)
        self.assertIn("ota/xr-rl/latest.json|software/image", deploy)
        self.assertIn("ota/xr-rl/latest.json)", deploy)
        pages = (workflows / "static.yml").read_text()
        self.assertLess(pages.index(".draft == false"), pages.index("cp ota/xr-rl/latest.json"))
        self.assertIn("contents: read", pages)
