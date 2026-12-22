"""Synthetic credentials. Block sockets and intercept all process launches."""

import base64
import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

from test_apt_transport import fixture, sha

from scripts import apt_oidc as app

NOW = 1800000000
REPO = "XiaoRGEEK/DownloadCenterTemplate"
WORKFLOW = REPO + "/.github/workflows/publish-apt.yml@refs/heads/master"
HOST = "test.pipelines.actions.githubusercontent.com"
TOKEN_URL = f"https://{HOST}/token?api-version=2"
ROLE = "trn:iam::1234567890:role/xr-apt-publisher"
AUD = "xiaorgeek-robot-apt"


def jwt(claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "header." + payload + ".synthetic"


def response(data, status=200):
    reply = Mock(status=status)
    reply.read.return_value = (
        data if isinstance(data, bytes) else json.dumps(data).encode()
    )
    return reply


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "apt-home"
        self.home.mkdir(mode=0o700)
        self.binary = self.root / "apt-tools" / "tosutil"
        self.binary.parent.mkdir(mode=0o700)
        self.binary.write_text("unused")
        self.binary.chmod(0o700)
        self.requests = self.root / "apt-releases"
        self.requests.mkdir()
        self.block(patch.object(app.apt_release, "REQUESTS", self.requests))
        self.config = self.home / ".tosutilconfig"
        self.env = {
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_REF": "refs/heads/master",
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW_REF": WORKFLOW,
            "GITHUB_JOB": "apt-preflight",
            "GITHUB_RUN_ID": "4352",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "HOME": str(self.home),
            "RUNNER_TEMP": str(self.root),
            "ACTIONS_ID_TOKEN_REQUEST_URL": TOKEN_URL,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-only",
            "APT_TOS_ROLE_TRN": ROLE,
            "HTTPS_PROXY": "http://no-proxy.invalid",
        }
        self.claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": AUD,
            "sub": f"repo:{REPO}:environment:apt-publishing",
            "environment": "apt-publishing",
            "workflow_ref": WORKFLOW,
            "repository": REPO,
            "run_id": "4352",
            "sha": "a" * 40,
            "event_name": "workflow_dispatch",
            "ref": "refs/heads/master",
            "nbf": NOW - 15,
            "exp": NOW + 120,
        }
        self.credentials = {
            "AccessKeyId": "fake-access",
            "SecretAccessKey": "fake-secret+/==",
            "SessionToken": "fake-session",
            "Expiration": datetime.fromtimestamp(NOW + 900, timezone.utc).isoformat(),
        }
        self.block(patch.dict(os.environ, self.env, clear=True))
        self.block(patch("time.time", return_value=NOW))
        self.block(patch("socket.socket", side_effect=AssertionError("no sockets")))
        self.http = self.block(patch("http.client.HTTPSConnection"))
        self.process = self.block(patch("subprocess.run"))
        self.replies()

    def block(self, guard):
        self.addCleanup(guard.stop)
        return guard.start()

    def replies(self, identity=None, sts=None):
        self.http.reset_mock()
        self.http.return_value.getresponse.side_effect = [
            identity or response({"value": jwt(self.claims)}),
            sts or response({"Result": {"Credentials": self.credentials}}),
        ]

    def run_command(self, error=None):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            if error is None:
                app.main()
            else:
                with self.assertRaises(SystemExit) as failure:
                    app.main()
                self.assertEqual(
                    str(failure.exception), "APT authentication failed during " + error
                )
        self.assertEqual(output.getvalue(), "")

    def release(self, system="ubuntu", tested=None):
        channel = "stable" if tested else "testing"
        doc = fixture(self.root / channel, b"one", channel=channel)
        if system == "debian":
            doc["target"] = "debian/bullseye/arm64"
            for row in doc["objects"]:
                row["path"] = row["path"].replace("noble/", "bullseye/")
                row["key"] = f"apt/{channel}/debian/" + row["path"]
        packages = [doc["objects"][0]["sha256"]]
        proof = None
        if tested:
            prior = app.apt_release.load(self.requests, tested)["delivery"]
            proof = {
                "target": prior["target"],
                "key": prior["key_sha256"],
                "inrelease": prior["objects"][-1]["sha256"],
                "installed": packages,
                "report": sha(b"report"),
            }
        request = {
            "format": app.apt_release.FORMAT,
            "asset_sha256": sha(b"asset"),
            "asset_size": 5,
            "previous": None,
            "resume_first": None,
            "tested": tested,
            "acceptance": proof,
            "delivery": doc,
            "groups": {"selected": doc["head"], "candidates": {doc["head"]: packages}},
        }
        return self.approve(request)

    def approve(self, request):
        raw = json.dumps(request).encode()
        identity = sha(raw)
        (self.requests / (identity + ".json")).write_bytes(raw)
        os.environ.update(
            GITHUB_JOB="apt-publish", REQUEST=identity, VERIFIED_REQUEST=identity
        )
        return identity

    def success(self, publish, key, also_read=None):
        job = "apt-publish" if publish else "apt-preflight"
        os.environ["GITHUB_JOB"] = job
        self.run_command()
        self.assertEqual(
            [c.args[0] for c in self.http.call_args_list],
            [HOST, "sts.cn-beijing.volcengineapi.com"],
        )
        get, post = self.http.return_value.request.call_args_list
        self.assertEqual(get.args, ("GET", "/token?api-version=2&audience=" + AUD))
        self.assertEqual(
            get.kwargs["headers"], {"Authorization": "Bearer request-only"}
        )
        self.assertEqual(
            post.args, ("POST", "/?Action=AssumeRoleWithOIDC&Version=2018-01-01")
        )
        self.assertEqual(
            post.kwargs["headers"],
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        args = parse_qs(post.kwargs["body"].decode(), strict_parsing=True)
        statement = json.loads(args.pop("Policy")[0])["Statement"]
        self.assertEqual(
            args,
            {
                "RoleTrn": [ROLE],
                "RoleSessionName": [job + "-4352"],
                "OIDCToken": [jwt(self.claims)],
                "DurationSeconds": ["3600" if publish else "900"],
            },
        )
        expected = [
            {
                "Effect": "Allow",
                "Action": ["tos:GetObject", "tos:PutObject"]
                if publish
                else ["tos:GetObject"],
                "Resource": ["trn:tos:::software2/apt/" + key],
            }
        ]
        if also_read:
            expected.append(
                {
                    "Effect": "Allow",
                    "Action": ["tos:GetObject"],
                    "Resource": ["trn:tos:::software2/apt/" + also_read],
                }
            )
        self.assertEqual(statement, expected)
        self.process.assert_called_once()
        call = self.process.call_args
        self.assertEqual(
            call.args[0],
            [
                str(self.root / "apt-tools" / "tosutil"),
                "config",
                "-conf=" + str(self.config),
            ],
        )
        self.assertEqual(call.kwargs["umask"], 0o077)
        self.assertEqual(call.kwargs["cwd"], self.home)
        self.assertEqual(set(call.kwargs["env"]), {"PATH", "HOME", "LC_ALL"})
        self.assertTrue(
            all(
                call.kwargs[k] == subprocess.DEVNULL
                for k in ("stdin", "stdout", "stderr")
            )
        )
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        text = self.config.read_text()
        self.assertIn("ak=fake-access\nsk=fake-secret+/==\ntoken=fake-session\n", text)
        self.assertIn("endpoint=tos-cn-beijing.volces.com\nregion=cn-beijing", text)
        self.assertNotIn("request-only", text)
        self.assertNotIn(jwt(self.claims), text)

    def test_preflight_is_read_only(self):
        self.success(False, "testing/ubuntu/dists/resolute/InRelease")

    def test_publish_is_prefix_scoped_without_deletion(self):
        self.release()
        for key in ("AccessKeyId", "SecretAccessKey", "Expiration"):
            self.credentials[key] += "\n\n"
        self.replies()
        self.success(True, "testing/ubuntu/*")

    def test_promotion_can_only_write_to_reviewed_system_and_channel(self):
        tested = self.release("debian")
        self.release("debian", tested=tested)
        self.success(True, "stable/debian/*", also_read="testing/debian/*")

    def test_check_reviewed_manifest_before_requesting_identity(self):
        identity = self.release()
        phase = "APT request validation"
        for values in (
            {"VERIFIED_REQUEST": "f" * 64},
            {"VERIFIED_REQUEST": "../bad", "REQUEST": "../bad"},
            {"VERIFIED_REQUEST": "f" * 64, "REQUEST": "f" * 64},
        ):
            with patch.dict(os.environ, values):
                self.run_command(phase)
        path = self.requests / (identity + ".json")
        request = json.loads(path.read_text())
        path.write_bytes(path.read_bytes() + b" ")
        self.run_command(phase)
        for change in ({"target": "*"}, {"channel": "stable"}, {"action": "promote"}):
            with patch.dict(request["delivery"], change):
                self.approve(request)
                self.run_command(phase)
        request["delivery"]["objects"][0]["key"] = "apt/stable/ubuntu/*"
        self.approve(request)
        self.run_command(phase)
        self.http.assert_not_called()
        self.process.assert_not_called()

    def test_context_before_token_request(self):
        for key, value in (
            ("GITHUB_REPOSITORY", "fork/repo"),
            ("GITHUB_JOB", "verify"),
            ("GITHUB_REF", "refs/heads/dev"),
            ("GITHUB_ACTIONS", "false"),
            ("GITHUB_WORKFLOW_REF", WORKFLOW + "extra"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_RUN_ID", "4/5"),
            ("GITHUB_SHA", "abc"),
            ("APT_TOS_ROLE_TRN", ROLE + "2"),
            ("APT_TOS_ROLE_TRN", "trn:iam::no:role/xr-apt-publisher"),
            ("HOME", str(self.root)),
            ("RUNNER_TEMP", str(self.home)),
        ):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                self.run_command("protected job context")
        self.home.chmod(0o750)
        self.run_command("protected job context")
        self.home.chmod(0o700)
        self.config.symlink_to(self.root / "not-created")
        self.run_command("protected job context")
        self.assertFalse((self.root / "not-created").exists())
        self.http.assert_not_called()

    def test_disallow_external_endpoint_redirect_and_duplicate_audience(self):
        for url in (
            "http://" + HOST + "/token",
            "https://evil.example/token",
            TOKEN_URL + "&audience=other",
            "https://user@" + HOST + "/token",
            TOKEN_URL + "#bad",
        ):
            with (
                self.subTest(url=url),
                patch.dict(os.environ, {"ACTIONS_ID_TOKEN_REQUEST_URL": url}),
            ):
                self.run_command("GitHub OIDC identity")
        self.http.assert_not_called()
        for identity in (
            response({}, 302),
            response(b"x" * (app.LIMIT + 1)),
            response(b'{"value":"a","value":"b"}'),
            response({"value": "invalid"}),
        ):
            self.replies(identity=identity)
            self.run_command("GitHub OIDC identity")
            self.assertEqual(self.http.call_count, 1)
        self.process.assert_not_called()

    def test_identity_claim_mismatch_never_reaches_sts(self):
        for field in self.claims:
            with self.subTest(field=field), patch.dict(self.claims, {field: "wrong"}):
                self.replies()
                self.run_command("GitHub OIDC identity")
                self.assertEqual(self.http.call_count, 1)
        for times in ({"exp": NOW}, {"nbf": NOW + 300}):
            with patch.dict(self.claims, times):
                self.replies()
                self.run_command("GitHub OIDC identity")
        self.process.assert_not_called()

    def test_missing_token_injection_and_bad_expiry_fail_closed(self):
        for update in (
            {"SessionToken": None},
            {"AccessKeyId": ""},
            {"SecretAccessKey": "fake\nendpoint=evil"},
            {"Expiration": "2001-01-01T00:00:00Z"},
            {"Expiration": "2099-01-01T00:00:00Z"},
        ):
            with self.subTest(update=update), patch.dict(self.credentials, update):
                self.replies()
                self.run_command("Volcengine STS exchange")
        for reply in (
            response({"ResponseMetadata": {"Error": "fake-access"}}),
            response(b"invalid"),
        ):
            self.replies(sts=reply)
            self.run_command("Volcengine STS exchange")
        self.assertFalse(self.config.exists())
        self.process.assert_not_called()

    def test_non_200_sts_diagnostics_are_allowlisted(self):
        def error(code):
            return {
                "ResponseMetadata": {
                    "Error": {
                        "Code": code,
                        "Message": "fake-secret",
                        "RequestId": jwt(self.claims),
                    }
                }
            }

        for status, data, detail in (
            (400, error("InvalidOIDCToken"), "400 InvalidOIDCToken"),
            (400, error("RoleNotExist"), "400 RoleNotExist"),
            (403, error("AccessDenied"), "403 AccessDenied"),
            (403, error("AccessDenied\nfake-secret"), "403"),
            (403, error(["AccessDenied"]), "403"),
            (302, {}, "302"),
            (500, b"fake-session", "500"),
            (502, b"x" * (app.LIMIT + 1), "502"),
        ):
            self.replies(sts=response(data, status))
            self.run_command(f"Volcengine STS exchange (HTTP {detail})")
        self.assertFalse(self.config.exists())
        self.process.assert_not_called()

    def test_failure_suppresses_diagnostics_and_removes_partial_config(self):
        self.process.side_effect = subprocess.CalledProcessError(1, ["fake-secret"])
        self.run_command("temporary TOS configuration")
        self.assertFalse(self.config.exists())
        self.process.side_effect = lambda *args, **kwargs: self.config.chmod(0o644)
        self.replies()
        self.run_command("temporary TOS configuration")
        self.assertFalse(self.config.exists())

    def test_refuse_unsafe_binary_before_starting_tosutil(self):
        self.binary.chmod(0o755)
        self.run_command("temporary TOS configuration")
        self.process.assert_not_called()
        self.assertFalse(self.config.exists())

    def test_never_fall_back_to_static_credentials(self):
        with patch.dict(
            os.environ,
            {"APT_TOS_SECRET_ACCESS_KEY": "unused", "APT_TOS_ACCESS_KEY_ID": "unused"},
        ):
            del os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
            self.run_command("GitHub OIDC identity")
        self.http.assert_not_called()
        self.process.assert_not_called()
