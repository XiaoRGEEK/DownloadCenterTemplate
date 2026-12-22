"""Exchange one protected GitHub job's identity for scoped TOS credentials.

The JWT payload is only a local consistency check. Volcengine STS must
authenticate the token and enforce provider, issuer, audience and subject.
No redirect, proxy, credential fallback, or secret-bearing command line.
"""

import base64
import http.client
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import apt_release, apt_transport

REPO = "XiaoRGEEK/DownloadCenterTemplate"
REF = "refs/heads/master"
WORKFLOW = f"{REPO}/.github/workflows/publish-apt.yml@{REF}"
ENVIRONMENT = "apt-publishing"
SUBJECT = f"repo:{REPO}:environment:{ENVIRONMENT}"
AUDIENCE = "xiaorgeek-robot-apt"
ISSUER = "https://token.actions.githubusercontent.com"
STS_HOST = "sts.cn-beijing.volcengineapi.com"
STS_PATH = "/?Action=AssumeRoleWithOIDC&Version=2018-01-01"
STS_CODES = {
    "InvalidOIDCToken",
    "RoleNotExist",
    "InvalidParameter",
    "AccessDenied",
    "Forbidden",
    "Throttling",
    "InternalError",
}
LIMIT = 128 * 1024


class _StsFailure(Exception):
    """Only a numeric status and an optional allowlisted code."""


def _require(condition):
    if not condition:
        raise ValueError("Invalid APT identity or credentials")


def _context():
    env = os.environ
    for key, value in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_REF": REF,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": WORKFLOW,
    }.items():
        _require(env[key] == value)
    _require(env["GITHUB_JOB"] in ("apt-preflight", "apt-publish"))
    _require(re.fullmatch(r"[1-9][0-9]{0,19}", env["GITHUB_RUN_ID"]))
    _require(re.fullmatch(r"[a-f0-9]{40}", env["GITHUB_SHA"]))
    _require(
        re.fullmatch(
            r"trn:iam::[0-9]{1,20}:role/xr-apt-publisher", env["APT_TOS_ROLE_TRN"]
        )
    )
    root = Path(env["RUNNER_TEMP"])
    home = root / "apt-home"
    _require(home.is_absolute() and home.resolve(strict=True) == home)
    _require(str(home) == env["HOME"] and not re.search(r"[\r\n]", str(home)))
    info = home.stat()
    _require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o700
        and not any(home.iterdir())
    )
    return home


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _json_reply(reply):
    raw = reply.read(LIMIT + 1)
    _require(0 < len(raw) <= LIMIT)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def _sts_failure(reply):
    _require(type(reply.status) is int and 100 <= reply.status <= 599)
    detail = f"HTTP {reply.status}"
    try:
        code = _json_reply(reply)["ResponseMetadata"]["Error"]["Code"]
    except Exception:  # noqa: BLE001 - malformed or incomplete response
        return _StsFailure(detail)
    if isinstance(code, str) and code in STS_CODES:
        detail += " " + code
    return _StsFailure(detail)


def _request(host, target, headers, body=None):
    connection = http.client.HTTPSConnection(host, timeout=25)
    try:
        connection.request(
            "GET" if body is None else "POST", target, body=body, headers=headers
        )
        reply = connection.getresponse()
        if host == STS_HOST and reply.status != 200:
            raise _sts_failure(reply)
        _require(reply.status == 200)
        return _json_reply(reply)
    finally:
        connection.close()


def _credential(value):
    _require(
        isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9._~+/=-]{1,65536}", value)
    )
    return value


def _identity():
    env = os.environ
    url = urlsplit(env["ACTIONS_ID_TOKEN_REQUEST_URL"])
    _require(
        url.scheme == "https"
        and re.fullmatch(
            r"(?:[a-z0-9-]+\.)+actions\.githubusercontent\.com", url.netloc
        )
        and url.path.startswith("/")
        and not url.fragment
        and not any(
            k.lower() == "audience"
            for k, _ in parse_qsl(url.query, keep_blank_values=True)
        )
    )
    target = (
        url.path + "?" + (url.query + "&" if url.query else "") + "audience=" + AUDIENCE
    )
    headers = {
        "Authorization": "Bearer " + _credential(env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])
    }
    token = _request(url.hostname, target, headers)["value"]
    _require(
        isinstance(token, str)
        and len(token) <= 65536
        and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token, re.ASCII)
    )
    encoded = token.split(".")[1]
    claims = json.loads(
        base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)),
        object_pairs_hook=_unique,
    )
    for key, value in {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": SUBJECT,
        "repository": REPO,
        "environment": ENVIRONMENT,
        "ref": REF,
        "workflow_ref": WORKFLOW,
        "event_name": "workflow_dispatch",
        "run_id": env["GITHUB_RUN_ID"],
        "sha": env["GITHUB_SHA"],
    }.items():
        _require(claims[key] == value)
    now = time.time()
    _require(
        type(claims["exp"]) is int
        and type(claims["nbf"]) is int
        and claims["nbf"] <= now < claims["exp"]
    )
    return token


def _policy():
    def allow(key, write=False):
        return {
            "Effect": "Allow",
            "Action": ["tos:GetObject"] + (["tos:PutObject"] if write else []),
            "Resource": ["trn:tos:::software2/" + key],
        }

    env = os.environ
    if env["GITHUB_JOB"] == "apt-preflight":
        return 900, {"Statement": [allow(apt_transport._PROBE)]}
    _require(env["GITHUB_JOB"] == "apt-publish")
    _require(env["VERIFIED_REQUEST"] == env["REQUEST"])
    # check validates the digest, delivery, channel/target, object keys and history.
    doc = apt_release.check(apt_release.REQUESTS, env["REQUEST"])["delivery"]
    system = doc["target"].split("/")[0]
    channel = doc["channel"]
    statements = [allow(f"apt/{channel}/{system}/*", write=True)]
    if doc["action"] == "promote":
        # process() checks the live testing predecessor again just before rollout.
        statements.append(allow(f"apt/testing/{system}/*"))
    return 3600, {"Statement": statements}


def _exchange(token, duration, policy):
    env = os.environ
    body = urlencode(
        {
            "RoleTrn": env["APT_TOS_ROLE_TRN"],
            "RoleSessionName": env["GITHUB_JOB"] + "-" + env["GITHUB_RUN_ID"],
            "OIDCToken": token,
            "DurationSeconds": duration,
            "Policy": json.dumps(policy, separators=(",", ":")),
        }
    ).encode("ascii")
    reply = _request(
        STS_HOST, STS_PATH, {"Content-Type": "application/x-www-form-urlencoded"}, body
    )
    _require("Error" not in reply.get("ResponseMetadata", {}))
    creds = reply["Result"]["Credentials"]
    # Some documented STS responses include trailing line breaks in fields.
    expiry = datetime.fromisoformat(
        creds["Expiration"].rstrip("\r\n").replace("Z", "+00:00")
    )
    _require(
        expiry.tzinfo is not None
        and 60 < expiry.timestamp() - time.time() <= duration + 60
    )
    return tuple(
        _credential(creds[k].rstrip("\r\n"))
        for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")
    )


def _configure(home, creds):
    # tosutil automatically normalizes the AK/SK fields and may replace the file.
    # Constrain its umask and logs. Never inherit the runner's bearer credential.
    path = home / ".tosutilconfig"
    fields = {
        "endpoint": "tos-cn-beijing.volces.com",
        "region": "cn-beijing",
        "ak": creds[0],
        "sk": creds[1],
        "token": creds[2],
        "utilLogPath": home / "util.log",
        "sdkLogPath": home / "sdk.log",
        "utilLogLevel": "ERROR",
        "sdkLogLevel": "ERROR",
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            for key, value in fields.items():
                out.write(f"{key}={value}\n")
        binary, config = apt_transport._runner_files()
        _require(config == path)
        subprocess.run(
            [str(binary), "config", "-conf=" + str(path)],
            cwd=home,
            check=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            umask=0o077,
            env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        apt_transport._runner_files()
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main():
    phase = "protected job context"
    try:
        home = _context()
        phase = "APT request validation"
        duration, policy = _policy()
        phase = "GitHub OIDC identity"
        token = _identity()
        phase = "Volcengine STS exchange"
        creds = _exchange(token, duration, policy)
        phase = "temporary TOS configuration"
        _configure(home, creds)
    except _StsFailure as exc:
        raise SystemExit(f"APT authentication failed during {phase} ({exc})") from None
    except Exception:  # noqa: BLE001 - never emit raw provider errors
        # HTTP exceptions, JSON errors and command diagnostics may contain secrets.
        raise SystemExit("APT authentication failed during " + phase) from None


if __name__ == "__main__":
    main()
