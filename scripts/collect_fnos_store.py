#!/usr/bin/env python3
"""Collect the public fnOS cloud catalog without user login or device access.

The only upstream operation performed by this script is POST /api/v1/app/list.
It never calls /app/apply, downloads packages, installs apps, reads hardware
identifiers, or reads user credentials. The authx material below is the public
application-level credential documented by the independent fnos-store-cli
project, not a user credential.

Each output file contains a metadata wrapper and the complete decoded upstream
JSON envelope under "response". No response fields are removed or renamed.
The SHA-256 in metadata refers to the exact response bytes received over HTTPS.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BASE_URL = "https://aps.fnnas.com"
LIST_PATH = "/api/v1/app/list"
LIST_URL = BASE_URL + LIST_PATH
API_KEY = "0D072448-9FCF-4227-9584-1BA3BD83DB83"
SIGN_SECRET = "Pn2u9sYpBC77RZtLcRxYoCm8DBQpuj"
USER_AGENT = "fnos-catalog-readonly-research/1.0"
LANGUAGE = "zh-CN"
DEFAULT_OS_VERSION = "1.2.1102"
PLATFORMS = ("x86", "arm")
# Fixed synthetic value from the public protocol example; no hardware is read.
MACHINE_ID = hashlib.sha1(b"fnos-store-external").hexdigest()
ROOT = Path(__file__).resolve().parents[1]
UTC8 = timezone(timedelta(hours=8))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamps(started: datetime, completed: datetime) -> dict[str, str]:
    return {
        "started_at_utc": started.isoformat(),
        "completed_at_utc": completed.isoformat(),
        "completed_at_utc_plus_08": completed.astimezone(UTC8).isoformat(),
    }


def authx_for_post(body: bytes) -> str:
    """Build the public app signature for this exact POST body."""
    nonce = 100000 + secrets.randbelow(900000)
    timestamp_ms = int(time.time() * 1000)
    content_md5 = hashlib.md5(body).hexdigest()
    material = "_".join(
        (
            SIGN_SECRET,
            LIST_PATH,
            str(nonce),
            str(timestamp_ms),
            content_md5,
            API_KEY,
        )
    )
    signature = hashlib.md5(material.encode("utf-8")).hexdigest()
    return f"nonce={nonce}&timestamp={timestamp_ms}&sign={signature}"


def request_list(platform: str, os_version: str, timeout: float) -> tuple[int, str | None, bytes]:
    body = json.dumps(
        {"language": LANGUAGE}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "trim-platform": platform,
        "trim-os-version": os_version,
        "trim-machine-id": MACHINE_ID,
        "authx": authx_for_post(body),
    }
    request = urllib.request.Request(
        LIST_URL, data=body, headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return (
                response.status,
                response.headers.get("Content-Type"),
                response.read(),
            )
    except urllib.error.HTTPError as exc:
        # HTTP errors still have useful upstream evidence. Retry policy is applied
        # by the caller; no redirect, package, apply, or install URL is followed.
        return exc.code, exc.headers.get("Content-Type"), exc.read()


def collect(platform: str, os_version: str, timeout: float, retries: int) -> dict[str, Any]:
    if platform not in PLATFORMS:
        raise ValueError(f"Unsupported platform: {platform}")
    if not os_version or any(ch.isspace() for ch in os_version):
        raise ValueError("os_version must be nonempty and contain no whitespace")

    started = utc_now()
    attempts = 0
    last_error: Exception | None = None
    status: int | None = None
    content_type: str | None = None
    raw = b""

    while attempts <= retries:
        attempts += 1
        try:
            status, content_type, raw = request_list(platform, os_version, timeout)
            if status == 429 or status >= 500:
                raise RuntimeError(f"transient upstream HTTP {status}")
            break
        except (urllib.error.URLError, TimeoutError, socket.timeout, RuntimeError) as exc:
            last_error = exc
            if attempts > retries:
                break
            time.sleep(min(2 ** (attempts - 1), 4))
    else:  # pragma: no cover - defensive; loop always breaks or returns
        raise RuntimeError("unreachable retry state")

    completed = utc_now()
    if status is None:
        raise RuntimeError(f"Catalog request failed after {attempts} attempts: {last_error}")

    try:
        envelope = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"Upstream returned non-JSON data (HTTP {status}, {len(raw)} bytes)"
        ) from exc
    if not isinstance(envelope, dict):
        raise RuntimeError("Upstream JSON root is not an object")

    upstream_code = envelope.get("code")
    data = envelope.get("data") if isinstance(envelope.get("data"), dict) else {}
    apps = data.get("list")
    declared_total = data.get("total")

    metadata: dict[str, Any] = {
        "schema_version": 1,
        "collector": "scripts/collect_fnos_store.py",
        **timestamps(started, completed),
        "attempts": attempts,
        "request": {
            "method": "POST",
            "url": LIST_URL,
            "platform": platform,
            "os_version": os_version,
            "language": LANGUAGE,
            "body": {"language": LANGUAGE},
            "user_agent": USER_AGENT,
            "authentication": "public app-level authx; no user OAuth, cookie, or token",
            "machine_id": {
                "type": "fixed-synthetic-not-a-device-id",
                "value": MACHINE_ID,
                "derivation": "SHA-1 of literal fnos-store-external",
            },
        },
        "http_status": status,
        "http_content_type": content_type,
        "upstream_code": upstream_code,
        "upstream_msg": envelope.get("msg"),
        "response_bytes": len(raw),
        "response_sha256": hashlib.sha256(raw).hexdigest(),
        "declared_total": declared_total,
        "row_count": len(apps) if isinstance(apps, list) else None,
        "write_policy": "full decoded upstream envelope preserved under response",
        "operations_not_performed": [
            "/app/apply",
            "package download",
            "application install",
            "device ID discovery",
            "user credential discovery",
        ],
    }

    if not 200 <= status < 300:
        raise RuntimeError(f"Catalog HTTP {status}: {envelope!r}")
    if upstream_code != 0:
        raise RuntimeError(f"Catalog upstream code {upstream_code}: {envelope!r}")
    if not isinstance(apps, list):
        raise RuntimeError("Catalog data.list is not an array")
    if declared_total != len(apps):
        raise RuntimeError(
            f"Incomplete catalog response: declared total {declared_total}, rows {len(apps)}"
        )
    return {"metadata": metadata, "response": envelope}


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-version", default=DEFAULT_OS_VERSION)
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--retries", type=int, default=2)
    args = parser.parse_args()
    if args.timeout <= 0 or args.retries < 0:
        parser.error("--timeout must be positive and --retries must be nonnegative")

    for platform in PLATFORMS:
        result = collect(platform, args.os_version, args.timeout, args.retries)
        output = ROOT / "data" / f"app-list-{platform}-{args.os_version}.json"
        write_json_atomic(output, result)
        meta = result["metadata"]
        print(
            json.dumps(
                {
                    "platform": platform,
                    "output": str(output),
                    "completed_at_utc_plus_08": meta["completed_at_utc_plus_08"],
                    "http_status": meta["http_status"],
                    "upstream_code": meta["upstream_code"],
                    "declared_total": meta["declared_total"],
                    "row_count": meta["row_count"],
                    "response_bytes": meta["response_bytes"],
                    "response_sha256": meta["response_sha256"],
                },
                ensure_ascii=False,
            )
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
