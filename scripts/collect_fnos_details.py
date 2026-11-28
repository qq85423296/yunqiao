#!/usr/bin/env python3
"""Fetch read-only fnOS application details for a small competitor review set.

Only GET /api/v1/app/detail is used. No package lease, package download,
installation, real device identifier, cookie, or user credential is involved.
The public application-level signing material comes from the independently
published fnos-store-cli protocol documentation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DETAIL_PATH = "/api/v1/app/detail"
DETAIL_URL = "https://aps.fnnas.com" + DETAIL_PATH
API_KEY = "0D072448-9FCF-4227-9584-1BA3BD83DB83"
SIGN_SECRET = "Pn2u9sYpBC77RZtLcRxYoCm8DBQpuj"
MACHINE_ID = hashlib.sha1(b"fnos-store-external").hexdigest()
OS_VERSION = "1.2.1102"
UTC8 = timezone(timedelta(hours=8))
DEFAULT_APPS = [
    "trim.photos",
    "lite.gallery",
    "immich-native",
    "imageadmin",
    "oldmemories",
    "NexPlay",
    "pichub",
    "photomark",
    "niupic",
    "familyhub",
    "nas-cos-sync",
    "iCloudPhotosDownloader",
    "com.bitxeno.atvloadly",
]


def authx_for_get() -> str:
    """Sign an empty query string; the JSON GET body is not signed."""
    nonce = 100000 + secrets.randbelow(900000)
    timestamp_ms = int(time.time() * 1000)
    content_md5 = hashlib.md5(b"").hexdigest()
    material = "_".join(
        (SIGN_SECRET, DETAIL_PATH, str(nonce), str(timestamp_ms), content_md5, API_KEY)
    )
    signature = hashlib.md5(material.encode("utf-8")).hexdigest()
    return f"nonce={nonce}&timestamp={timestamp_ms}&sign={signature}"


def fetch_detail(app_name: str, platform: str, timeout: float, retries: int) -> dict[str, Any]:
    if not app_name or any(ch.isspace() for ch in app_name):
        raise ValueError("appName must be nonempty and contain no whitespace")
    if platform not in {"x86", "arm"}:
        raise ValueError("platform must be x86 or arm")
    body = json.dumps(
        {"appName": app_name, "language": "zh-CN"},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    started = datetime.now(timezone.utc)
    attempts = 0
    last_error: Exception | None = None
    while attempts <= retries:
        attempts += 1
        # A fresh signature is required for every attempt.
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "fnos-catalog-readonly-research/1.0",
            "trim-platform": platform,
            "trim-os-version": OS_VERSION,
            "trim-machine-id": MACHINE_ID,
            "authx": authx_for_get(),
        }
        request = urllib.request.Request(DETAIL_URL, data=body, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
                content_type = response.headers.get("Content-Type")
                raw = response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            content_type = exc.headers.get("Content-Type")
            raw = exc.read()
        except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
            last_error = exc
            if attempts > retries:
                break
            time.sleep(min(2 ** (attempts - 1), 4))
            continue
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"{app_name}: non-JSON response") from exc
        completed = datetime.now(timezone.utc)
        metadata = {
            "schema_version": 1,
            "collector": "scripts/collect_fnos_details.py",
            "started_at_utc": started.isoformat(),
            "completed_at_utc": completed.isoformat(),
            "completed_at_utc_plus_08": completed.astimezone(UTC8).isoformat(),
            "attempts": attempts,
            "request": {
                "method": "GET",
                "url": DETAIL_URL,
                "platform": platform,
                "os_version": OS_VERSION,
                "appName": app_name,
                "language": "zh-CN",
                "authentication": "public app-level authx; no user OAuth, cookie, or token",
                "machine_id_type": "fixed-synthetic-not-a-device-id",
            },
            "http_status": status,
            "http_content_type": content_type,
            "upstream_code": envelope.get("code") if isinstance(envelope, dict) else None,
            "upstream_msg": envelope.get("msg") if isinstance(envelope, dict) else None,
            "response_bytes": len(raw),
            "response_sha256": hashlib.sha256(raw).hexdigest(),
            "operations_not_performed": [
                "/app/apply",
                "package download",
                "application install",
                "device ID discovery",
                "user credential discovery",
            ],
        }
        if status != 200 or not isinstance(envelope, dict) or envelope.get("code") != 0:
            raise RuntimeError(f"{app_name}: HTTP/code failure: {status}, {envelope!r}")
        data = envelope.get("data")
        if not isinstance(data, dict) or data.get("appName") != app_name:
            raise RuntimeError(f"{app_name}: detail appName mismatch")
        return {"metadata": metadata, "response": envelope}
        last_error = RuntimeError(f"{app_name}: transient HTTP {status}")
        if attempts > retries:
            break
        time.sleep(min(2 ** (attempts - 1), 4))
    raise RuntimeError(f"{app_name}: failed after {attempts} attempts: {last_error}")


def safe_name(app_name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in app_name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app_names", nargs="*", default=DEFAULT_APPS)
    parser.add_argument("--platform", choices=("x86", "arm"), default="x86")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--delay", type=float, default=0.15)
    args = parser.parse_args()
    if args.timeout <= 0 or args.retries < 0 or args.delay < 0:
        parser.error("timeout/delay must be positive and retries must be nonnegative")
    output_dir = ROOT / "data" / "details"
    output_dir.mkdir(parents=True, exist_ok=True)
    for app_name in dict.fromkeys(args.app_names):
        result = fetch_detail(app_name, args.platform, args.timeout, args.retries)
        output = output_dir / f"{safe_name(app_name)}.json"
        temporary = output.with_name(output.name + ".tmp")
        temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(output)
        data = result["response"]["data"]
        print(json.dumps({
            "appName": app_name,
            "download": data.get("download"),
            "output": str(output),
            "http_status": result["metadata"]["http_status"],
            "upstream_code": result["metadata"]["upstream_code"],
        }, ensure_ascii=False))
        time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
