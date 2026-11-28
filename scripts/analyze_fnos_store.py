#!/usr/bin/env python3
"""Validate and summarize snapshots produced by collect_fnos_store.py.

No network requests are made. The union contains one row per appName. For the
single "download" column used by the derived ranking, x86 is preferred when a
package exists on both platforms; ARM is used for ARM-only packages. Both raw
platform values and their difference are retained so this choice is auditable.

"download" is always the unmodified upstream field name. It is not interpreted
as an install count, active device count, unique user count, or market share.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OS_VERSION = "1.2.1102"
PLATFORMS = ("x86", "arm")
UTC8 = timezone(timedelta(hours=8))


def load_snapshot(platform: str) -> dict[str, Any]:
    path = DATA / f"app-list-{platform}-{OS_VERSION}.json"
    wrapper = json.loads(path.read_text(encoding="utf-8"))
    metadata = wrapper.get("metadata", {})
    response = wrapper.get("response", wrapper)
    data = response.get("data") if isinstance(response, dict) else None
    apps = data.get("list") if isinstance(data, dict) else None
    if not isinstance(apps, list) or not all(isinstance(x, dict) for x in apps):
        raise ValueError(f"{path}: response.data.list must be an array of objects")
    if metadata.get("http_status") != 200 or response.get("code") != 0:
        raise ValueError(f"{path}: snapshot is not a successful HTTP/code response")
    if metadata.get("request", {}).get("platform") != platform:
        raise ValueError(f"{path}: platform metadata mismatch")
    if metadata.get("request", {}).get("os_version") != OS_VERSION:
        raise ValueError(f"{path}: OS version metadata mismatch")
    return {
        "platform": platform,
        "path": path,
        "metadata": metadata,
        "response": response,
        "apps": apps,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def validate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    apps = snapshot["apps"]
    row_count = len(apps)
    fields = sorted({key for app in apps for key in app})
    field_checks: dict[str, Any] = {}
    for field in fields:
        present = sum(field in app for app in apps)
        field_checks[field] = {
            "present_rows": present,
            "missing_rows": row_count - present,
            "null_rows": sum(field in app and app[field] is None for app in apps),
            "empty_string_rows": sum(app.get(field) == "" for app in apps),
            "empty_array_rows": sum(app.get(field) == [] for app in apps),
            "empty_object_rows": sum(app.get(field) == {} for app in apps),
        }

    names = [app.get("appName") for app in apps]
    nonempty_names = [name for name in names if isinstance(name, str) and name]
    name_counts = Counter(nonempty_names)
    duplicates = {name: count for name, count in sorted(name_counts.items()) if count > 1}

    invalid_download = []
    negative_download = []
    for index, app in enumerate(apps):
        value = app.get("download")
        if type(value) is not int:  # bool is deliberately not accepted as an integer
            invalid_download.append(
                {"row": index, "appName": app.get("appName"), "value": value}
            )
        elif value < 0:
            negative_download.append(
                {"row": index, "appName": app.get("appName"), "value": value}
            )

    invalid_tags = []
    null_tags = []
    for index, app in enumerate(apps):
        tags = app.get("tags")
        if tags is None:
            null_tags.append({"row": index, "appName": app.get("appName")})
        elif not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            invalid_tags.append(
                {"row": index, "appName": app.get("appName"), "value": tags}
            )

    metadata = snapshot["metadata"]
    return {
        "row_count": row_count,
        "declared_total": metadata.get("declared_total"),
        "row_count_matches_declared_total": row_count == metadata.get("declared_total"),
        "row_count_matches_metadata": row_count == metadata.get("row_count"),
        "field_count": len(fields),
        "fields": field_checks,
        "appName": {
            "missing_or_empty_rows": row_count - len(nonempty_names),
            "unique_count": len(name_counts),
            "duplicate_name_count": len(duplicates),
            "duplicate_extra_rows": sum(duplicates.values()) - len(duplicates),
            "duplicates": duplicates,
        },
        "download": {
            "integer_rows": sum(type(app.get("download")) is int for app in apps),
            "null_rows": sum(app.get("download") is None for app in apps),
            "zero_rows": sum(app.get("download") == 0 for app in apps),
            "negative_rows": negative_download,
            "non_integer_or_missing_rows": invalid_download,
        },
        "null_tags_rows": null_tags,
        "invalid_tags_rows": invalid_tags,
    }


def index_unique(apps: list[dict[str, Any]], platform: str) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for app in apps:
        name = app.get("appName")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{platform}: missing or invalid appName")
        if name in result:
            raise ValueError(f"{platform}: duplicate appName prevents safe deduplication: {name}")
        result[name] = app
    return result


def tags_of(app: dict[str, Any] | None) -> list[str]:
    if not app:
        return []
    tags = app.get("tags")
    # Upstream uses null for a small number of uncategorized apps. Keep null in
    # raw/platform-specific fields, but treat it as no tag for aggregation.
    if tags is None:
        return []
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError(f"Invalid tags for {app.get('appName')}")
    return tags


def ordered_union(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


def json_cell(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def build_records(
    by_platform: dict[str, dict[str, dict[str, Any]]]
) -> list[dict[str, Any]]:
    names = sorted(set().union(*(set(by_platform[p]) for p in PLATFORMS)))
    records = []
    for name in names:
        x86 = by_platform["x86"].get(name)
        arm = by_platform["arm"].get(name)
        primary = x86 or arm
        assert primary is not None
        selected_platform = "x86" if x86 is not None else "arm"
        download_x86 = x86.get("download") if x86 else None
        download_arm = arm.get("download") if arm else None
        download = download_x86 if x86 is not None else download_arm
        if type(download) is not int or download < 0:
            raise ValueError(f"Invalid selected download for {name}: {download!r}")
        if x86 and type(download_x86) is not int:
            raise ValueError(f"Invalid x86 download for {name}")
        if arm and type(download_arm) is not int:
            raise ValueError(f"Invalid ARM download for {name}")

        tags_x86 = x86.get("tags") if x86 else None
        tags_arm = arm.get("tags") if arm else None
        tags = ordered_union([*tags_of(x86), *tags_of(arm)])
        platforms = [p for p in PLATFORMS if by_platform[p].get(name) is not None]
        difference = (
            download_arm - download_x86
            if download_arm is not None and download_x86 is not None
            else None
        )
        records.append(
            {
                "appName": name,
                "displayName": primary.get("displayName"),
                "displayName_x86": x86.get("displayName") if x86 else None,
                "displayName_arm": arm.get("displayName") if arm else None,
                "tags": tags,
                "tags_x86": tags_x86,
                "tags_arm": tags_arm,
                "source": primary.get("source"),
                "source_x86": x86.get("source") if x86 else None,
                "source_arm": arm.get("source") if arm else None,
                "download": download,
                "download_source_platform": selected_platform,
                "download_x86": download_x86,
                "download_arm": download_arm,
                "download_arm_minus_x86": difference,
                "platforms": platforms,
                "platform_count": len(platforms),
                "appId": primary.get("appId"),
                "appId_x86": x86.get("appId") if x86 else None,
                "appId_arm": arm.get("appId") if arm else None,
                "lastVersion": primary.get("lastVersion"),
                "lastVersion_x86": x86.get("lastVersion") if x86 else None,
                "lastVersion_arm": arm.get("lastVersion") if arm else None,
                "lastVersionId": primary.get("lastVersionId"),
                "lastVersionId_x86": x86.get("lastVersionId") if x86 else None,
                "lastVersionId_arm": arm.get("lastVersionId") if arm else None,
                "icon": primary.get("icon"),
                "isBeta": primary.get("isBeta"),
                "isDocker": primary.get("isDocker"),
                "lastVersionOnlineTime": primary.get("lastVersionOnlineTime"),
                "publishTime": primary.get("publishTime"),
            }
        )
    return records


def normalized_row(record: dict[str, Any]) -> dict[str, Any]:
    row = dict(record)
    row["tags"] = json_cell(record["tags"])
    row["tags_x86"] = json_cell(record["tags_x86"])
    row["tags_arm"] = json_cell(record["tags_arm"])
    row["platforms"] = json_cell(record["platforms"])
    return row


NORMALIZED_FIELDS = [
    "appName",
    "displayName",
    "displayName_x86",
    "displayName_arm",
    "tags",
    "tags_x86",
    "tags_arm",
    "source",
    "source_x86",
    "source_arm",
    "download",
    "download_source_platform",
    "download_x86",
    "download_arm",
    "download_arm_minus_x86",
    "platforms",
    "platform_count",
    "appId",
    "appId_x86",
    "appId_arm",
    "lastVersion",
    "lastVersion_x86",
    "lastVersion_arm",
    "lastVersionId",
    "lastVersionId_x86",
    "lastVersionId_arm",
    "icon",
    "isBeta",
    "isDocker",
    "lastVersionOnlineTime",
    "publishTime",
]


def ranking_rows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(records, key=lambda r: (-r["download"], r["appName"]))
    rows = []
    for rank, record in enumerate(ordered, 1):
        rows.append(
            {
                "rank": rank,
                "appName": record["appName"],
                "displayName": record["displayName"],
                "download": record["download"],
                "download_source_platform": record["download_source_platform"],
                "download_x86": record["download_x86"],
                "download_arm": record["download_arm"],
                "download_arm_minus_x86": record["download_arm_minus_x86"],
                "platforms": json_cell(record["platforms"]),
                "source": record["source"],
                "tags": json_cell(record["tags"]),
            }
        )
    return rows


def aggregate(
    records: list[dict[str, Any]],
    by_platform: dict[str, dict[str, dict[str, Any]]],
    kind: str,
) -> list[dict[str, Any]]:
    if kind not in {"category", "source"}:
        raise ValueError(kind)
    union_count = len(records)
    selected_sum: Counter[str] = Counter()
    union_members: defaultdict[str, set[str]] = defaultdict(set)
    for record in records:
        keys = record["tags"] if kind == "category" else [record["source"]]
        for key in keys:
            key = key if key not in (None, "") else "(empty)"
            union_members[key].add(record["appName"])
            selected_sum[key] += record["download"]

    platform_members: dict[str, defaultdict[str, set[str]]] = {}
    platform_sum: dict[str, Counter[str]] = {}
    for platform in PLATFORMS:
        members: defaultdict[str, set[str]] = defaultdict(set)
        sums: Counter[str] = Counter()
        for name, app in by_platform[platform].items():
            keys = tags_of(app) if kind == "category" else [app.get("source")]
            for key in keys:
                key = key if key not in (None, "") else "(empty)"
                members[key].add(name)
                sums[key] += app["download"]
        platform_members[platform] = members
        platform_sum[platform] = sums

    rows = []
    for key in sorted(union_members, key=lambda k: (-len(union_members[k]), k)):
        count = len(union_members[key])
        rows.append(
            {
                kind: key,
                "app_count": count,
                "x86_count": len(platform_members["x86"].get(key, set())),
                "arm_count": len(platform_members["arm"].get(key, set())),
                "union_percent": round(count * 100 / union_count, 2),
                "download_sum_selected": selected_sum[key],
                "download_sum_x86": platform_sum["x86"][key],
                "download_sum_arm": platform_sum["arm"][key],
            }
        )
    return rows


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def compact_top(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "rank": row["rank"],
        "appName": row["appName"],
        "displayName": row["displayName"],
        "download": row["download"],
        "download_source_platform": row["download_source_platform"],
        "download_arm_minus_x86": row["download_arm_minus_x86"],
    }


def main() -> int:
    snapshots = {platform: load_snapshot(platform) for platform in PLATFORMS}
    validations = {platform: validate_snapshot(snapshots[platform]) for platform in PLATFORMS}
    by_platform = {
        platform: index_unique(snapshots[platform]["apps"], platform)
        for platform in PLATFORMS
    }
    records = build_records(by_platform)
    ranking = ranking_rows(records)

    normalized_path = DATA / "apps-normalized.csv"
    ranking_path = DATA / "download-ranking.csv"
    category_path = DATA / "category-summary.csv"
    source_path = DATA / "source-summary.csv"
    summary_path = DATA / "analysis-summary.json"

    normalized = [normalized_row(record) for record in records]
    write_csv(normalized_path, normalized, NORMALIZED_FIELDS)
    ranking_fields = [
        "rank",
        "appName",
        "displayName",
        "download",
        "download_source_platform",
        "download_x86",
        "download_arm",
        "download_arm_minus_x86",
        "platforms",
        "source",
        "tags",
    ]
    write_csv(ranking_path, ranking, ranking_fields)

    categories = aggregate(records, by_platform, "category")
    sources = aggregate(records, by_platform, "source")
    aggregate_fields = [
        "app_count",
        "x86_count",
        "arm_count",
        "union_percent",
        "download_sum_selected",
        "download_sum_x86",
        "download_sum_arm",
    ]
    write_csv(category_path, categories, ["category", *aggregate_fields])
    write_csv(source_path, sources, ["source", *aggregate_fields])

    common = sorted(set(by_platform["x86"]) & set(by_platform["arm"]))
    x86_only = sorted(set(by_platform["x86"]) - set(by_platform["arm"]))
    arm_only = sorted(set(by_platform["arm"]) - set(by_platform["x86"]))
    download_mismatches = []
    metadata_mismatches = []
    for record in records:
        if record["download_arm_minus_x86"] not in (None, 0):
            download_mismatches.append(
                {
                    "appName": record["appName"],
                    "download_x86": record["download_x86"],
                    "download_arm": record["download_arm"],
                    "arm_minus_x86": record["download_arm_minus_x86"],
                }
            )
        if len(record["platforms"]) == 2:
            differences = {}
            for field in ("displayName", "source", "tags", "lastVersion", "appId"):
                xv = record[f"{field}_x86"]
                av = record[f"{field}_arm"]
                if xv != av:
                    differences[field] = {"x86": xv, "arm": av}
            if differences:
                metadata_mismatches.append(
                    {"appName": record["appName"], "differences": differences}
                )

    multi_tag_rows = sum(len(record["tags"]) > 1 for record in records)
    no_tag_rows = sum(len(record["tags"]) == 0 for record in records)
    summary = {
        "schema_version": 1,
        "generated_at_utc_plus_08": datetime.now(UTC8).isoformat(),
        "scope": {
            "os_version": OS_VERSION,
            "platforms": list(PLATFORMS),
            "language": "zh-CN",
            "warning": "This is a platform x OS-version snapshot, not an all-fnOS-version catalog.",
        },
        "statistical_definitions": {
            "download": "Unmodified upstream integer field; official event and deduplication semantics are not documented here.",
            "not_install_count": "No installCount, active device, unique user, or current installation semantics are inferred.",
            "selected_download_rule": "Use download_x86 when present; otherwise use download_arm. Both values and ARM-minus-x86 are retained.",
            "ranking_rule": "Derived only: selected download DESC, then appName ASC; rank is sequential after sorting, not an official ranking.",
            "category_rule": "Union tags across both platforms; multi-tag apps count once in every corresponding category, so category counts and sums overlap.",
            "download_sums": "Arithmetic sums of app-level download fields, not unique downloads, devices, or users.",
        },
        "inputs": {},
        "validation": validations,
        "union": {
            "row_count": len(records),
            "unique_appName_count": len({record["appName"] for record in records}),
            "input_rows_total": sum(len(snapshots[p]["apps"]) for p in PLATFORMS),
            "cross_platform_rows_collapsed": sum(len(snapshots[p]["apps"]) for p in PLATFORMS) - len(records),
            "common_count": len(common),
            "x86_only_count": len(x86_only),
            "arm_only_count": len(arm_only),
            "x86_only_appNames": x86_only,
            "arm_only_appNames": arm_only,
            "multi_tag_rows": multi_tag_rows,
            "no_tag_rows": no_tag_rows,
        },
        "cross_platform_checks": {
            "download_equal_count": sum(
                by_platform["x86"][name]["download"] == by_platform["arm"][name]["download"]
                for name in common
            ),
            "download_mismatch_count": len(download_mismatches),
            "download_mismatches": download_mismatches,
            "metadata_mismatch_count": len(metadata_mismatches),
            "metadata_mismatches": metadata_mismatches,
        },
        "outputs": {
            "apps-normalized.csv": {"rows": len(normalized), "columns": len(NORMALIZED_FIELDS)},
            "download-ranking.csv": {"rows": len(ranking), "columns": len(ranking_fields)},
            "category-summary.csv": {"rows": len(categories)},
            "source-summary.csv": {"rows": len(sources)},
        },
        "top30": [compact_top(row) for row in ranking[:30]],
        "category_summary": categories,
        "source_summary": sources,
        "warnings": [
            "download is not relabeled as installation volume or active installations.",
            "The two platform responses are sequential snapshots; counters may change between their fetch times.",
            "Cross-platform download differences are preserved and flagged, never silently maxed or averaged.",
            "Category membership overlaps because tags are arrays; category percentages and download sums are not additive.",
            "The derived ranking is reproducible but is not an official fnOS ranking webpage or official statistical definition.",
        ],
    }
    for platform in PLATFORMS:
        snapshot = snapshots[platform]
        metadata = snapshot["metadata"]
        summary["inputs"][platform] = {
            "path": str(snapshot["path"].relative_to(ROOT)),
            "file_sha256": snapshot["file_sha256"],
            "response_sha256": metadata.get("response_sha256"),
            "response_bytes": metadata.get("response_bytes"),
            "started_at_utc": metadata.get("started_at_utc"),
            "completed_at_utc": metadata.get("completed_at_utc"),
            "completed_at_utc_plus_08": metadata.get("completed_at_utc_plus_08"),
            "http_status": metadata.get("http_status"),
            "upstream_code": metadata.get("upstream_code"),
            "request": {
                "method": metadata.get("request", {}).get("method"),
                "url": metadata.get("request", {}).get("url"),
                "platform": metadata.get("request", {}).get("platform"),
                "os_version": metadata.get("request", {}).get("os_version"),
                "language": metadata.get("request", {}).get("language"),
            },
        }

    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    console = {
        "validation": {
            platform: {
                "rows": validations[platform]["row_count"],
                "declared_total": validations[platform]["declared_total"],
                "unique_appName": validations[platform]["appName"]["unique_count"],
                "duplicates": validations[platform]["appName"]["duplicate_name_count"],
                "download_null": validations[platform]["download"]["null_rows"],
                "download_non_integer": len(
                    validations[platform]["download"]["non_integer_or_missing_rows"]
                ),
            }
            for platform in PLATFORMS
        },
        "union_rows": len(records),
        "common": len(common),
        "x86_only": len(x86_only),
        "arm_only": len(arm_only),
        "ranking_rows": len(ranking),
        "category_rows": len(categories),
        "source_rows": len(sources),
        "download_mismatch_count": len(download_mismatches),
        "download_mismatches": download_mismatches,
        "metadata_mismatch_count": len(metadata_mismatches),
        "top30": summary["top30"],
        "category_summary": categories,
        "source_summary": sources,
        "outputs": [str(path) for path in (normalized_path, ranking_path, category_path, source_path, summary_path)],
    }
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
