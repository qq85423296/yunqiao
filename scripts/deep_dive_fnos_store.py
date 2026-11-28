#!/usr/bin/env python3
"""Create deeper, reproducible fnOS catalog rankings and competitor tables.

Reads the normalized snapshot and the small read-only detail set. No network.
Percentiles use statistics.quantiles(method="inclusive"). Category tags overlap;
source groups do not. download remains the unmodified upstream counter and is
never interpreted as unique users, current installations, or revenue.
"""

from __future__ import annotations

import csv
import html
import json
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DETAILS = DATA / "details"
COMPETITOR_APPS = [
    "trim.photos",
    "lite.gallery",
    "niupic",
    "immich-native",
    "imageadmin",
    "oldmemories",
    "pichub",
    "photomark",
    "familyhub",
    "nas-cos-sync",
    "iCloudPhotosDownloader",
    "NexPlay",
    "com.bitxeno.atvloadly",
]
TV_PATTERN = re.compile(r"(?:\bTV\b|电视|遥控器|Apple\s*TV|Android\s*TV)", re.IGNORECASE)
HTML_BREAK = re.compile(r"<\s*(?:br|/p|/li|/ul|/div)[^>]*>", re.IGNORECASE)
HTML_TAG = re.compile(r"<[^>]+>")


def read_csv(name: str) -> list[dict[str, str]]:
    with (DATA / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(name: str, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with (DATA / name).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = HTML_BREAK.sub("；", str(value))
    return html.unescape(HTML_TAG.sub("", text)).strip()


def percentile(values: list[int], p: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    if p == 0.5:
        return float(statistics.median(ordered))
    if p == 0.25:
        return float(statistics.quantiles(ordered, n=4, method="inclusive")[0])
    if p == 0.75:
        return float(statistics.quantiles(ordered, n=4, method="inclusive")[2])
    if p == 0.9:
        return float(statistics.quantiles(ordered, n=10, method="inclusive")[8])
    raise ValueError(p)


def number(value: float) -> int | float:
    return int(value) if value.is_integer() else round(value, 2)


def main() -> None:
    normalized = read_csv("apps-normalized.csv")
    overall_rank = {row["appName"]: int(row["rank"]) for row in read_csv("download-ranking.csv")}
    records: list[dict[str, Any]] = []
    for row in normalized:
        record: dict[str, Any] = dict(row)
        record["download"] = int(row["download"])
        record["tags"] = json.loads(row["tags"])
        record["platforms"] = json.loads(row["platforms"])
        record["overall_rank"] = overall_rank[row["appName"]]
        records.append(record)
    if len(records) != 514 or len({row["appName"] for row in records}) != 514:
        raise ValueError("Expected exactly 514 unique normalized apps")
    if set(overall_rank) != {row["appName"] for row in records}:
        raise ValueError("Ranking and normalized appName sets differ")

    thirdparty = sorted(
        (row for row in records if row["source"] == "thirdparty"),
        key=lambda row: (-row["download"], row["appName"]),
    )
    thirdparty_rows = []
    for rank, row in enumerate(thirdparty, 1):
        thirdparty_rows.append({
            "thirdparty_rank": rank,
            "overall_rank": row["overall_rank"],
            "appName": row["appName"],
            "displayName": row["displayName"],
            "download": row["download"],
            "tags": json.dumps(row["tags"], ensure_ascii=False, separators=(",", ":")),
            "platforms": json.dumps(row["platforms"], ensure_ascii=False, separators=(",", ":")),
        })
    write_csv(
        "thirdparty-ranking.csv",
        thirdparty_rows,
        ["thirdparty_rank", "overall_rank", "appName", "displayName", "download", "tags", "platforms"],
    )

    groups: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in records:
        for tag in row["tags"]:
            groups[tag].append(row)
    category_rows = []
    for tag, rows in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        values = [row["download"] for row in rows]
        third = [row for row in rows if row["source"] == "thirdparty"]
        top = max(rows, key=lambda row: (row["download"], row["appName"]))
        third_top = max(third, key=lambda row: (row["download"], row["appName"])) if third else None
        category_rows.append({
            "category": tag,
            "app_count": len(rows),
            "thirdparty_count": len(third),
            "download_median": number(percentile(values, 0.5)),
            "download_p25": number(percentile(values, 0.25)),
            "download_p75": number(percentile(values, 0.75)),
            "download_p90": number(percentile(values, 0.9)),
            "download_sum_nonexclusive": sum(values),
            "top_appName": top["appName"],
            "top_displayName": top["displayName"],
            "top_download": top["download"],
            "thirdparty_top_appName": third_top["appName"] if third_top else "",
            "thirdparty_top_displayName": third_top["displayName"] if third_top else "",
            "thirdparty_top_download": third_top["download"] if third_top else "",
        })
    category_fields = [
        "category", "app_count", "thirdparty_count", "download_median", "download_p25",
        "download_p75", "download_p90", "download_sum_nonexclusive", "top_appName",
        "top_displayName", "top_download", "thirdparty_top_appName",
        "thirdparty_top_displayName", "thirdparty_top_download",
    ]
    write_csv("category-deep-dive.csv", category_rows, category_fields)

    by_name = {row["appName"]: row for row in records}
    competitor_rows = []
    for app_name in COMPETITOR_APPS:
        path = DETAILS / f"{app_name}.json"
        if not path.exists():
            raise FileNotFoundError(f"Missing competitor detail: {path}")
        wrapper = json.loads(path.read_text(encoding="utf-8"))
        if wrapper["metadata"]["http_status"] != 200 or wrapper["response"]["code"] != 0:
            raise ValueError(f"Unsuccessful detail response: {app_name}")
        detail = wrapper["response"]["data"]
        if detail["appName"] != app_name:
            raise ValueError(f"Detail appName mismatch: {app_name}")
        base = by_name[app_name]
        desc = clean_text(detail.get("desc"))
        changelog = clean_text(detail.get("changeLog"))
        combined = f"{desc}；{changelog}"
        tv_mentions = sorted({match.group(0) for match in TV_PATTERN.finditer(combined)})
        competitor_rows.append({
            "appName": app_name,
            "displayName": detail.get("displayName"),
            "overall_rank": base["overall_rank"],
            "snapshot_download": base["download"],
            "detail_download": detail.get("download"),
            "source": base["source"],
            "tags": json.dumps(base["tags"], ensure_ascii=False, separators=(",", ":")),
            "platforms": json.dumps(base["platforms"], ensure_ascii=False, separators=(",", ":")),
            "lastVersion": detail.get("lastVersion"),
            "maintainer": detail.get("maintainer"),
            "tv_detail_evidence": "explicitly_mentioned" if tv_mentions else "not_stated_in_detail",
            "tv_mentions": "|".join(tv_mentions),
            "description": desc,
            "changeLog": changelog,
            "detail_fetched_at_utc_plus_08": wrapper["metadata"]["completed_at_utc_plus_08"],
        })
    competitor_fields = [
        "appName", "displayName", "overall_rank", "snapshot_download", "detail_download",
        "source", "tags", "platforms", "lastVersion", "maintainer", "tv_detail_evidence",
        "tv_mentions", "description", "changeLog", "detail_fetched_at_utc_plus_08",
    ]
    write_csv("photo-tv-competitors.csv", competitor_rows, competitor_fields)

    downloads = [row["download"] for row in records]
    total = sum(downloads)
    source_summary = {}
    for source in sorted({row["source"] for row in records}):
        rows = [row for row in records if row["source"] == source]
        values = [row["download"] for row in rows]
        source_summary[source] = {
            "app_count": len(rows),
            "download_sum": sum(values),
            "download_median": number(percentile(values, 0.5)),
            "app_count_percent": round(len(rows) * 100 / len(records), 2),
            "download_sum_percent": round(sum(values) * 100 / total, 2),
        }
    summary = {
        "scope": {
            "os_version": "1.2.1102",
            "platforms": ["x86", "arm"],
            "appName_union_count": len(records),
            "warning": "Current platform x OS-version snapshot, not all historical fnOS versions.",
        },
        "definitions": {
            "download": "Raw upstream counter; not unique users, current installations, active devices, or revenue.",
            "selected_download_rule": "x86 value when present, ARM value for ARM-only apps; never sum platforms.",
            "category_rule": "Nonexclusive tags; category counts and sums overlap and must not be added to a whole.",
            "percentile_rule": "Median via statistics.median; quartiles/deciles via statistics.quantiles(method=inclusive).",
            "competitor_tv_rule": "Only searches detail description/changelog for TV terms. not_stated_in_detail is not proof of absence.",
        },
        "overall": {
            "download_sum": total,
            "download_median": number(percentile(downloads, 0.5)),
            "top10_download_sum": sum(sorted(downloads, reverse=True)[:10]),
            "top10_download_sum_percent": round(sum(sorted(downloads, reverse=True)[:10]) * 100 / total, 2),
            "source_summary": source_summary,
        },
        "category_summary": category_rows,
        "outputs": {
            "thirdparty-ranking.csv": len(thirdparty_rows),
            "category-deep-dive.csv": len(category_rows),
            "photo-tv-competitors.csv": len(competitor_rows),
        },
    }
    (DATA / "deep-dive-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"overall": summary["overall"], "outputs": summary["outputs"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
