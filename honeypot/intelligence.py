"""Enrich observed public source addresses using local feed snapshots."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
import gzip
from functools import lru_cache
from ipaddress import IPv6Address, ip_address
import json
from pathlib import Path
import re
from uuid import UUID, uuid4, uuid5
import zlib


def _public_ip(value: str) -> str | None:
    try:
        addr = ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, IPv6Address):
        if addr.scope_id or addr.is_site_local:
            return None
        addr = addr.ipv4_mapped or addr
    if addr.is_global and not addr.is_multicast and not addr.is_reserved:
        return str(addr)
    return None


@lru_cache(maxsize=4)
def _lookup_ranges(path: Path, addresses: tuple[str, ...], file_version: tuple[int, int]) -> dict:
    # Only keep matches for the current view, even for a full Internet routing table.
    by_family = {4: [], 6: []}
    for value in addresses:
        addr = ip_address(value)
        by_family[addr.version].append(int(addr))
    for values in by_family.values():
        values.sort()
    matches = {}
    with gzip.open(path, "rt", encoding="utf-8") as feed:
        for line in feed:
            start, end, asn, country, _ = line.rstrip("\n").split("\t", 4)
            first, last = ip_address(start), ip_address(end)
            if first.version != last.version or int(first) > int(last):
                raise ValueError("invalid IP range")
            values = by_family[first.version]
            for number in values[bisect_left(values, int(first)):bisect_right(values, int(last))]:
                address = str(type(first)(number))
                matches[address] = (
                    country if re.fullmatch("[A-Z]{2}", country) else None,
                    int(asn) if 0 < int(asn) <= 4294967295 else None,
                )
    return matches


def enrich_sources(logs: Iterable[dict], directory: Path, now: datetime) -> tuple[list, list]:
    sources = {}
    invalid_times = 0
    for log in logs:
        address = _public_ip(log["client_ip"])
        if not address:
            continue
        try:
            timestamp = datetime.fromisoformat(log["timestamp"])
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            timestamp = timestamp.astimezone(timezone.utc)
        except (ValueError, TypeError, OverflowError):
            invalid_times += 1
            continue
        row = sources.setdefault(address, dict(ip=address, first=timestamp, last=timestamp,
                                               count=0, suspicious=0, country=None, asn=None,
                                               listed=None))
        row["first"] = min(row["first"], timestamp)
        row["last"] = max(row["last"], timestamp)
        row["count"] += 1
        # An AI-only verdict is unconfirmed, so it is not shared as suspicious.
        row["suspicious"] += int(log["is_suspicious"] and log.get("labels") != "ai_suspicious")
    warnings = []
    if invalid_times:
        warnings.append(f"已略過 {invalid_times} 筆時間戳無效的公開 IP 紀錄。")
    if not sources:
        return [], warnings
    try:
        path = directory / "ip2asn-combined.tsv.gz"
        stat = path.stat()
        matches = _lookup_ranges(path, tuple(sorted(sources)), (stat.st_mtime_ns, stat.st_size))
        for address, (country, asn) in matches.items():
            sources[address].update(country=country, asn=asn)
    except (OSError, ValueError, EOFError, zlib.error):
        warnings.append("無法讀取 IPtoASN 資料檔，國家與 ASN 顯示為未知。")
    try:
        path = directory / "ipblocklist.txt"
        stat = path.stat()
        downloaded = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
        if not stat.st_size or not timedelta(0) <= now - downloaded < timedelta(hours=24):
            raise ValueError("stale feed")
        listed = set()
        with path.open(encoding="utf-8-sig") as feed:
            for line in feed:
                value = line.partition("#")[0].strip()
                if value:
                    listed.add(str(ip_address(value)))
        for address, row in sources.items():
            row["listed"] = address in listed
            if row["listed"]:
                row["expires"] = downloaded + timedelta(hours=24)
    except (OSError, ValueError):
        warnings.append("Feodo Tracker 名單無法讀取或下載時間超過 24 小時，惡意標記顯示為未知。")
    return list(sources.values()), warnings


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def export_intelligence(rows: list, now: datetime) -> tuple[str, str]:
    """Export listed IPs to the blocklist and shareable observations to STIX 2.1."""
    objects = []
    blocklist = []
    created = _utc(now)
    namespace = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
    for row in rows:
        listed = row["listed"] and now < row["expires"]
        if not (row["suspicious"] or listed):
            continue
        address = row["ip"]
        kind = f"ipv{ip_address(address).version}-addr"
        canonical = json.dumps({"value": address}, separators=(",", ":"))
        observable = dict(type=kind, spec_version="2.1", id=f"{kind}--{uuid5(namespace, canonical)}",
                          value=address)
        observation = dict(
            type="observed-data", spec_version="2.1", id=f"observed-data--{uuid4()}",
            created=created, modified=created, first_observed=_utc(row["first"]),
            last_observed=_utc(row["last"]), number_observed=row["count"],
            object_refs=[observable["id"]],
        )
        if row["country"]:
            observation["x_country_code"] = row["country"]
        if row["asn"]:
            observation["x_asn"] = row["asn"]
        objects.extend([observable, observation])
        if listed:
            blocklist.append(address)
            objects.append(dict(
                type="indicator", spec_version="2.1", id=f"indicator--{uuid4()}",
                created=created, modified=created, valid_from=created, valid_until=_utc(row["expires"]),
                name=f"Feodo Tracker: {address}", indicator_types=["malicious-activity"],
                pattern_type="stix", pattern=f"[{kind}:value = '{address}']",
                external_references=[{"source_name": "Feodo Tracker",
                                      "url": "https://feodotracker.abuse.ch/blocklist/"}],
            ))
    bundle = dict(type="bundle", id=f"bundle--{uuid4()}", objects=objects)
    return "".join(ip + "\n" for ip in sorted(blocklist)), json.dumps(bundle, indent=2)
