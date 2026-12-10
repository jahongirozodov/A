"""Normalise locally saved CISA KEV, FIRST EPSS and NVD CVSS source files for the update builder (VUL-04, 05, 06).

Every function works on bytes or parsed JSON that the issuer already saved from the official source; nothing here
opens a network connection. A damaged, truncated, inconsistent or duplicated source is refused as a whole,
because a half-read score list would look complete. Official sources (retrieved by the issuer, not by this code):

* CISA KEV catalogue JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  (U.S. Government work; CISA states it is free to use, subject to its site policies).
* FIRST EPSS daily scores CSV: https://epss.cyentia.com/epss_scores-current.csv.gz (usage is free with attribution to FIRST).
* NVD CVE API 2.0 responses: https://services.nvd.nist.gov/rest/json/cves/2.0 (public NVD data, not endorsed by NIST).

Licence and redistribution approval is the issuer's decision and is written into the signed manifest sources.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import gzip
import io
import json
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_ROOT / "backend")]
from arkon.cvss import validate_metric  # noqa: E402
from arkon.knowledge import decode_knowledge_json  # noqa: E402
from arkon.knowledge_scores import ScoreCatalogue, instant  # noqa: E402

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_EPSS_HEADER = re.compile(r"#\s*model_version:(v?[0-9]{4}\.[0-9]{2}\.[0-9]{2}),\s*score_date:([0-9T:.\-+Z]+)")
_NUMBER = re.compile(r"[01](?:\.[0-9]{1,10})?")
MAX_INPUT = 256 * 1024 * 1024


def _source(name, url, retrieved_at):
    moment = instant(retrieved_at, "Olingan vaqt") if retrieved_at else datetime.now(timezone.utc)
    return {"name": name, "url": url, "retrievedAt": moment.isoformat(timespec="seconds").replace("+00:00", "Z")}


def read_maybe_gzip(data: bytes, limit: int = MAX_INPUT) -> bytes:
    """Return the bytes, decompressing gzip input with a hard size limit (a decompression bomb is refused)."""
    if not isinstance(data, bytes) or not data:
        raise ValueError("Manba fayli bo‘sh.")
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Manba fayli hajm chegarasidan katta.")
    return data


def normalise_kev(data: bytes, *, retrieved_at=None, url=KEV_URL) -> dict:
    """CISA KEV catalogue JSON -> the package's kev.json document."""
    try:
        raw = decode_knowledge_json(read_maybe_gzip(data))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("KEV fayli yaroqli JSON emas.") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), list):
        raise ValueError("KEV fayli vulnerabilities ro‘yxatini o‘z ichiga olishi kerak.")
    if "count" in raw and raw["count"] != len(raw["vulnerabilities"]):
        raise ValueError("KEV fayli kesilgan: count va yozuvlar soni mos emas.")
    if not isinstance(raw.get("catalogVersion"), str) or not isinstance(raw.get("dateReleased"), str):
        raise ValueError("KEV fayli catalogVersion va dateReleased maydonlarini o‘z ichiga olishi kerak.")
    records = []
    for row in raw["vulnerabilities"]:
        if not isinstance(row, dict):
            raise ValueError("KEV yozuvi obyekt bo‘lishi kerak.")
        item = {key: row.get(key) for key in ("cveID", "dateAdded", "dueDate", "knownRansomwareCampaignUse")}
        for optional in ("vendorProject", "product", "vulnerabilityName"):
            value = row.get(optional)
            if isinstance(value, str) and value.strip() and value.isprintable():
                item[optional] = value.strip()[:256]
        records.append(item)
    records.sort(key=lambda item: item["cveID"] if isinstance(item["cveID"], str) else "")
    document = {"schema": "1.0", "source": _source("CISA KEV", url, retrieved_at), "catalogVersion": raw["catalogVersion"],
                "dateReleased": raw["dateReleased"], "records": records}
    ScoreCatalogue().add_kev(document)  # the runtime's own validation, so a file that would be refused later is refused now
    return document


def normalise_epss(data: bytes, *, retrieved_at=None, url=EPSS_URL, only=None) -> dict:
    """FIRST EPSS CSV (optionally gzip) -> the package's epss.json document; ``only`` restricts it to a set of CVE ids."""
    try:
        text = read_maybe_gzip(data).decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("EPSS fayli UTF-8 emas.") from exc
    lines = text.splitlines()
    header = _EPSS_HEADER.fullmatch(lines[0].strip()) if lines else None
    if header is None:
        raise ValueError("EPSS fayli birinchi qatorida model_version va score_date bo‘lishi kerak.")
    if len(lines) < 3 or lines[1].strip() != "cve,epss,percentile":
        raise ValueError("EPSS fayli sarlavhasi cve,epss,percentile bo‘lishi kerak.")
    model_date = header.group(2)
    model_date = re.sub(r"([+-][0-9]{2})([0-9]{2})$", r"\1:\2", model_date)
    wanted = set(only) if only is not None else None
    scores, seen = [], set()
    for number, row in enumerate(csv.reader(lines[2:]), 3):
        if len(row) != 3 or _CVE.fullmatch(row[0]) is None or not _NUMBER.fullmatch(row[1]) or not _NUMBER.fullmatch(row[2]):
            raise ValueError(f"EPSS fayli {number}-qatori yaroqsiz yoki kesilgan.")
        if row[0] in seen:
            raise ValueError("EPSS faylida CVE takrorlangan.")
        seen.add(row[0])
        if wanted is None or row[0] in wanted:
            scores.append([row[0], float(row[1]), float(row[2])])
    scores.sort(key=lambda row: row[0])
    document = {"schema": "1.0", "source": _source("FIRST EPSS", url, retrieved_at), "modelVersion": header.group(1),
                "modelDate": model_date, "scores": scores}
    ScoreCatalogue().add_epss(document)
    return document


def normalise_nvd_cvss(documents, *, retrieved_at=None, url=NVD_URL) -> tuple[dict, dict]:
    """Saved NVD CVE API 2.0 responses -> (cvss.json document, report).

    Only CVSS 3.1 and 4.0 entries are read. An entry whose vector is invalid or whose 3.1 score contradicts its own
    vector is left out and counted; it is never corrected. CVEs without any usable entry get no record (unknown).
    Each response must be complete: a page that is neither a full page nor the last page of its query is refused.
    """
    collected: dict[str, list[dict]] = {}
    report = {"documents": 0, "cves": 0, "metrics": 0, "skippedVersion": 0, "skippedInvalid": [], "rejectedCves": 0}
    documents = list(documents)
    if not documents:
        raise ValueError("NVD javob fayli berilmagan.")
    for raw in documents:
        if (not isinstance(raw, dict) or raw.get("format") != "NVD_CVE" or raw.get("version") != "2.0"
                or not isinstance(raw.get("vulnerabilities"), list)):
            raise ValueError("NVD CVE API 2.0 javobi kutilgan edi.")
        total, rows, start, per_page = raw.get("totalResults"), raw["vulnerabilities"], raw.get("startIndex"), raw.get("resultsPerPage")
        if type(total) is not int or type(start) is not int or type(per_page) is not int or total < 0 or start < 0:
            raise ValueError("NVD javobida totalResults, startIndex va resultsPerPage butun sonlar bo‘lishi kerak.")
        if start + len(rows) != total and len(rows) != per_page:
            # A page that is neither a full page nor the last one was cut off.
            raise ValueError("NVD javobi kesilgan: yozuvlar soni totalResults yoki resultsPerPage bilan mos emas.")
        report["documents"] += 1
        for row in rows:
            cve = row.get("cve") if isinstance(row, dict) else None
            if not isinstance(cve, dict) or not isinstance(cve.get("id"), str) or _CVE.fullmatch(cve["id"]) is None:
                raise ValueError("NVD CVE yozuvi yaroqsiz.")
            report["cves"] += 1
            if str(cve.get("vulnStatus", "")).casefold() in {"reject", "rejected"}:
                report["rejectedCves"] += 1
                continue
            metrics = cve.get("metrics", {})
            if not isinstance(metrics, dict):
                raise ValueError("NVD metrics maydoni yaroqsiz.")
            for key, entries in metrics.items():
                if key not in ("cvssMetricV31", "cvssMetricV40"):
                    report["skippedVersion"] += len(entries) if isinstance(entries, list) else 1
                    continue
                if not isinstance(entries, list):
                    raise ValueError("NVD CVSS metrikalari ro‘yxat bo‘lishi kerak.")
                for entry in entries:
                    if not isinstance(entry, dict):
                        raise ValueError("NVD CVSS yozuvi obyekt bo‘lishi kerak.")
                    data = entry.get("cvssData")
                    data = data if isinstance(data, dict) else {}
                    try:
                        metric = validate_metric({"version": data.get("version"), "vector": data.get("vectorString"),
                                                  "baseScore": data.get("baseScore"), "source": entry.get("source"),
                                                  "type": entry.get("type")})
                        if metric["scoreMatchesVector"] is False:
                            raise ValueError("Ball vektorga mos emas.")
                    except ValueError as exc:
                        if len(report["skippedInvalid"]) < 50:
                            report["skippedInvalid"].append({"id": cve["id"], "reason": str(exc)})
                        continue
                    known = collected.setdefault(cve["id"], [])
                    item = {key: metric[key] for key in ("version", "vector", "baseScore", "source", "type")}
                    if item in known:
                        continue
                    if any(other["version"] == item["version"] and other["source"] == item["source"] and other["type"] == item["type"]
                           for other in known):
                        raise ValueError("NVD bir CVE uchun bir manbadan turlicha CVSS bergan.")
                    known.append(item)
                    report["metrics"] += 1
    records = [{"id": cve, "metrics": metrics} for cve, metrics in sorted(collected.items())]
    document = {"schema": "1.0", "source": _source("NVD", url, retrieved_at), "records": records}
    ScoreCatalogue().add_cvss(document)
    return document, report
