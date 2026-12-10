#!/usr/bin/env python3
"""TZ 22 (final package): what the catalogue says is not done, computed from ``docs/check-catalog.json`` and never typed by hand.

``docs/REMAINING_GAPS.md`` keeps its explanations by hand and its numbers and code lists between generated markers
(``<!-- generated:NAME -->`` ... ``<!-- /generated:NAME -->``). This script writes those blocks, and a test compares the document with its output, so a
count in the document cannot drift from the catalogue.

    python scripts/remaining_gaps.py            print the counts block
    python scripts/remaining_gaps.py --write    rewrite the generated blocks of the document
    python scripts/remaining_gaps.py --check    exit 1 when the document differs from the catalogue

The catalogue is the only input. Every code that is not ``implemented`` must belong to exactly one group below; an unplaced code stops the script, so a
new gap cannot be left out of the document. ``implemented`` is a statement about code and automated tests; ``validated`` (real acceptance) is false for every
code and is reported as such.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs" / "check-catalog.json"
DOCUMENT = ROOT / "docs" / "REMAINING_GAPS.md"

STATUSES = ("implemented", "partial", "not_implemented", "lab_evidence_only", "not_validated")
STATUS_LABELS = {"implemented": "kod va avtomatik sinov bor (`implemented`)", "partial": "qisman (`partial`)", "not_implemented": "qurilmagan (`not_implemented`)",
                 "lab_evidence_only": "faqat laboratoriya dalili (`lab_evidence_only`)", "not_validated": "tasdiqlanmagan (`not_validated`)"}

# (key, id prefixes, exact ids). An exact id wins over a prefix, so an item with its own reason can leave its family.
GROUPS = (
    ("windows", ("WIN",), ("CON-02", "CON-03", "CON-04", "CON-06", "CON-07")),
    ("ad", ("AD",), ()),
    ("linux", ("LNX",), ()),
    ("network", ("NET",), ()),
    ("printer-iot", ("PRN", "IOT"), ()),
    ("camera", ("CAM",), ()),
    ("web", ("WEB",), ()),
    ("inventory", ("LAN",), ()),
    ("knowledge", ("VUL", "RISK"), ()),
    ("russian", (), ("REP-10", "VUL-15")),
    ("product", ("SET", "REP"), ()),
    ("release", ("SEC",), ()),
    ("review", (), ("SEC-19", "SEC-20")),
    ("deferred", (), ("CON-12",)),
    ("qa", ("QA",), ()),
)
GROUP_KEYS = tuple(key for key, _prefixes, _ids in GROUPS)


def load(path: Path = CATALOG) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def prefix_of(identifier: str) -> str:
    return identifier.split("-", 1)[0]


def group_of(identifier: str) -> str:
    """The one group a code belongs to; ``ValueError`` when no group takes it."""
    for key, _prefixes, ids in GROUPS:
        if identifier in ids:
            return key
    for key, prefixes, _ids in GROUPS:
        if prefix_of(identifier) in prefixes:
            return key
    raise ValueError(f"{identifier} belongs to no group of scripts/remaining_gaps.py")


def counts(catalog: dict) -> dict:
    items = catalog["items"]
    by_status = Counter(item["implementation"] for item in items)
    by_prefix: dict[str, Counter] = {}
    for item in items:
        by_prefix.setdefault(prefix_of(item["id"]), Counter())[item["implementation"]] += 1
    return {"total": len(items), "byStatus": by_status, "byPrefix": by_prefix, "validated": sum(1 for item in items if item.get("validated") is True),
            "accepted": catalog.get("fullSpecificationAccepted"), "version": catalog.get("applicationVersion")}


def not_done(catalog: dict) -> dict[str, list[dict]]:
    """Every code that is not ``implemented``, by group, in catalogue order."""
    result: dict[str, list[dict]] = {key: [] for key in GROUP_KEYS}
    for item in catalog["items"]:
        if item["implementation"] != "implemented":
            result[group_of(item["id"])].append(item)
    return result


def cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def counts_block(catalog: dict) -> str:
    data = counts(catalog)
    lines = [f"Katalog: **{data['total']}** talab kodi, dastur versiyasi {data['version']}. "
             f"To‘liq TZ qabul qilingan: **{'ha' if data['accepted'] else 'yo‘q'}** (`fullSpecificationAccepted`). "
             f"Real qabul dalili bilan tasdiqlangan (`validated`): **{data['validated']}** ta kod.", "",
             "| Holat | Kodlar soni |", "|---|---|"]
    for status in STATUSES:
        lines.append(f"| {STATUS_LABELS[status]} | {data['byStatus'].get(status, 0)} |")
    lines += [f"| **Jami** | **{data['total']}** |", "", "| Yo‘nalish | Jami | `implemented` | `partial` | `not_implemented` | `lab_evidence_only` | `not_validated` |", "|---|---|---|---|---|---|---|"]
    for prefix, row in data["byPrefix"].items():
        lines.append(f"| {prefix} | {sum(row.values())} | " + " | ".join(str(row.get(status, 0)) for status in STATUSES) + " |")
    return "\n".join(lines)


def group_block(catalog: dict, key: str) -> str:
    items = not_done(catalog)[key]
    if not items:
        return "Bu guruhda tugallanmagan kod yo‘q."
    lines = [f"Tugallanmagan kodlar: **{len(items)}**.", "", "| Kod | Holat | Sarlavha |", "|---|---|---|"]
    lines += [f"| {item['id']} | `{item['implementation']}` | {cell(item['title'])} |" for item in items]
    return "\n".join(lines)


def blocks(catalog: dict) -> dict[str, str]:
    result = {"counts": counts_block(catalog)}
    for key in GROUP_KEYS:
        result[f"group:{key}"] = group_block(catalog, key)
    return result


def marker(name: str) -> re.Pattern:
    return re.compile(rf"(<!-- generated:{re.escape(name)} -->\n)(.*?)(\n<!-- /generated:{re.escape(name)} -->)", re.S)


def render_document(text: str, catalog: dict) -> str:
    """The document with every generated block replaced by what the catalogue says now; ``ValueError`` when a block is missing."""
    for name, body in blocks(catalog).items():
        pattern = marker(name)
        if not pattern.search(text):
            raise ValueError(f"docs/REMAINING_GAPS.md has no generated block «{name}»")
        text = pattern.sub(lambda found, body=body: found.group(1) + body + found.group(3), text, count=1)
    return text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite the generated blocks of docs/REMAINING_GAPS.md")
    parser.add_argument("--check", action="store_true", help="exit 1 when the document differs from the catalogue")
    options = parser.parse_args(argv)
    catalog = load()
    if not (options.write or options.check):
        print(counts_block(catalog))
        return 0
    current = DOCUMENT.read_text(encoding="utf-8") if DOCUMENT.exists() else ""
    try:
        wanted = render_document(current, catalog)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    if options.check:
        if wanted != current:
            print("docs/REMAINING_GAPS.md is out of date: run scripts/remaining_gaps.py --write", file=sys.stderr)
            return 1
        print("docs/REMAINING_GAPS.md is current")
        return 0
    if wanted != current:
        DOCUMENT.write_text(wanted, encoding="utf-8", newline="\n")
        print("docs/REMAINING_GAPS.md written")
    else:
        print("docs/REMAINING_GAPS.md is current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
