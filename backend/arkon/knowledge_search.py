"""Read-only search of the installed signed knowledge base by CVE identifier, product name or CPE (VUL-01).

Nothing here changes the base or contacts anything: it looks through the structures that were verified when the package
was installed and returns what that package says, each row with the sources it came from. An empty answer means only
"the installed package has no record", never that a product is free of vulnerabilities.
"""
from __future__ import annotations

import re

from .cpe import compile_binding
from .knowledge_catalog import normalise_product

MAX_QUERY = 128
MIN_QUERY = 2
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE)
_FIXES_PER_CVE = 12


def clean_query(query: object) -> str:
    if not isinstance(query, str):
        raise ValueError("Qidiruv matni kerak.")
    text = " ".join(query.split())
    if not MIN_QUERY <= len(text) <= MAX_QUERY or not text.isprintable():
        raise ValueError(f"Qidiruv matni {MIN_QUERY}–{MAX_QUERY} belgi bo‘lishi kerak.")
    return text


def _entry(rows, identifier):
    return rows.setdefault(identifier, {"id": identifier, "sources": set(), "products": set(), "fixes": [], "advisories": set()})


def _score_view(scores, cve):
    if scores is None:
        return None
    view = scores.lookup(cve)
    if not view:
        return None
    return {key: view[key] for key in ("cvss", "kev", "epss") if key in view}


def _fix(rule, provider):
    row = {"provider": provider, "release": rule.release, "package": rule.package, "fixedVersion": rule.fixed_version}
    if rule.advisory:
        row["vendorAdvisory"] = rule.advisory
    return row


def _collect(current, wants):
    """Walk every record family once; ``wants(identifier, *names)`` decides whether a record belongs to the query."""
    rows: dict[str, dict] = {}
    for (kind, product, _version), records in current["index"].items():
        for record in records:
            if wants(record["id"], product):
                item = _entry(rows, record["id"])
                item["sources"].add("Qo‘lda tayyorlangan yozuv" if kind else "Oflayn yozuv")
                item["products"].add(record["product"])
    for (kind, product), pairs in current["ranges"].items():
        for record, _rule in pairs:
            if wants(record["id"], product):
                item = _entry(rows, record["id"])
                item["sources"].add("Qo‘lda tayyorlangan yozuv")
                item["products"].add(record["product"])
    published = current["published"]
    if published is None:
        return rows
    for key, entries in published.nvd.items():
        label = f"{key[1]}:{key[2]}"
        for identifier, _config in entries:
            if wants(identifier, label, f"cpe:2.3:{key[0]}:{key[1]}:{key[2]}"):
                item = _entry(rows, identifier)
                item["sources"].add("NVD")
                item["products"].add(label)
    for name, records in published.msrc.items():
        for record in records:
            if wants(record["id"], name):
                item = _entry(rows, record["id"])
                item["sources"].add("MSRC")
                item["products"].add(name)
    for (release, package), rules in published.debian.items():
        for rule in rules:
            if wants(rule.id, package):
                item = _entry(rows, rule.id)
                item["sources"].add("Debian")
                item["products"].add(package)
                item["fixes"].append(_fix(rule, "Debian"))
    for (_kind, release, package), rules in published.distribution.items():
        for rule in rules:
            if wants(rule.id, package):
                item = _entry(rows, rule.id)
                item["sources"].add(rule.provider)
                item["products"].add(package)
                item["fixes"].append(_fix(rule, rule.provider))
    return rows


def _bindings(published, wants_product):
    rows = []
    if published is None:
        return rows
    for (kind, product), bindings in sorted(published.bindings.items()):
        if not wants_product(product):
            continue
        for binding in bindings:
            row = {"product": product, "evidenceKind": kind}
            if binding.cpe is not None:
                row["cpe"] = "cpe:2.3:" + ":".join(binding.cpe.fields)
            if binding.msrc_product:
                row["msrcProduct"] = binding.msrc_product
            if binding.architecture:
                row["architecture"] = binding.architecture
            if binding.version_prefix:
                row["versionPrefix"] = binding.version_prefix
            rows.append(row)
    return rows[:20]


def parse_query(query: object) -> tuple[str, str, object]:
    """(text, kind, detail) of a search: ``kind`` is cve, cpe or product. Raises ValueError for a query that cannot be searched.

    The same check runs whether or not a package is installed, so an invalid query is refused the same way in both cases.
    """
    text = clean_query(query)
    if _CVE.fullmatch(text):
        return text, "cve", text.upper()
    if text.casefold().startswith("cpe:2.3:"):
        try:
            parsed = compile_binding(text)
        except ValueError as exc:
            raise ValueError("CPE 2.3 nomi yaroqsiz: " + str(exc)) from exc
        if parsed.product_key is None:
            raise ValueError("CPE qidiruvi uchun aniq tur, ishlab chiqaruvchi va mahsulot kerak (andoza belgilarsiz).")
        return text, "cpe", parsed.product_key
    return text, "product", normalise_product(text)


def search(current, query: str, limit: int = DEFAULT_LIMIT) -> dict:
    """Search ``current`` (a verified package structure) for ``query``; returns at most ``limit`` CVE rows."""
    text, kind, detail = parse_query(query)
    limit = max(1, min(int(limit), MAX_LIMIT))
    published = current["published"]
    bindings = []
    if kind == "cve":
        wanted = detail
        rows = _collect(current, lambda identifier, *_names: identifier == wanted)
    elif kind == "cpe":
        key = detail
        label = f"{key[1]}:{key[2]}"
        rows = _collect(current, lambda _identifier, *names: names[0] == label if len(names) else False)
        bindings = [row for row in _bindings(published, lambda _product: True) if row.get("cpe", "").casefold().startswith(f"cpe:2.3:{key[0]}:{key[1]}:{key[2]}:")]
    else:
        wanted = detail
        rows = _collect(current, lambda _identifier, *names: any(wanted in normalise_product(name) for name in names))
        bindings = _bindings(published, lambda product: wanted in product)
    scores = current.get("scores")
    ordered = sorted(rows)
    result_rows = []
    for identifier in ordered[:limit]:
        item = rows[identifier]
        row = {"id": identifier, "sources": sorted(item["sources"]), "products": sorted(item["products"])[:10]}
        if item["fixes"]:
            unique = {tuple(sorted(fix.items())): fix for fix in item["fixes"]}
            row["fixes"] = sorted(unique.values(), key=lambda fix: (fix["release"], fix["package"], fix["fixedVersion"]))[:_FIXES_PER_CVE]
        view = _score_view(scores, identifier)
        if view is not None:
            row["scores"] = view
        result_rows.append(row)
    return {"query": text, "kind": kind, "total": len(ordered), "returned": len(result_rows), "truncated": len(ordered) > limit,
            "matches": result_rows, "bindings": bindings,
            "note": "Natija faqat o‘rnatilgan imzolangan paketdagi yozuvlarni ko‘rsatadi. Yozuv yo‘qligi zaiflik yo‘qligini bildirmaydi."}
