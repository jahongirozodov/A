"""Builders for signed 1.6 knowledge packages used by the scoring, delta and Nuclei tests.

Everything here is synthetic test data: ids in the CVE-2026-99xxx range, ``example.invalid`` source addresses and
a signing key that is generated per test and never leaves the test process.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon import __version__
from arkon.knowledge import build_archive
from arkon.storage import canonical

V31_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"      # 9.8 by the FIRST formula
V31_MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"        # 5.4
V40_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def public_bytes(signer: Ed25519PrivateKey) -> bytes:
    return signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def iso(delta_days: float = 0, *, now: datetime | None = None) -> str:
    moment = (now or datetime.now(timezone.utc)) - timedelta(days=delta_days)
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def day(delta_days: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=delta_days)).date().isoformat()


def source(name="Fixture source", url="https://example.invalid/fixture", retrieved=1):
    return {"name": name, "url": url, "retrievedAt": iso(retrieved)}


def kev_document(records=None, released=1, **overrides):
    records = records if records is not None else [
        {"cveID": "CVE-2026-99001", "dateAdded": day(20), "dueDate": day(-1), "knownRansomwareCampaignUse": "Known",
         "vendorProject": "Fixture", "product": "fixture-tool", "vulnerabilityName": "Fixture tool test record"}]
    return {"schema": "1.0", "source": source("CISA KEV (test fixture)", "https://example.invalid/kev.json"),
            "catalogVersion": "2026.01.01-fixture", "dateReleased": iso(released), "records": records, **overrides}


def epss_document(scores=None, model_age=1, **overrides):
    scores = scores if scores is not None else [["CVE-2026-99001", 0.5, 0.97], ["CVE-2026-99002", 0.0123, 0.4]]
    return {"schema": "1.0", "source": source("FIRST EPSS (test fixture)", "https://example.invalid/epss.csv.gz"),
            "modelVersion": "v2026.01.01", "modelDate": iso(model_age), "scores": scores, **overrides}


def metric(vector=V31_CRITICAL, score=9.8, version="3.1", origin="nvd@example.invalid", kind="Primary"):
    return {"version": version, "vector": vector, "baseScore": score, "source": origin, "type": kind}


def cvss_document(records=None, retrieved=1, **overrides):
    records = records if records is not None else [
        {"id": "CVE-2026-99001", "metrics": [metric(), metric(V40_HIGH, 8.8, "4.0")]},
        {"id": "CVE-2026-99002", "metrics": [metric(V31_MEDIUM, 5.4)]}]
    return {"schema": "1.0", "source": source("NVD (test fixture)", "https://example.invalid/nvd", retrieved), "records": records,
            **overrides}


def advisory(cve="CVE-2026-99001", product="fixture-tool", **extra):
    return {"id": cve, "product": product, "evidenceKind": "linux-package", "severity": "high",
            "affectedRanges": [{"minInclusive": "1.2.0", "maxExclusive": "1.3.0"}], "description": "Sinov uchun yozuv", **extra}


def manifest_sources(count=3):
    return [{"name": "Fixture source", "url": "https://example.invalid/fixture", "retrievedAt": iso(1),
             "license": "Sinov ma’lumoti, tarqatish sinov uchun", "redistribution": "approved", "records": count}]


def as_bytes(value):
    return value if isinstance(value, bytes) else canonical(value)


def build_package(signer, *, sequence=1, advisories=None, files=None, schema="1.6", created_at=None, sources="default",
                  update_type=None, base=None, omit=(), tamper=(), manifest_extra=None, declared_extra=None, extra_members=(),
                  min_app=__version__, max_app=__version__):
    """Build and sign a package; ``omit`` leaves declared files out of the archive (delta), ``tamper`` changes archive bytes after hashing."""
    advisories = advisories if advisories is not None else [advisory()]
    members = {"advisories.json": as_bytes(advisories)}
    for name, value in (files or {}).items():
        members[name] = as_bytes(value)
    manifest = {"schemaVersion": "1.0", "dataSchemaVersion": schema, "minAppVersion": min_app, "maxAppVersion": max_app,
                "sequence": sequence, "createdAt": created_at or iso(1),
                "files": {name: hashlib.sha256(body).hexdigest() for name, body in members.items()}}
    manifest["files"].update(declared_extra or {})
    if schema == "1.6":
        manifest["sources"] = manifest_sources() if sources == "default" else sources
        if update_type:
            manifest["updateType"] = update_type
        if base:
            manifest["baseSequence"], manifest["baseSha256"] = base
    manifest.update(manifest_extra or {})
    manifest_bytes = canonical(manifest)
    archive = [("manifest.json", manifest_bytes), ("manifest.sig", signer.sign(manifest_bytes))]
    for name, body in members.items():
        if name in omit:
            continue
        archive.append((name, body + b" " if name in tamper else body))
    archive.extend(extra_members)
    return build_archive(archive)


def template_yaml(identifier="fixture-version-page", tags="tech,fixture", path="{{BaseURL}}/fixture-version", extra_request="",
                  extra_top="", severity="info", words="Fixture-Server/1.2", method="GET"):
    return (f"id: {identifier}\n{extra_top}"
            "info:\n  name: Fixture version page (test template)\n  author: arkon-tests\n"
            f"  severity: {severity}\n  tags: {tags}\n"
            "  classification:\n    cve-id: CVE-2026-99001\n"
            f"http:\n  - method: {method}\n    path:\n"
            f"      - \"{path}\"\n{extra_request}"
            "    matchers:\n      - type: word\n        part: body\n        words:\n"
            f"          - \"{words}\"\n").encode("utf-8")


def catalogue_document(rows, retrieved=1):
    return {"schema": "1.0", "source": source("Reviewed Nuclei templates (test fixture)", "https://example.invalid/templates", retrieved),
            "templates": rows}


def catalogue_row(body, identifier="fixture-version-page", allowed=("tech", "fixture"), reviewer="Sinov ko‘rib chiquvchisi",
                  reviewed=None, **overrides):
    return {"id": identifier, "file": f"templates/{identifier}.yaml", "sha256": hashlib.sha256(body).hexdigest(),
            "reviewer": reviewer, "reviewedAt": reviewed or day(2), "allowedTags": list(allowed), **overrides}


def nuclei_files(body=None, identifier="fixture-version-page", **row_overrides):
    body = body if body is not None else template_yaml(identifier)
    return {f"templates/{identifier}.yaml": body,
            "nuclei-catalogue.json": catalogue_document([catalogue_row(body, identifier, **row_overrides)])}


def load(blob_or_text):
    return json.loads(blob_or_text)
