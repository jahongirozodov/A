#!/usr/bin/env python3
"""Explicit offline signing administration for ARKON issuers.

Keep private signing keys on a separate issuer machine, outside this project.
The desktop application only needs the matching public key under trust/.
Only collect-cve contacts official public metadata services.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import getpass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from uuid import uuid4
import zipfile

_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_ROOT / "backend"), str(_ROOT)]
from arkon import __version__
from arkon.advisory_versions import compile_advisory
from arkon.debian_backports import gather_debian
from arkon.knowledge import (CVE_DATA_SCHEMA, DISTRIBUTION_DATA_SCHEMA, LEGACY_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, PUBLISHED_DATA_SCHEMA, WINDOWS_DATA_SCHEMA, KnowledgeStore,
                             decode_knowledge_json, verify_license)
from arkon.knowledge_catalog import PublishedCatalogue
from arkon.storage import canonical, utcnow
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.cve_feeds import gather_msrc, gather_nvd
from tools.knowledge_fetch import fetch_json


def _read(path, limit=32 * 1024 * 1024):
    path = Path(path).expanduser()
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Fayl topilmadi, symlink yoki belgilangan hajmdan katta.")
    return path.read_bytes()


def _write(path, content, private=False):
    path = Path(path).expanduser()
    if path.exists() or path.is_symlink():
        raise ValueError(f"Fayl mavjud; ustiga yozilmaydi: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    if private and os.name != "nt":
        os.chmod(path, 0o600)
    return str(path.resolve())


def _passphrase(args, *, new=False):
    variable = getattr(args, "password_env", None)
    if variable:
        value = os.environ.get(variable)
        if not value:
            raise ValueError("Ko‘rsatilgan passphrase environment qiymati bo‘sh.")
    else:
        value = getpass.getpass("Private key passphrase: ")
        if new and value != getpass.getpass("Passphrase takrorlang: "):
            raise ValueError("Passphrase bir xil emas.")
    if not 12 <= len(value) <= 1024:
        raise ValueError("Private key passphrase 12–1024 belgi bo‘lishi kerak.")
    return value.encode("utf-8")


def _private(args):
    blob = _read(args.private_key, 64 * 1024)
    password = _passphrase(args) if b"ENCRYPTED PRIVATE KEY" in blob else None
    key = serialization.load_pem_private_key(blob, password=password)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 private key kerak.")
    return key


def _keygen(args):
    private_path, public_path = Path(args.private_key).expanduser(), Path(args.public_key).expanduser()
    if private_path.resolve() == public_path.resolve() or private_path.exists() or public_path.exists() or private_path.is_symlink() or public_path.is_symlink():
        raise ValueError("Yangi, bir-biridan farqli private/public fayl yo‘llarini ko‘rsating.")
    key = Ed25519PrivateKey.generate()
    encryption = serialization.NoEncryption() if args.unencrypted else serialization.BestAvailableEncryption(_passphrase(args, new=True))
    private_blob = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    public_blob = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"privateKey": _write(private_path, private_blob, private=True), "publicKey": _write(public_path, public_blob),
            "encryptedPrivateKey": not args.unencrypted, "publicKeySha256": hashlib.sha256(public_blob).hexdigest(),
            "note": "Private key’ni ilova bilan tarqatmang; alohida issuer qurilmasida saqlang."}


def _build_update(args):
    advisories = decode_knowledge_json(_read(args.advisories))
    if not isinstance(advisories, list):
        raise ValueError("Advisories fayli JSON ro‘yxat bo‘lishi kerak.")
    content = canonical(advisories)
    manifest = {"schemaVersion": "1.0", "dataSchemaVersion": args.data_schema_version, "sequence": args.sequence,
                "createdAt": args.created_at or utcnow(), "minAppVersion": args.min_app_version,
                "maxAppVersion": args.max_app_version, "files": {"advisories.json": hashlib.sha256(content).hexdigest()}}
    signed_bytes = canonical(manifest)
    key = _private(args)
    members = (("manifest.json", signed_bytes), ("manifest.sig", key.sign(signed_bytes)), ("advisories.json", content))
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, payload in members:
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    blob = stream.getvalue()
    with tempfile.TemporaryDirectory(prefix="arkon-issuer-verify-") as temporary:
        status = KnowledgeStore(temporary, key.public_key(), app_version=args.min_app_version).install_bundle(blob)
    return {"output": _write(args.output, blob), "bytes": len(blob), **status}


def _collect_cve(args):
    nvd = args.nvd_cve is not None or args.nvd_start is not None or args.nvd_end is not None
    msrc = args.msrc_year is not None or args.msrc_document is not None
    debian = args.debian_release is not None or args.debian_package is not None
    if not (nvd or msrc or debian or args.distribution_fixes):
        raise ValueError("NVD, MSRC, Debian yoki Ubuntu/RPM tuzatish fayli uchun ma’lumot doirasini tanlang.")
    if ((args.nvd_start is None) != (args.nvd_end is None) or
            (args.nvd_cve and args.nvd_start) or (nvd and args.nvd_key_env and not os.environ.get(args.nvd_key_env))):
        raise ValueError("NVD uchun CVE yoki ikkala vaqt chegarasini va mavjud API kaliti o‘zgaruvchisini bering.")
    if debian and not (args.debian_release and args.debian_package):
        raise ValueError("Debian relizi va manba paketlarini birga bering.")
    records = []
    local_kinds = {"bindings": ("binding",), "fixes": ("ubuntu", "rpm")}
    for path, local in ((args.bindings, "bindings"), (args.distribution_fixes, "fixes"), (args.curated, None)):
        if not path:
            continue
        data = decode_knowledge_json(_read(path))
        if not isinstance(data, list):
            raise ValueError("Mahalliy yozuvlar JSON ro‘yxati bo‘lishi kerak.")
        for record in data:
            if local:
                if not isinstance(record, dict) or record.get("kind") not in local_kinds[local]:
                    raise ValueError("Mahalliy faylda faqat " + ", ".join(local_kinds[local]) + " turidagi yozuvlar bo‘lishi kerak.")
            else:
                if not isinstance(record, dict) or "kind" in record:
                    raise ValueError("Qo‘lda tayyorlangan yozuv 1.1 advisory shaklida bo‘lishi kerak.")
                compile_advisory(record)
        records.extend(data)

    prior_count = len(records)
    counts = {}
    if nvd:
        key = os.environ.get(args.nvd_key_env) if args.nvd_key_env else None
        rows = gather_nvd(fetch_json, start=args.nvd_start, end=args.nvd_end, cve_id=args.nvd_cve,
                          api_key=key, page_size=args.nvd_page_size, max_pages=args.nvd_max_pages)
        counts["NVD"] = len(rows)
        records.extend(rows)
    if msrc:
        rows = gather_msrc(fetch_json, year=args.msrc_year, document_ids=args.msrc_document)
        counts["MSRC"] = len(rows)
        records.extend(rows)
    if debian:
        rows = gather_debian(fetch_json, release=args.debian_release, packages=args.debian_package)
        counts["Debian"] = len(rows)
        records.extend(rows)
    if not records or (nvd or msrc or debian) and len(records) == prior_count:
        raise ValueError("Tanlangan manbalarda imzolash uchun yaroqli yozuv topilmadi.")
    schema = DISTRIBUTION_DATA_SCHEMA if args.distribution_fixes else PUBLISHED_DATA_SCHEMA
    compiled = PublishedCatalogue(distribution_fixes=schema == DISTRIBUTION_DATA_SCHEMA)
    for record in records:
        if "kind" in record:
            compiled.add(record)
    content = canonical(records)
    if len(content) > 32 * 1024 * 1024 or len(records) > 100000:
        raise ValueError("Yig‘ilgan ma’lumotlar paket chegarasidan katta. Doirani qisqartiring.")
    return {"output": _write(args.output, content), "sha256": hashlib.sha256(content).hexdigest(),
            "dataSchemaVersion": schema, "sourceRecordCounts": counts}


def _issue_license(args):
    key = _private(args)
    request = {}
    if args.request:
        request = json.loads(_read(args.request, 256 * 1024))
        if not isinstance(request, dict) or request.get("schemaVersion") != "1.0" or not isinstance(request.get("deviceId"), str) or not request["deviceId"]:
            raise ValueError("Activation request sxemasi/deviceId noto‘g‘ri.")
    organization = args.organization or request.get("organization")
    if not organization:
        raise ValueError("--organization yoki request ichida organization kerak.")
    device = args.device_id or request.get("deviceId")
    payload = {"schemaVersion": "1.0", "licenseId": args.license_id or "lic-" + uuid4().hex,
               "organization": organization, "issuedAt": utcnow(), "expiresAt": args.expires_at,
               "features": args.feature or ["audit", "reports", "import"]}
    if device:
        if len(device) > 256:
            raise ValueError("deviceId juda uzun.")
        payload["deviceId"] = device
    envelope = {"payload": payload, "signature": base64.b64encode(key.sign(canonical(payload))).decode("ascii")}
    blob = canonical(envelope)
    verified = verify_license(blob, key.public_key(), organization, device)
    return {"output": _write(args.output, blob), "licenseId": payload["licenseId"], "expiresAt": payload["expiresAt"],
            "organization": organization, "deviceBound": verified["deviceBound"], "sha256": verified["sha256"]}


def _verify_update(args):
    with tempfile.TemporaryDirectory(prefix="arkon-package-verify-") as temporary:
        return KnowledgeStore(temporary, _read(args.public_key, 16384), app_version=args.app_version).install_bundle(_read(args.input))


def _verify_license(args):
    return verify_license(_read(args.input, 256 * 1024), _read(args.public_key, 16384), args.organization, args.device_id)


def parser():
    root = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = root.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="Explicitly generate a new Ed25519 issuer key pair; use paths outside the project.")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)
    keygen.add_argument("--unencrypted", action="store_true", help="Explicit opt-in to unencrypted private PEM (owner-only permissions).")
    keygen.add_argument("--password-env", help="Environment variable containing an encryption passphrase; otherwise prompt securely.")
    keygen.set_defaults(handler=_keygen)
    update = sub.add_parser("build-update", help="Tekshirilgan advisory yozuvlaridan imzolangan .arkupd paketini tayyorlash.")
    update.add_argument("--private-key", required=True)
    update.add_argument("--password-env")
    update.add_argument("--advisories", required=True, help="Emitent tekshirgan advisory yozuvlarining JSON ro‘yxati.")
    update.add_argument("--data-schema-version", choices=(LEGACY_DATA_SCHEMA, CVE_DATA_SCHEMA, PUBLISHED_DATA_SCHEMA,
                                                          DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA),
                        default=LEGACY_DATA_SCHEMA,
                        help="1.2 NVD, MSRC va Debian yozuvlarini, 1.3 qo‘shimcha Ubuntu va RPM tuzatish yozuvlarini, 1.4 qo‘shimcha qurilma modelining hayotiy sikl (firmware va qo‘llab-quvvatlash) yozuvlarini, 1.5 qo‘shimcha Windows hayotiy sikli, yangilanishlar katalogi va himoya mahsulotlari yozuvlarini qabul qiladi.")
    update.add_argument("--sequence", type=int, required=True)
    update.add_argument("--min-app-version", default=__version__)
    update.add_argument("--max-app-version", default=__version__)
    update.add_argument("--created-at", help="Paketni aynan takrorlash uchun UTC sanani belgilang.")
    update.add_argument("--output", required=True)
    update.set_defaults(handler=_build_update)
    collect = sub.add_parser("collect-cve", help="Rasmiy manbalardan imzolanadigan mahalliy CVE JSON faylini tayyorlash.")
    collect.add_argument("--nvd-cve")
    collect.add_argument("--nvd-start")
    collect.add_argument("--nvd-end")
    collect.add_argument("--nvd-key-env")
    collect.add_argument("--nvd-page-size", type=int, default=100)
    collect.add_argument("--nvd-max-pages", type=int, default=20)
    microsoft = collect.add_mutually_exclusive_group()
    microsoft.add_argument("--msrc-year")
    microsoft.add_argument("--msrc-document", action="append")
    collect.add_argument("--debian-release")
    collect.add_argument("--debian-package", action="append")
    collect.add_argument("--bindings", help="Inventar bog‘lanishlarining mahalliy JSON ro‘yxati.")
    collect.add_argument("--curated", help="Qo‘lda tayyorlangan 1.1 yozuvlarining mahalliy JSON ro‘yxati.")
    collect.add_argument("--distribution-fixes",
                         help="Emitent tekshirgan Ubuntu va RPM tuzatish yozuvlarining mahalliy JSON ro‘yxati. Natija 1.3 sxemasida bo‘ladi.")
    collect.add_argument("--output", required=True)
    collect.set_defaults(handler=_collect_cve)
    license_parser = sub.add_parser("issue-license", help="Sign an explicitly requested offline license (.arklic).")
    license_parser.add_argument("--private-key", required=True)
    license_parser.add_argument("--password-env")
    license_parser.add_argument("--organization")
    license_parser.add_argument("--license-id")
    license_parser.add_argument("--expires-at", required=True, help="UTC ISO datetime, e.g. 2027-12-31T23:59:59Z")
    license_parser.add_argument("--feature", action="append")
    binding = license_parser.add_mutually_exclusive_group(required=True)
    binding.add_argument("--request", help="Activation request .arkreq from intended device.")
    binding.add_argument("--device-id", help="Explicit target device binding.")
    binding.add_argument("--unbound", action="store_true", help="Explicitly issue an organization-only license without device binding.")
    license_parser.add_argument("--output", required=True)
    license_parser.set_defaults(handler=_issue_license)
    verify_update = sub.add_parser("verify-update", help="Verify signature, hashes, data schema and app compatibility without installing.")
    verify_update.add_argument("--public-key", required=True)
    verify_update.add_argument("--input", required=True)
    verify_update.add_argument("--app-version", default=__version__)
    verify_update.set_defaults(handler=_verify_update)
    verify_license_parser = sub.add_parser("verify-license", help="Verify an offline license using a trusted public key.")
    verify_license_parser.add_argument("--public-key", required=True)
    verify_license_parser.add_argument("--input", required=True)
    verify_license_parser.add_argument("--organization")
    verify_license_parser.add_argument("--device-id")
    verify_license_parser.set_defaults(handler=_verify_license)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = args.handler(args)
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
        print(f"Xato: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    # Redirected Windows streams otherwise use the active legacy code page.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
