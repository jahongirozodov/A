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
from arkon.knowledge import (CVE_DATA_SCHEMA, DISTRIBUTION_DATA_SCHEMA, LEGACY_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, PUBLISHED_DATA_SCHEMA, SCORING_DATA_SCHEMA,
                             WINDOWS_DATA_SCHEMA, KnowledgeStore, build_archive, decode_knowledge_json, package_metadata, verify_license)
from arkon.knowledge_scores import SCORE_FILES
from arkon.nuclei_templates import CATALOGUE_FILE, TEMPLATE_PATH
from arkon.knowledge_catalog import PublishedCatalogue
from arkon.software_update import FORMAT as SOFTWARE_FORMAT, SoftwareUpdater, build_package
from arkon.storage import canonical, utcnow
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.cve_feeds import gather_msrc, gather_nvd
from tools.knowledge_fetch import fetch_json
from tools.nuclei_catalogue import build_catalogue
from tools.score_feeds import normalise_epss, normalise_kev, normalise_nvd_cvss
from tools.vendor_feeds import parse_debian_list, parse_oval, parse_ubuntu_notices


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


SCORING_OPTIONS = ("cvss", "kev", "epss", "nuclei_dir", "sources", "base_package")


def _canonical_file(path):
    return canonical(decode_knowledge_json(_read(path)))


def _scoring_members(args):
    """The 1.6-only members of a package: normalised score datasets and the reviewed Nuclei catalogue with its templates."""
    members = {}
    for option, name in (("cvss", SCORE_FILES["cvss"]), ("kev", SCORE_FILES["kev"]), ("epss", SCORE_FILES["epss"])):
        if getattr(args, option):
            members[name] = _canonical_file(getattr(args, option))
    if args.nuclei_dir:
        directory = Path(args.nuclei_dir).expanduser()
        catalogue = directory / CATALOGUE_FILE
        members[CATALOGUE_FILE] = _canonical_file(catalogue)
        templates = directory / "templates"
        if templates.is_symlink() or not templates.is_dir():
            raise ValueError("Nuclei katalogi yonida templates/ papkasi bo‘lishi kerak.")
        for entry in sorted(templates.iterdir()):
            name = "templates/" + entry.name
            if TEMPLATE_PATH.fullmatch(name) is None:
                raise ValueError(f"Shablon fayli nomi yaroqsiz: {entry.name}.")
            members[name] = _read(entry, 64 * 1024)
    return members


def _sources(args):
    if not args.sources:
        raise ValueError("1.6 paketi uchun --sources (manbalar, litsenziya va tarqatish holati) kerak.")
    sources = decode_knowledge_json(_read(args.sources, 256 * 1024))
    package_metadata({"sequence": args.sequence, "files": {}, "sources": sources})  # the application's own validation
    unapproved = [item["name"] for item in sources if item["redistribution"] != "approved"]
    if unapproved and not args.internal_only:
        raise ValueError("Tarqatish tasdiqlanmagan manbalar: " + ", ".join(unapproved) +
                         ". Paket faqat ichki foydalanish uchun bo‘lsa --internal-only bering.")
    return sources


def _base_package(args, key):
    """The full package a delta is made against: verified with the issuer's own key; its sequence and content identity name the base.

    A delta file that leaves files out cannot be a base (it does not install on its own): keep the full package of every
    sequence you may build on.
    The identity is the one the application computes (``content_identity``), so a full package of that sequence and the
    delta of that sequence are interchangeable as a base.
    """
    blob = _read(args.base_package, 32 * 1024 * 1024)
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            manifest = decode_knowledge_json(archive.read("manifest.json"))
            names = set(archive.namelist())
    except (zipfile.BadZipFile, KeyError, ValueError) as exc:
        raise ValueError("Bazaviy paket o‘qilmadi.") from exc
    if not isinstance(manifest, dict) or manifest.get("dataSchemaVersion") != SCORING_DATA_SCHEMA:
        raise ValueError("Delta faqat 1.6 bazaviy paketiga nisbatan tuziladi.")
    declared = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    if manifest.get("updateType", "full") != "full" and names != {"manifest.json", "manifest.sig", *declared}:
        raise ValueError("Bazaviy paket to‘liq paket bo‘lishi kerak; delta paket bazaviy bo‘la olmaydi. "
                         "Shu ketma-ketlikdagi to‘liq paketni saqlab qo‘ying.")
    with tempfile.TemporaryDirectory(prefix="arkon-issuer-base-") as temporary:
        status = KnowledgeStore(temporary, key.public_key(), app_version=args.min_app_version).install_bundle(blob)
    return blob, status, manifest


def _build_update(args):
    scoring = args.data_schema_version == SCORING_DATA_SCHEMA
    given = [name for name in SCORING_OPTIONS if getattr(args, name)] + (["update_type"] if args.update_type != "full" else [])
    if given and not scoring:
        raise ValueError("--cvss, --kev, --epss, --nuclei-dir, --sources, --update-type va --base-package faqat --data-schema-version 1.6 bilan ishlaydi.")
    advisories = []
    for path in args.advisories:
        part = decode_knowledge_json(_read(path))
        if not isinstance(part, list):
            raise ValueError("Advisories fayli JSON ro‘yxat bo‘lishi kerak.")
        advisories.extend(part)
    members = {"advisories.json": canonical(advisories)}
    manifest = {"schemaVersion": "1.0", "dataSchemaVersion": args.data_schema_version, "sequence": args.sequence,
                "createdAt": args.created_at or utcnow(), "minAppVersion": args.min_app_version, "maxAppVersion": args.max_app_version}
    key = _private(args)
    omitted = set()
    base_blob = None
    if scoring:
        members.update(_scoring_members(args))
        manifest["sources"] = _sources(args)
        if args.update_type == "delta":
            if not args.base_package:
                raise ValueError("Delta paket uchun --base-package kerak.")
            base_blob, base_status, base_manifest = _base_package(args, key)
            if args.sequence <= base_status["sequence"]:
                raise ValueError("Delta paket ketma-ketligi bazaviy paketnikidan katta bo‘lishi kerak.")
            manifest.update(updateType="delta", baseSequence=base_status["sequence"], baseSha256=base_status["contentSha256"])
            omitted = {name for name, body in members.items() if base_manifest["files"].get(name) == hashlib.sha256(body).hexdigest()}
        elif args.base_package:
            raise ValueError("--base-package faqat --update-type delta bilan ishlatiladi.")
    manifest["files"] = {name: hashlib.sha256(body).hexdigest() for name, body in members.items()}
    signed_bytes = canonical(manifest)
    archive = [("manifest.json", signed_bytes), ("manifest.sig", key.sign(signed_bytes))]
    archive.extend((name, body) for name, body in members.items() if name not in omitted)
    blob = build_archive(archive)
    with tempfile.TemporaryDirectory(prefix="arkon-issuer-verify-") as temporary:
        store = KnowledgeStore(temporary, key.public_key(), app_version=args.min_app_version)
        if base_blob is not None:
            store.install_bundle(base_blob)
        status = store.install_bundle(blob)
    result = {"output": _write(args.output, blob), "bytes": len(blob), **status}
    if omitted:
        result["omittedUnchangedFiles"] = sorted(omitted)
    return result


def _collect_kev(args):
    document = normalise_kev(_read(args.input, 256 * 1024 * 1024), retrieved_at=args.retrieved_at)
    content = canonical(document)
    return {"output": _write(args.output, content), "records": len(document["records"]), "catalogVersion": document["catalogVersion"],
            "dateReleased": document["dateReleased"], "sha256": hashlib.sha256(content).hexdigest()}


def _cve_ids(path):
    return {row["id"] for row in decode_knowledge_json(_read(path)) if isinstance(row, dict) and isinstance(row.get("id"), str)}


def _collect_epss(args):
    only = _cve_ids(args.advisories) if args.advisories else None
    document = normalise_epss(_read(args.input, 256 * 1024 * 1024), retrieved_at=args.retrieved_at, only=only)
    content = canonical(document)
    return {"output": _write(args.output, content), "records": len(document["scores"]), "modelVersion": document["modelVersion"],
            "modelDate": document["modelDate"], "restrictedToAdvisories": only is not None, "sha256": hashlib.sha256(content).hexdigest()}


def _collect_cvss(args):
    documents = [decode_knowledge_json(_read(path, 256 * 1024 * 1024)) for path in args.nvd_response]
    document, report = normalise_nvd_cvss(documents, retrieved_at=args.retrieved_at)
    if not document["records"]:
        raise ValueError("NVD javoblarida CVSS 3.1 yoki 4.0 yozuvi topilmadi.")
    content = canonical(document)
    return {"output": _write(args.output, content), "records": len(document["records"]), "report": report,
            "sha256": hashlib.sha256(content).hexdigest()}


def _collect_vendor(args):
    if not (args.debian_list or args.ubuntu_notices or args.oval):
        raise ValueError("Debian ro‘yxati, Ubuntu bildirishnomalari yoki OVAL faylini ko‘rsating.")
    if bool(args.oval) != bool(args.oval_kind or args.oval_release) or (args.oval and not (args.oval_kind and args.oval_release)):
        raise ValueError("OVAL uchun --oval, --oval-kind va --oval-release birga beriladi.")
    records, reports = [], {}
    if args.debian_list:
        rows, reports["debian"] = parse_debian_list(_read(args.debian_list, 256 * 1024 * 1024), releases=args.debian_release)
        records.extend(rows)
    if args.ubuntu_notices:
        rows, reports["ubuntu"] = parse_ubuntu_notices(_read(args.ubuntu_notices, 256 * 1024 * 1024), releases=args.ubuntu_release)
        records.extend(rows)
    if args.oval:
        rows, reports["oval"] = parse_oval(_read(args.oval, 256 * 1024 * 1024), kind=args.oval_kind, release=args.oval_release)
        records.extend(rows)
    if not records:
        raise ValueError("Tanlangan fayllarda imzolash uchun yaroqli tuzatish yozuvi topilmadi.")
    content = canonical(records)
    if len(content) > 32 * 1024 * 1024:
        raise ValueError("Yig‘ilgan yozuvlar paket chegarasidan katta. Relizlar yoki paketlar bilan toraytiring.")
    return {"output": _write(args.output, content), "records": len(records), "sha256": hashlib.sha256(content).hexdigest(),
            "dataSchemaVersion": SCORING_DATA_SCHEMA, "reports": reports}


def _catalogue_nuclei(args):
    files, report = build_catalogue(args.templates_dir, args.reviews)
    output = Path(args.output_dir).expanduser()
    if output.exists() or output.is_symlink():
        raise ValueError(f"Katalog papkasi mavjud; ustiga yozilmaydi: {output}")
    for name, body in sorted(files.items()):
        _write(output / name, body)
    return {"outputDir": str(output.resolve()), **report, "sha256": hashlib.sha256(files[CATALOGUE_FILE]).hexdigest()}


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
    cvss_pages = [] if args.cvss_output else None
    if args.cvss_output and not nvd:
        raise ValueError("--cvss-output faqat NVD dan yig‘ishda ishlaydi.")
    if nvd:
        key = os.environ.get(args.nvd_key_env) if args.nvd_key_env else None
        rows = gather_nvd(fetch_json, start=args.nvd_start, end=args.nvd_end, cve_id=args.nvd_cve,
                          api_key=key, page_size=args.nvd_page_size, max_pages=args.nvd_max_pages, pages_out=cvss_pages)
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
    result = {"output": _write(args.output, content), "sha256": hashlib.sha256(content).hexdigest(),
              "dataSchemaVersion": schema, "sourceRecordCounts": counts}
    if cvss_pages is not None:
        document, report = normalise_nvd_cvss(cvss_pages)
        cvss_content = canonical(document)
        result["cvss"] = {"output": _write(args.cvss_output, cvss_content), "records": len(document["records"]), "report": report,
                          "sha256": hashlib.sha256(cvss_content).hexdigest()}
    return result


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


def _software_files(source):
    """The application files an update may carry (the same whitelist the desktop application enforces), read from a source tree."""
    root = Path(source).expanduser().resolve()
    names = ["index.html", "run_arkon.py", "docs/check-catalog.json"]
    names += [path.relative_to(root).as_posix() for pattern in ("backend/arkon/*.py", "baselines/*.json", "assets/fonts/*") for path in sorted(root.glob(pattern)) if path.is_file()]
    return {name: _read(root / name, 16 * 1024 * 1024) for name in dict.fromkeys(names) if (root / name).is_file()}


def _build_software(args):
    """SEC-13: sign the application files of a source tree as a .arksw software update. The desktop application verifies it against trust/software-public.pem."""
    files = _software_files(args.source_root)
    fields = {"version": args.version, "minimumVersion": args.minimum_version, "sequence": args.sequence, "platform": args.platform,
              "createdAt": args.created_at or utcnow(), "notes": args.notes or "", "delete": sorted(set(args.delete or []))}
    if args.maximum_version:
        fields["maximumVersion"] = args.maximum_version
    key = _private(args)
    blob = build_package(fields, files, key)
    with tempfile.TemporaryDirectory(prefix="arkon-software-verify-") as temporary:  # the package must pass the very check the application will apply
        status = SoftwareUpdater(temporary, temporary, key.public_key(), current_version=args.minimum_version, platform=args.platform if args.platform != "any" else "linux")
        verified = status.verify_package(blob)["manifest"]
    return {"output": _write(args.output, blob), "bytes": len(blob), "format": SOFTWARE_FORMAT, "version": verified["version"], "sequence": verified["sequence"],
            "files": len(verified["files"]), "sha256": hashlib.sha256(blob).hexdigest()}


def _verify_software(args):
    updater = SoftwareUpdater(tempfile.gettempdir(), tempfile.gettempdir(), _read(args.public_key, 16384), current_version=args.current_version, platform=args.platform)
    package = updater.verify_package(_read(args.input, 64 * 1024 * 1024))
    manifest = package["manifest"]
    return {"valid": True, "version": manifest["version"], "sequence": manifest["sequence"], "files": len(manifest["files"]), "sha256": package["sha256"]}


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
    update.add_argument("--advisories", required=True, action="append",
                        help="Emitent tekshirgan advisory yozuvlarining JSON ro‘yxati; bir necha marta berilsa ro‘yxatlar ketma-ket birlashtiriladi.")
    update.add_argument("--data-schema-version", choices=(LEGACY_DATA_SCHEMA, CVE_DATA_SCHEMA, PUBLISHED_DATA_SCHEMA,
                                                          DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA, SCORING_DATA_SCHEMA),
                        default=LEGACY_DATA_SCHEMA,
                        help="1.2 NVD, MSRC va Debian yozuvlarini, 1.3 qo‘shimcha Ubuntu va RPM tuzatish yozuvlarini, 1.4 qo‘shimcha qurilma modelining hayotiy sikl (firmware va qo‘llab-quvvatlash) yozuvlarini, 1.5 qo‘shimcha Windows hayotiy sikli, yangilanishlar katalogi va himoya mahsulotlari yozuvlarini, 1.6 qo‘shimcha CVSS/KEV/EPSS to‘plamlarini, vendor advisory identifikatorlarini, manbalar tavsifini, delta yangilanishni va ko‘rib chiqilgan Nuclei shablonlari katalogini qabul qiladi.")
    update.add_argument("--cvss", help="1.6: collect-cvss natijasi (cvss.json).")
    update.add_argument("--kev", help="1.6: collect-kev natijasi (kev.json).")
    update.add_argument("--epss", help="1.6: collect-epss natijasi (epss.json).")
    update.add_argument("--nuclei-dir", help="1.6: catalogue-nuclei natijasi (nuclei-catalogue.json va templates/ papkasi).")
    update.add_argument("--sources", help="1.6: manbalar tavsifi JSON ro‘yxati (name, url, retrievedAt, license, redistribution[, records]).")
    update.add_argument("--internal-only", action="store_true",
                        help="1.6: tarqatish tasdiqlanmagan manbali paketni faqat ichki foydalanish uchun tuzishga ruxsat.")
    update.add_argument("--update-type", choices=("full", "delta"), default="full",
                        help="1.6: delta paket faqat o‘zgargan fayllarni olib yuradi va --base-package ga bog‘lanadi.")
    update.add_argument("--base-package", help="1.6 delta: bazaviy TO‘LIQ paket (.arkupd/.arkkb), qurilmada o‘rnatilgan ketma-ketlik uchun; emitent kaliti bilan tekshiriladi. Delta paket baza bo‘la olmaydi.")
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
    collect.add_argument("--cvss-output", help="NVD javoblaridagi CVSS 3.1/4.0 ballarini shu yerga normallashtirib yozadi (1.6 cvss.json).")
    collect.add_argument("--output", required=True)
    collect.set_defaults(handler=_collect_cve)
    kev = sub.add_parser("collect-kev", help="Saqlangan CISA KEV JSON faylidan 1.6 kev.json tayyorlash (tarmoqsiz).")
    kev.add_argument("--input", required=True)
    kev.add_argument("--retrieved-at", help="Faylni rasmiy manbadan olgan UTC vaqt (ISO).")
    kev.add_argument("--output", required=True)
    kev.set_defaults(handler=_collect_kev)
    epss = sub.add_parser("collect-epss", help="Saqlangan FIRST EPSS CSV(.gz) faylidan 1.6 epss.json tayyorlash (tarmoqsiz).")
    epss.add_argument("--input", required=True)
    epss.add_argument("--retrieved-at")
    epss.add_argument("--advisories", help="Faqat shu advisory ro‘yxatidagi CVE lar uchun ballarni qoldirish.")
    epss.add_argument("--output", required=True)
    epss.set_defaults(handler=_collect_epss)
    cvss = sub.add_parser("collect-cvss", help="Saqlangan NVD API 2.0 javoblaridan 1.6 cvss.json tayyorlash (tarmoqsiz).")
    cvss.add_argument("--nvd-response", action="append", required=True, help="To‘liq NVD CVE API 2.0 javob fayli; takrorlash mumkin.")
    cvss.add_argument("--retrieved-at")
    cvss.add_argument("--output", required=True)
    cvss.set_defaults(handler=_collect_cvss)
    vendor = sub.add_parser("collect-vendor", help="Saqlangan DSA/DLA ro‘yxati, Ubuntu bildirishnomalari yoki OVAL dan advisory id li tuzatish yozuvlari (1.6).")
    vendor.add_argument("--debian-list", help="Debian security-tracker data/DSA/list yoki data/DLA/list fayli.")
    vendor.add_argument("--debian-release", action="append")
    vendor.add_argument("--ubuntu-notices", help="Ubuntu notices.json fayli.")
    vendor.add_argument("--ubuntu-release", action="append")
    vendor.add_argument("--oval", help="Bitta reliz uchun OVAL fayli (cheklangan qism o‘qiladi).")
    vendor.add_argument("--oval-kind", choices=("rpm", "debian", "ubuntu"))
    vendor.add_argument("--oval-release", help="rpm uchun rhel-9, rocky-9 kabi; debian/ubuntu uchun kod nomi.")
    vendor.add_argument("--output", required=True)
    vendor.set_defaults(handler=_collect_vendor)
    nuclei = sub.add_parser("catalogue-nuclei", help="Ko‘rib chiqilgan Nuclei shablonlaridan imzolanadigan katalog va templates/ papkasini tayyorlash.")
    nuclei.add_argument("--templates-dir", required=True)
    nuclei.add_argument("--reviews", required=True, help="Ko‘rib chiquvchi, sana va allowedTags ko‘rsatilgan JSON.")
    nuclei.add_argument("--output-dir", required=True, help="Yangi papka; mavjud bo‘lsa xato.")
    nuclei.set_defaults(handler=_catalogue_nuclei)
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
    software = sub.add_parser("build-software", help="Dastur fayllarini imzolangan .arksw yangilanish paketiga o‘rash (SEC-13).")
    software.add_argument("--private-key", required=True)
    software.add_argument("--password-env")
    software.add_argument("--source-root", default=str(_ROOT), help="Dastur fayllari joylashgan manba katalogi.")
    software.add_argument("--version", required=True, help="Paket o‘rnatadigan versiya (backend/arkon/__init__.py dagi __version__ bilan bir xil).")
    software.add_argument("--minimum-version", required=True, help="Paketni qabul qila oladigan eng eski o‘rnatilgan versiya.")
    software.add_argument("--maximum-version")
    software.add_argument("--sequence", type=int, required=True, help="Har yangi paket uchun oshib boradigan musbat son (qaytarishdan himoya).")
    software.add_argument("--platform", choices=("any", "windows", "linux"), default="any")
    software.add_argument("--delete", action="append", help="O‘chiriladigan eski fayl yo‘li; bir necha marta berilishi mumkin.")
    software.add_argument("--notes")
    software.add_argument("--created-at")
    software.add_argument("--output", required=True)
    software.set_defaults(handler=_build_software)
    verify_software = sub.add_parser("verify-software", help="Dastur yangilanishi imzosi, xeshlari va versiya shartlarini o‘rnatmasdan tekshirish.")
    verify_software.add_argument("--public-key", required=True)
    verify_software.add_argument("--input", required=True)
    verify_software.add_argument("--current-version", default=__version__)
    verify_software.add_argument("--platform", choices=("windows", "linux"), default="windows" if os.name == "nt" else "linux")
    verify_software.set_defaults(handler=_verify_software)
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
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:  # UpdateError is a ValueError
        print(f"Xato: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    # Redirected Windows streams otherwise use the active legacy code page.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
