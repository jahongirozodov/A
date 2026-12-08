#!/usr/bin/env python3
"""Explicit offline signing administration for ARKON issuers.

Keep private signing keys on a separate issuer machine, outside this project.
The desktop application only needs the matching public key under trust/.
No command uploads data or contacts a network service.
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from arkon import __version__
from arkon.storage import canonical, utcnow
from arkon.knowledge import CVE_DATA_SCHEMA, LEGACY_DATA_SCHEMA, KnowledgeStore, decode_knowledge_json, verify_license
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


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
    update.add_argument("--data-schema-version", choices=(LEGACY_DATA_SCHEMA, CVE_DATA_SCHEMA), default=LEGACY_DATA_SCHEMA,
                        help="1.0 aniq versiyalar (standart), 1.1 aniq versiyalar va raqamli oraliqlar.")
    update.add_argument("--sequence", type=int, required=True)
    update.add_argument("--min-app-version", default=__version__)
    update.add_argument("--max-app-version", default=__version__)
    update.add_argument("--created-at", help="Paketni aynan takrorlash uchun UTC sanani belgilang.")
    update.add_argument("--output", required=True)
    update.set_defaults(handler=_build_update)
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
