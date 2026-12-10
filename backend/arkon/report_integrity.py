"""REP-17 / REP-16: the integrity manifest of a stored report copy, its optional local signature, and the offline check of both.

* The manifest names the report file (SHA-256, size), the audit snapshot it was made from (the hashes of the real, unmasked audit), the versions of the
  algorithm, policy, knowledge base, normative catalogue and template that produced it, the confidentiality marking and the masking that was applied.
  It carries its own SHA-256 so a changed manifest is noticed.
* A signature exists only when a local signing key is configured (Ed25519, kept in the encrypted store). Without a key the manifest says ``not_signed`` and why.
  The signature is not a certificate: it proves that the holder of this installation's key made the manifest, nothing about who that person is.
* ``verify`` needs no network and no store: a manifest, the report file and (optionally) the trusted public key are enough. It reports each check separately
  and fails on a changed file, a changed manifest or a signature that does not match.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import i18n
from .storage import canonical, utcnow

MANIFEST_KIND = "arkon-report-manifest"
MANIFEST_VERSION = "1.0"
NOT_SIGNED_REASON = "Mahalliy imzo kaliti sozlanmagan, shu sababli hisobot imzolanmagan. SHA-256 faqat yaxlitlikni tekshiradi, muallifni isbotlamaydi."
SIGNATURE_NOTE = "Imzo sertifikat emas: u shu ARKON o‘rnatilmasining mahalliy kaliti manifestni imzolaganini ko‘rsatadi, imzolovchi shaxsni tasdiqlamaydi."


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- the local signing key ------------------------------------------------------------------------------------------------------------

def _public_raw(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_record(private: Ed25519PrivateKey, *, origin: str, actor: str) -> dict:
    """The stored form of a key: PEM (private, never returned by the API), public key, fingerprint."""
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
    raw = _public_raw(private)
    return {"pem": pem, "publicKey": base64.b64encode(raw).decode("ascii"), "fingerprint": sha256_hex(raw), "algorithm": "Ed25519", "origin": origin,
            "createdAt": utcnow(), "createdBy": str(actor)[:128]}


def generate_key(actor: str) -> dict:
    return key_record(Ed25519PrivateKey.generate(), origin="generated", actor=actor)


def import_key(pem, actor: str) -> dict:
    """An unencrypted PKCS#8 Ed25519 private key in PEM form. Anything else is refused with the reason."""
    if not isinstance(pem, str) or "PRIVATE KEY" not in pem or len(pem) > 4096:
        raise ValueError("Imzo kaliti PKCS#8 PEM shaklidagi Ed25519 maxfiy kalit bo‘lishi kerak.")
    try:
        private = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise ValueError("Kalit o‘qilmadi: parolsiz PKCS#8 PEM shakli kerak.") from exc
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("Faqat Ed25519 kaliti qabul qilinadi.")
    return key_record(private, origin="imported", actor=actor)


def public_state(record) -> dict:
    """What the API may show about the key: whether there is one, its public fingerprint and when it was made. Never the private key."""
    if not isinstance(record, dict):
        return {"configured": False, "reason": NOT_SIGNED_REASON}
    return {"configured": True, "algorithm": record.get("algorithm"), "fingerprint": record.get("fingerprint"), "publicKey": record.get("publicKey"), "origin": record.get("origin"),
            "createdAt": record.get("createdAt"), "createdBy": record.get("createdBy"), "note": SIGNATURE_NOTE}


# -- the manifest ----------------------------------------------------------------------------------------------------------------------

def _core(manifest: dict) -> dict:
    return {key: value for key, value in manifest.items() if key not in {"signature", "manifestSha256"}}


def manifest_hash(manifest: dict) -> str:
    return sha256_hex(canonical({key: value for key, value in manifest.items() if key != "manifestSha256"}))


def build_manifest(*, copy_meta: dict, content: bytes, signing_record=None) -> dict:
    """The manifest of one report file. ``copy_meta`` holds the id, audit, type, format, version, time, author, trigger, hashes, versions, marking, masking and options."""
    manifest = {"manifestKind": MANIFEST_KIND, "manifestVersion": MANIFEST_VERSION,
                **{key: copy_meta[key] for key in ("reportId", "auditId", "reportType", "format", "version", "generatedAt", "generatedBy", "trigger", "source", "versions", "confidentiality",
                                                   "masking", "options", "language", "untranslated") if key in copy_meta},
                "file": {"name": copy_meta["file"]["name"], "mime": copy_meta["file"]["mime"], "size": len(content), "sha256": sha256_hex(content)}}
    if signing_record:
        private = serialization.load_pem_private_key(signing_record["pem"].encode("ascii"), password=None)
        manifest["signedAt"] = utcnow()  # part of the signed text
        value = private.sign(canonical(_core(manifest)))
        manifest["signature"] = {"state": "signed", "algorithm": "Ed25519", "keyFingerprint": signing_record["fingerprint"], "publicKey": signing_record["publicKey"],
                                 "value": base64.b64encode(value).decode("ascii"), "note": SIGNATURE_NOTE}
    else:
        manifest["signature"] = {"state": "not_signed", "reason": NOT_SIGNED_REASON}
    manifest["manifestSha256"] = manifest_hash(manifest)
    return manifest


def verify_signature(manifest: dict) -> bool:
    signature = manifest.get("signature")
    if not isinstance(signature, dict) or signature.get("state") != "signed":
        return False
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(signature["publicKey"], validate=True))
        public.verify(base64.b64decode(signature["value"], validate=True), canonical(_core(manifest)))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def verify(manifest, content: bytes | None = None, *, trusted_public_key: str | None = None) -> dict:
    """Check a manifest (and, when given, the file it describes). Every check is listed; ``valid`` is true only when every check that could be made passed.

    ``signature`` is ``not_signed`` (no signature: not a failure, said plainly), ``valid`` (matches the embedded key) or ``invalid``. ``trusted`` tells whether that
    key is the one the caller trusts (this installation's own key); a valid signature of an unknown key is shown but not called trusted."""
    checks = []

    def add(name, ok, text):
        checks.append({"name": name, "ok": ok, "text": text})
    if not isinstance(manifest, dict) or manifest.get("manifestKind") != MANIFEST_KIND:
        return {"valid": False, "checks": [{"name": "manifest", "ok": False, "text": "Bu ARKON hisobot yaxlitlik ko‘rsatmasi emas."}], "signature": "invalid", "trusted": False}
    add("manifest", manifest.get("manifestSha256") == manifest_hash(manifest), "Ko‘rsatma xeshi mos." if manifest.get("manifestSha256") == manifest_hash(manifest) else "Ko‘rsatma o‘zgartirilgan: xesh mos emas.")
    file_info = manifest.get("file") if isinstance(manifest.get("file"), dict) else {}
    if content is not None:
        ok = sha256_hex(content) == file_info.get("sha256") and len(content) == file_info.get("size")
        add("file", ok, "Fayl xeshi va hajmi ko‘rsatmaga mos." if ok else "Fayl o‘zgartirilgan yoki boshqa fayl: xesh yoki hajm ko‘rsatmaga mos emas.")
    else:
        add("file", True, "Fayl berilmadi: faqat ko‘rsatma tekshirildi.")
    signature = manifest.get("signature") if isinstance(manifest.get("signature"), dict) else {}
    state, trusted = "not_signed", False
    if signature.get("state") == "signed":
        state = "valid" if verify_signature(manifest) else "invalid"
        add("signature", state == "valid", "Imzo ko‘rsatmaga mos." if state == "valid" else "Imzo ko‘rsatmaga mos emas: ko‘rsatma o‘zgartirilgan yoki imzo soxta.")
        trusted = state == "valid" and trusted_public_key is not None and signature.get("publicKey") == trusted_public_key
        if state == "valid" and not trusted:
            add("trust", True, "Imzo shu ARKON o‘rnatilmasining kaliti bilan qo‘yilmagan yoki kalit berilmagan: imzo faqat ko‘rsatma ichidagi kalitga nisbatan to‘g‘ri.")
    elif signature.get("state") == "not_signed":
        add("signature", True, "Hisobot imzolanmagan: " + str(signature.get("reason") or NOT_SIGNED_REASON))
    else:
        state = "invalid"
        add("signature", False, "Imzo maydoni noto‘g‘ri.")
    return {"valid": all(item["ok"] for item in checks), "checks": checks, "signature": state, "trusted": trusted, "reportId": manifest.get("reportId"), "version": manifest.get("version"),
            "file": {"name": file_info.get("name"), "sha256": file_info.get("sha256")}}


def build_package(manifest: dict, content: bytes) -> bytes:
    """A ZIP with the report file, its manifest and a short instruction: what a recipient needs to verify the file without ARKON."""
    name = manifest["file"]["name"]
    lang = i18n.normalise(manifest.get("language")) or i18n.DEFAULT  # REP-10: the read-me is in the language of the report it accompanies
    signed = manifest["signature"].get("state") == "signed"
    readme = (i18n.fmt("ARKON hisobot paketi", lang) + "\n====================\n\n"
              + i18n.fmt("Fayl: {0}", lang, name) + "\n" + i18n.fmt("SHA-256: {0}", lang, manifest["file"]["sha256"]) + "\n\n"
              + i18n.fmt("Tekshirish: faylning SHA-256 xeshini hisoblang (masalan, Windowsda: certutil -hashfile <fayl> SHA256; Linuxda: sha256sum <fayl>) va manifest.json ichidagi "
                         "file.sha256 bilan solishtiring. Mos kelmasa, fayl o‘zgartirilgan.", lang) + "\n"
              + (i18n.fmt("Imzo: manifest.json ichida Ed25519 imzosi bor. Uni ARKON ichidagi «Yaxlitlikni tekshirish» yoki scripts/verify_report.py bilan tekshiring.", lang) + "\n"
                 if signed else i18n.fmt("Imzo: hisobot imzolanmagan (mahalliy imzo kaliti sozlanmagan).", lang) + "\n")
              + i18n.fmt("SHA-256 xesh sertifikat emas va muallifni isbotlamaydi.", lang) + "\n")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
        archive.writestr("README.txt", readme)
    return output.getvalue()


def read_package(blob: bytes, *, maximum: int = 64 * 1024 * 1024):
    """``(manifest, content)`` from a package built by ``build_package``; anything else (extra files, a traversing path, a huge member) is refused."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            names = archive.namelist()
            if "manifest.json" not in names or len(names) > 3 or any(name.startswith("/") or ".." in name.split("/") for name in names):
                raise ValueError("Paket ichida manifest.json va hisobot fayli bo‘lishi kerak.")
            if any(info.file_size > maximum for info in archive.infolist()):
                raise ValueError("Paket ichidagi fayl juda katta.")
            manifest = json.loads(archive.read("manifest.json"))
            name = (manifest.get("file") or {}).get("name") if isinstance(manifest, dict) else None
            if not isinstance(name, str) or name not in names:
                raise ValueError("Paketda ko‘rsatmada nomi berilgan hisobot fayli yo‘q.")
            return manifest, archive.read(name)
    except (zipfile.BadZipFile, json.JSONDecodeError, UnicodeError, KeyError) as exc:
        raise ValueError("Paket o‘qilmadi yoki buzilgan.") from exc
