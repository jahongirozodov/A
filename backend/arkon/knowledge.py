"""Offline Ed25519-verified knowledge and license envelopes.

No vendor signing keys are distributed. A signed exact or numeric-range match
is a reviewable candidate pending verification of the build and backports.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import threading
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import __version__
from .advisory_versions import EVIDENCE_KINDS, compile_advisory
from .knowledge_catalog import InventoryMatches, PublishedCatalogue
from .knowledge_search import DEFAULT_LIMIT as DEFAULT_SEARCH_LIMIT, parse_query, search as search_package
from .knowledge_scores import SCORE_FILES, STALE_AFTER_DAYS, _text, compile_scores, instant
from .nuclei_templates import CATALOGUE_FILE, TEMPLATE_PATH, compile_catalogue
from .device_lifecycle import onvif_model_key
from .storage import canonical

MAX_BUNDLE = 32 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
LEGACY_DATA_SCHEMA = "1.0"
CVE_DATA_SCHEMA = "1.1"
PUBLISHED_DATA_SCHEMA = "1.2"
DISTRIBUTION_DATA_SCHEMA = "1.3"
LIFECYCLE_DATA_SCHEMA = "1.4"  # 1.3 plus signed device lifecycle records (NET-02, NET-14)
WINDOWS_DATA_SCHEMA = "1.5"  # 1.4 plus signed Windows lifecycle, update-catalogue, security-product and risky-service records (WIN-02, WIN-03, WIN-09, WIN-23)
SCORING_DATA_SCHEMA = "1.6"  # 1.5 plus hashed CVSS, CISA KEV and EPSS datasets, vendor advisory ids, package sources, delta updates and the reviewed Nuclei template catalogue (VUL-03..08)
PUBLISHED_DATA_SCHEMAS = (PUBLISHED_DATA_SCHEMA, DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA, SCORING_DATA_SCHEMA)
OPTIONAL_FILES = frozenset({*SCORE_FILES.values(), CATALOGUE_FILE})
MAX_FILES = 600
_MANIFEST_1_6 = frozenset({"schemaVersion", "dataSchemaVersion", "sequence", "createdAt", "minAppVersion", "maxAppVersion", "files",
                           "updateType", "baseSequence", "baseSha256", "sources"})
REDISTRIBUTION = ("approved", "pending", "not_approved")


def package_metadata(manifest):
    """Check the manifest fields only a 1.6 package has: update type, delta base and the data sources with their licence state."""
    if set(manifest) - _MANIFEST_1_6:
        raise ValueError("1.6 manifestida qo‘llanmaydigan maydon bor.")
    kind = manifest.get("updateType", "full")
    if kind not in ("full", "delta"):
        raise ValueError("updateType full yoki delta bo‘lishi kerak.")
    base_sequence, base_digest = manifest.get("baseSequence"), manifest.get("baseSha256")
    if kind == "delta":
        if (type(base_sequence) is not int or not 1 <= base_sequence < manifest["sequence"] or not isinstance(base_digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", base_digest) is None):
            raise ValueError("Delta paketda baseSequence (kichikroq) va baseSha256 bo‘lishi kerak.")
    elif "baseSequence" in manifest or "baseSha256" in manifest:
        raise ValueError("To‘liq paketda baseSequence yoki baseSha256 bo‘lmaydi.")
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not 1 <= len(sources) <= 32:
        raise ValueError("1.6 manifestida 1–32 ta ma’lumot manbasi ko‘rsatilishi kerak.")
    checked, names = [], set()
    for source in sources:
        if not isinstance(source, dict) or set(source) - {"name", "url", "retrievedAt", "license", "redistribution", "records"} or any(
                key not in source for key in ("name", "url", "retrievedAt", "license", "redistribution")):
            raise ValueError("Manba tavsifi maydonlari yaroqsiz.")
        name, url = _text(source["name"], "Manba nomi", 128), _text(source["url"], "Manba manzili", 512)
        if name in names:
            raise ValueError("Manba nomi takrorlangan.")
        names.add(name)
        if not url.startswith("https://") or "@" in url.split("/")[2] or " " in url:
            raise ValueError("Manba manzili foydalanuvchi ma’lumotisiz https manzil bo‘lishi kerak.")
        if instant(source["retrievedAt"], "Manbaning olingan vaqti") > datetime.now(timezone.utc) + timedelta(days=1):
            raise ValueError("Manbaning olingan vaqti kelajakda.")
        if source["redistribution"] not in REDISTRIBUTION:
            raise ValueError("Manba tarqatish holati approved, pending yoki not_approved bo‘lishi kerak.")
        if "records" in source and (type(source["records"]) is not int or not 0 <= source["records"] <= 10**7):
            raise ValueError("Manba yozuvlari soni yaroqsiz.")
        checked.append({**source, "name": name, "url": url, "license": _text(source["license"], "Manba litsenziyasi", 200)})
    return {"updateType": kind, "baseSequence": base_sequence, "baseSha256": base_digest, "sources": checked}


def content_identity(manifest):
    """What a package's data is, independent of how its archive is laid out: SHA-256 of the sequence, data schema and every file hash.

    A delta package also declares every file, so the delta of a sequence, the full package of the same sequence and the
    complete archive the store assembles from that delta all have the same identity. That is what ``baseSha256`` names,
    so an issuer can build the next delta from its own full package and the chain full -> delta -> delta applies.
    """
    return hashlib.sha256(canonical({"dataSchemaVersion": manifest["dataSchemaVersion"], "sequence": manifest["sequence"],
                                     "files": manifest["files"]})).hexdigest()


def build_archive(members):
    """Deterministic ZIP of (name, bytes) members: the same bytes for the same content, whenever and wherever it is built."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, payload in members:
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    return stream.getvalue()


def decode_knowledge_json(content):
    def unique_fields(pairs):
        values = {}
        for key, value in pairs:
            if key in values:
                raise ValueError("Bilim paketi JSON maydoni takrorlangan.")
            values[key] = value
        return values

    return json.loads(content, object_pairs_hook=unique_fields)


def _version(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", value):
        raise ValueError("Ilova versiyasi x.y.z formatida bo‘lishi kerak.")
    return tuple(int(part) for part in value.split("."))


def _public_key(value) -> Ed25519PublicKey:
    if isinstance(value, Ed25519PublicKey):
        return value
    if value is None or value == "":
        raise ValueError("Ishonchli Ed25519 public key sozlanmagan.")
    if isinstance(value, Path):
        value = value.read_bytes()
    elif isinstance(value, str):
        value = value.encode("ascii")
    if not isinstance(value, bytes) or len(value) > 16384:
        raise ValueError("Public key formati noto‘g‘ri.")
    try:
        if value.startswith(b"-----BEGIN"):
            key = serialization.load_pem_public_key(value)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("Ed25519 public key kerak.")
            return key
        if len(value) != 32:
            value = base64.b64decode(value.strip(), validate=True)
        return Ed25519PublicKey.from_public_bytes(value)
    except (ValueError, TypeError) as exc:
        raise ValueError("Ed25519 public key o‘qilmadi.") from exc


def _when(value) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("ISO vaqt formati kerak.")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("ISO vaqt noto‘g‘ri.") from exc
    if result.tzinfo is None:
        raise ValueError("Vaqt UTC offset bilan berilishi kerak.")
    return result.astimezone(timezone.utc)


def _signature(value: bytes | str) -> bytes:
    if isinstance(value, bytes) and len(value) == 64:
        return value
    try:
        value = base64.b64decode(value, validate=True)
        if len(value) != 64:
            raise ValueError()
        return value
    except (ValueError, TypeError) as exc:
        raise ValueError("Ed25519 imzo formati noto‘g‘ri.") from exc


def open_license(blob, public_key):
    """Check the size, the schema and the Ed25519 signature of a licence and return ``(payload, sha256)``.

    Nothing inside the payload is trusted, or even looked at, before the signature has been verified; a licence that fails here is treated as
    tampered and none of its content may be shown (SET-21). Raises ``ValueError`` with an Uzbek message."""
    key = _public_key(public_key)
    if isinstance(blob, str):
        blob = blob.encode("utf-8")
    if not isinstance(blob, bytes) or not 1 <= len(blob) <= 256 * 1024:
        raise ValueError("Litsenziya hajmi noto‘g‘ri.")
    try:
        envelope = json.loads(blob)
        payload = envelope["payload"]
        if not isinstance(payload, dict) or payload.get("schemaVersion") != "1.0":
            raise ValueError("Litsenziya sxemasi qo‘llanmaydi.")
        key.verify(_signature(envelope["signature"]), canonical(payload))
    except (InvalidSignature, KeyError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Litsenziya imzosi tasdiqlanmadi.") from exc
    return payload, hashlib.sha256(blob).hexdigest()


def license_problem(payload, organization=None, device_id=None, now=None):
    """The first thing wrong with an already signature-verified licence payload, as ``(code, message)``, or ``None``.

    Codes: ``time_invalid`` (expiry not after issue, or a date that is not a date), ``not_yet_valid`` (issued more than five minutes in the future), ``expired``, ``id_missing``, ``organization_missing``,
    ``wrong_organization``, ``wrong_device``, ``features_invalid``. The order is the order of the checks ``verify_license`` always made."""
    now = now or datetime.now(timezone.utc)
    issued, expires = _when(payload.get("issuedAt")), _when(payload.get("expiresAt"))
    if expires <= issued:
        return "time_invalid", "Litsenziya vaqt oralig‘i noto‘g‘ri."
    if issued > now + timedelta(minutes=5):
        return "not_yet_valid", "Litsenziya vaqt oralig‘i noto‘g‘ri."
    if expires <= now:
        return "expired", "Litsenziya muddati tugagan."
    if not isinstance(payload.get("licenseId"), str) or not 1 <= len(payload["licenseId"]) <= 128:
        return "id_missing", "Litsenziya ID kerak."
    if not isinstance(payload.get("organization"), str) or not 1 <= len(payload["organization"]) <= 200:
        return "organization_missing", "Litsenziyada tashkilot bo‘lishi kerak."
    if organization is not None and payload["organization"] != organization:
        return "wrong_organization", "Litsenziya tashkilotga mos emas."
    if payload.get("deviceId") and device_id is not None and payload["deviceId"] != device_id:
        return "wrong_device", "Litsenziya bu qurilmaga bog‘lanmagan."
    if payload.get("features") is not None and (not isinstance(payload["features"], list) or any(not isinstance(item, str) for item in payload["features"])):
        return "features_invalid", "Litsenziya features formati noto‘g‘ri."
    return None


def verify_license(blob, public_key, organization=None, device_id=None):
    payload, digest = open_license(blob, public_key)
    problem = license_problem(payload, organization, device_id)
    if problem:
        raise ValueError(problem[1])
    return {"valid": True, "payload": payload, "sha256": digest,
            "expiresAt": payload["expiresAt"], "organization": payload["organization"],
            "deviceBound": bool(payload.get("deviceId"))}


class KnowledgeStore:
    def __init__(self, data_dir, public_key=None, app_version=None):
        requested_directory = Path(data_dir).expanduser()
        if requested_directory.is_symlink():
            raise ValueError("Bilim bazasi katalogi symlink bo‘lmasligi kerak.")
        self.directory = requested_directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.public_key = public_key
        self.app_version = app_version or __version__
        _version(self.app_version)
        self._key = _public_key(public_key) if public_key is not None else None
        self._lock = threading.RLock()
        self._bundle = self.directory / "current.arkkb"
        self._previous = self.directory / "previous.arkkb"
        self._cached = None
        self._cache_hash = None

    def _read_archive(self, blob):
        """Open a package, check every member, verify the manifest signature and only then read the other members."""
        if not isinstance(blob, bytes) or not 1 <= len(blob) <= MAX_BUNDLE:
            raise ValueError("Bilim paketi 32 MiB dan oshmasligi kerak.")
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = archive.infolist()
            names = [item.filename for item in members]
            if len(names) != len(set(names)) or not {"manifest.json", "manifest.sig"} <= set(names):
                raise ValueError("Paketda faqat manifest.json, manifest.sig va advisories.json bo‘lishi kerak.")
            for member in members:
                path = PurePosixPath(member.filename)
                if path.is_absolute() or ".." in path.parts or "\\" in member.filename or member.flag_bits & 1 or member.filename.endswith("/"):
                    raise ValueError("Paket yo‘li yoki shifrlash formati noto‘g‘ri.")
                file_type = stat.S_IFMT(member.external_attr >> 16)
                if file_type not in {0, stat.S_IFREG}:
                    raise ValueError("Paketda symlink yoki maxsus fayl bo‘lishi mumkin emas.")
            if sum(item.file_size for item in members) > MAX_EXPANDED or len(members) > MAX_FILES + 2:
                raise ValueError("Ochilgan paket 64 MiB chegarasidan oshdi.")
            if archive.getinfo("manifest.json").file_size > 65536 or archive.getinfo("manifest.sig").file_size > 1024:
                raise ValueError("Manifest yoki imzo juda katta.")
            manifest_bytes, signature = archive.read("manifest.json"), archive.read("manifest.sig")
            self._key.verify(_signature(signature), manifest_bytes)
            files = {name: archive.read(name) for name in names if name not in ("manifest.json", "manifest.sig")}
        return names, files, manifest_bytes, signature

    def _validate(self, blob):
        if self._key is None:
            raise ValueError("Bilim bazasi uchun ishonchli Ed25519 public key sozlanmagan.")
        try:
            names, files, manifest_bytes, signature = self._read_archive(blob)
            manifest = decode_knowledge_json(manifest_bytes)
            if not isinstance(manifest, dict) or manifest.get("schemaVersion") != "1.0":
                raise ValueError("Bilim paketi sxemasi qo‘llanmaydi.")
            data_schema = manifest.get("dataSchemaVersion")
            if data_schema not in (LEGACY_DATA_SCHEMA, CVE_DATA_SCHEMA, *PUBLISHED_DATA_SCHEMAS):
                raise ValueError("Advisory dataSchemaVersion qo‘llanmaydi.")
            minimum, maximum = _version(manifest.get("minAppVersion")), _version(manifest.get("maxAppVersion"))
            if minimum > maximum or not minimum <= _version(self.app_version) <= maximum:
                raise ValueError("Bilim paketi bu ilova versiyasiga mos emas.")
            sequence = manifest.get("sequence")
            if type(sequence) is not int or not 1 <= sequence <= 2**63 - 1:
                raise ValueError("Manifest sequence musbat butun son bo‘lishi kerak.")
            if _when(manifest.get("createdAt")) > datetime.now(timezone.utc) + timedelta(days=1):
                raise ValueError("Paket sanasi kelajakda.")
            declared = manifest.get("files")
            scoring = data_schema == SCORING_DATA_SCHEMA
            if not isinstance(declared, dict) or ("advisories.json" not in declared) or (
                    not scoring and set(declared) != {"advisories.json"}):
                raise ValueError("Manifest fayllari noto‘g‘ri.")
            update = package_metadata(manifest) if scoring else None
            if scoring:
                for name in declared:
                    if name not in OPTIONAL_FILES and TEMPLATE_PATH.fullmatch(name) is None and name != "advisories.json":
                        raise ValueError("Manifestda ruxsat etilmagan fayl nomi bor.")
                if len(declared) > MAX_FILES:
                    raise ValueError("Manifestda fayllar soni chegaradan oshdi.")
            if set(names) != {"manifest.json", "manifest.sig", *declared}:
                raise ValueError("Paketda faqat manifest.json, manifest.sig va advisories.json bo‘lishi kerak.")
            for name, digest in declared.items():
                if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None or hashlib.sha256(files[name]).hexdigest() != digest:
                    raise ValueError("Bilim fayli SHA-256 xeshi mos emas.")
            advisories = decode_knowledge_json(files["advisories.json"])
            scores = nuclei = None
            if scoring:
                documents = {name: decode_knowledge_json(files[name]) for name in SCORE_FILES.values() if name in declared}
                scores = compile_scores(documents)
                if CATALOGUE_FILE in declared:
                    template_files = {name: files[name] for name in declared if TEMPLATE_PATH.fullmatch(name)}
                    nuclei = compile_catalogue(decode_knowledge_json(files[CATALOGUE_FILE]), template_files, declared)
                    if set(template_files) != {row["file"] for row in nuclei.templates.values()}:
                        raise ValueError("Paketda katalogda ko‘rsatilmagan shablon fayli bor.")
                elif any(TEMPLATE_PATH.fullmatch(name) for name in declared):
                    raise ValueError("Shablon fayllari uchun nuclei-catalogue.json kerak.")
        except (zipfile.BadZipFile, InvalidSignature, json.JSONDecodeError, UnicodeError, KeyError, RuntimeError) as exc:
            raise ValueError("Bilim paketi imzosi yoki tarkibi tekshiruvdan o‘tmadi.") from exc
        if not isinstance(advisories, list) or len(advisories) > 100000:
            raise ValueError("Advisory ro‘yxati noto‘g‘ri yoki 100000 yozuvdan katta.")
        index = {}
        ranges = {}
        identities = set()
        published = (PublishedCatalogue(distribution_fixes=data_schema in (DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA, SCORING_DATA_SCHEMA),
                                    lifecycle=data_schema in (LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA, SCORING_DATA_SCHEMA),
                                    windows=data_schema in (WINDOWS_DATA_SCHEMA, SCORING_DATA_SCHEMA),
                                    advisory_ids=scoring)
                     if data_schema in PUBLISHED_DATA_SCHEMAS else None)
        binding_count = 0
        for record in advisories:
            limit = 1024 * 1024 if isinstance(record, dict) and record.get("kind") == "nvd" else 65536
            if not isinstance(record, dict) or len(canonical(record)) > limit:
                raise ValueError("Advisory yozuvi noto‘g‘ri.")
            if "kind" in record and published is not None:
                published.add(record)
                binding_count += int(record["kind"] in ("binding", "lifecycle", "windows-lifecycle", "windows-updates", "security-product", "windows-service"))
                continue
            if not all(isinstance(record.get(field), str) and 0 < len(record[field]) <= 256 for field in ("id", "product")):
                raise ValueError("Advisory id va product talab etiladi.")
            if record.get("cvss") is not None and (type(record["cvss"]) not in (int, float) or not 0 <= record["cvss"] <= 10):
                raise ValueError("CVSS 0–10 oralig‘ida bo‘lishi kerak.")
            if record.get("epss") is not None and (type(record["epss"]) not in (int, float) or not 0 <= record["epss"] <= 1):
                raise ValueError("EPSS 0–1 oralig‘ida bo‘lishi kerak.")
            if data_schema != LEGACY_DATA_SCHEMA:
                rule = compile_advisory(record)
                product_key = (rule.evidence_kind, rule.product)
                identity = (record["id"], *product_key)
                if identity in identities:
                    raise ValueError("Bir mahsulot va inventar turi uchun CVE yozuvi takrorlangan.")
                identities.add(identity)
                for version in rule.versions - rule.excluded:
                    index.setdefault((*product_key, version), []).append(record)
                if rule.ranges:
                    ranges.setdefault(product_key, []).append((record, rule))
                continue
            if {"evidenceKind", "affectedRanges", "excludedVersions"}.intersection(record):
                raise ValueError("CVE oraliqlari, istisnolari va inventar turi uchun 1.1 sxemasi kerak.")
            versions = record.get("versions") or ([record["version"]] if record.get("version") else [])
            if not isinstance(versions, list) or not versions or len(versions) > 10000 or any(not isinstance(item, str) or not item or len(item) > 128 or any(c in item for c in "*<>=~^") for item in versions):
                raise ValueError("Faqat aniq versiyalar ro‘yxati qo‘llanadi; wildcard/oraliq mumkin emas.")
            for version in versions:
                identity = (record["id"], record["product"].strip().casefold(), version.strip())
                if identity in identities:
                    raise ValueError("Takror advisory/product/version yozuvi bor.")
                identities.add(identity)
                index.setdefault((None, identity[1], identity[2]), []).append(record)
        return {"manifest": manifest, "advisory_count": len(advisories) - binding_count,
                "index": index, "ranges": ranges, "published": published, "scores": scores, "nuclei": nuclei,
                "update": update, "sha256": hashlib.sha256(blob).hexdigest(), "content_sha256": content_identity(manifest)}

    def _current(self):
        if self._bundle.is_symlink():
            raise ValueError("Saqlangan bilim paketi symlink bo‘lmasligi kerak.")
        if not self._bundle.exists():
            return None
        if self._bundle.stat().st_size > MAX_BUNDLE:
            raise ValueError("Saqlangan bilim paketi juda katta.")
        blob = self._bundle.read_bytes()
        digest = hashlib.sha256(blob).hexdigest()
        if self._cached is None or self._cache_hash != digest:
            self._cached = self._validate(blob)
            self._cache_hash = digest
        return self._cached

    def status(self):
        return self.pin()[0]

    def pin(self):
        """Return the verified status and matcher for the same signed package."""
        with self._lock:
            if self._key is None:
                return ({"configured": False, "installed": False, "sequence": None, "advisoryCount": 0,
                         "message": "Ishonchli public key kiritilmagan; CVE bazasi faol emas."}, None)
            current = self._current()
            if current is None:
                return ({"configured": True, "installed": False, "sequence": None, "advisoryCount": 0,
                         "message": "Imzolangan offline bilim paketi o‘rnatilmagan."}, None)
            manifest = current["manifest"]
            created = _when(manifest["createdAt"])
            age = max(0, (datetime.now(timezone.utc) - created).days)
            status = {"configured": True, "installed": True, "sequence": manifest["sequence"],
                      "createdAt": manifest["createdAt"], "advisoryCount": current["advisory_count"],
                      "sha256": current["sha256"], "contentSha256": current["content_sha256"], "signatureVerified": True,
                      "minAppVersion": manifest["minAppVersion"], "maxAppVersion": manifest["maxAppVersion"],
                      "dataSchemaVersion": manifest["dataSchemaVersion"], "ageDays": age, "stale": age > STALE_AFTER_DAYS,
                      "staleAfterDays": STALE_AFTER_DAYS, "hasPrevious": self._previous.is_file() and not self._previous.is_symlink()}
            if current["update"]:
                status.update(updateType=current["update"]["updateType"], baseSequence=current["update"]["baseSequence"],
                              sources=current["update"]["sources"])
            if current["scores"] is not None:
                status["datasets"] = current["scores"].summary()
            if current["nuclei"] is not None:
                status["nucleiTemplates"] = len(current["nuclei"].templates)
            return status, _PinnedKnowledge(current)

    def _assemble_delta(self, blob):
        """A delta package carries only the changed files; the unchanged ones come, hash-checked, from the installed package it names.

        The result is an ordinary full archive with the same signed manifest, so what is stored is always a
        self-contained, independently verifiable package and a backup or restore never needs the base.
        """
        if self._key is None or not isinstance(blob, bytes) or not 1 <= len(blob) <= MAX_BUNDLE:
            return blob
        try:
            names, files, manifest_bytes, signature = self._read_archive(blob)
            manifest = decode_knowledge_json(manifest_bytes)
        except (zipfile.BadZipFile, InvalidSignature, json.JSONDecodeError, UnicodeError, KeyError, RuntimeError, ValueError):
            return blob  # _validate reports the precise reason
        if not isinstance(manifest, dict) or manifest.get("dataSchemaVersion") != SCORING_DATA_SCHEMA or manifest.get("updateType") != "delta":
            return blob
        update = package_metadata(manifest)
        declared = manifest.get("files")
        if isinstance(declared, dict) and set(names) == {"manifest.json", "manifest.sig", *declared}:
            return blob  # already complete (a stored, assembled package): it verifies on its own and needs no base
        current = self._current()
        if current is None or current["manifest"]["sequence"] != update["baseSequence"] or current["content_sha256"] != update["baseSha256"]:
            raise ValueError("Delta paket o‘rnatilgan paketga mos kelmaydi: baza ketma-ketligi yoki mazmun xeshi boshqa.")
        if not isinstance(declared, dict):
            raise ValueError("Manifest fayllari noto‘g‘ri.")
        _, base_files, *_ = self._read_archive(self._bundle.read_bytes())
        merged = []
        for name in sorted(declared):
            if name in files:
                merged.append((name, files[name]))
            elif name in base_files and hashlib.sha256(base_files[name]).hexdigest() == declared[name]:
                merged.append((name, base_files[name]))
            else:
                raise ValueError("Delta paket baza paketdan olinadigan faylni topa olmadi yoki uning xeshi mos emas.")
        return build_archive([("manifest.json", manifest_bytes), ("manifest.sig", signature), *merged])

    def _write_atomic(self, path, content):
        temporary = self.directory / ("bundle-" + os.urandom(8).hex() + ".tmp")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def install_bundle(self, blob, allow_rollback=False):
        with self._lock:
            blob = self._assemble_delta(blob)
            candidate = self._validate(blob)
            current = self._current()
            if current and candidate["manifest"]["sequence"] <= current["manifest"]["sequence"] and not allow_rollback:
                raise ValueError("Paket sequence yangiroq emas; rollback/rerun rad etildi.")
            previous = self._bundle.read_bytes() if current else None
            # The candidate is complete and verified before anything is replaced; the old package is kept as the backup first.
            if previous is not None:
                self._write_atomic(self._previous, previous)
            self._write_atomic(self._bundle, blob)
            self._cached, self._cache_hash = candidate, candidate["sha256"]
            return self.status()

    def rollback(self):
        """Swap the installed package with the backup kept before the last install; both are re-verified first."""
        with self._lock:
            if self._key is None:
                raise ValueError("Bilim bazasi uchun ishonchli Ed25519 public key sozlanmagan.")
            if self._previous.is_symlink() or not self._previous.is_file():
                raise ValueError("Oldingi paket zaxirasi yo‘q.")
            if self._previous.stat().st_size > MAX_BUNDLE:
                raise ValueError("Oldingi paket zaxirasi juda katta.")
            previous_blob = self._previous.read_bytes()
            candidate = self._validate(previous_blob)
            current_blob = self._bundle.read_bytes() if self._bundle.exists() and not self._bundle.is_symlink() else None
            self._write_atomic(self._bundle, previous_blob)
            if current_blob is not None:
                self._write_atomic(self._previous, current_blob)
            self._cached, self._cache_hash = candidate, candidate["sha256"]
            return self.status()

    def validate_restore(self, blob):
        """Validate a backup attachment without changing installed trusted state."""
        with self._lock:
            candidate = self._validate(blob)
            current = self._current()
            if current:
                new_sequence, old_sequence = candidate["manifest"]["sequence"], current["manifest"]["sequence"]
                if new_sequence < old_sequence or (new_sequence == old_sequence and candidate["sha256"] != current["sha256"]):
                    raise ValueError("Zaxiradagi bilim paketi rollback yoki bir xil sequence uchun boshqa tarkibni o‘z ichiga oladi.")
            return {"valid": True, "sequence": candidate["manifest"]["sequence"], "sha256": candidate["sha256"]}

    def reload(self):
        with self._lock:
            self._cached = None
            self._cache_hash = None
            return self.status()

    def locked(self):
        """Context manager for a multi-step restore; acquire in its worker thread."""
        return self._lock

    def match(self, product, version, evidence_kind=None):
        _, matcher = self.pin()
        return matcher(product, version, evidence_kind) if matcher else []

    def search(self, query, limit=DEFAULT_SEARCH_LIMIT):
        """Look a CVE id, product name or CPE up in the installed package; read-only, with the base version and date."""
        text, kind, _ = parse_query(query)  # an unsearchable query is refused the same way with or without an installed package
        with self._lock:
            status = self.pin()[0]
            if not status.get("installed"):
                return {"query": text, "kind": kind, "total": 0, "returned": 0, "truncated": False,
                        "matches": [], "bindings": [], "base": status, "note": status.get("message", "")}
            result = search_package(self._current(), query, limit)
        result["base"] = {key: status[key] for key in ("sequence", "createdAt", "ageDays", "stale", "staleAfterDays", "dataSchemaVersion", "advisoryCount")
                          if key in status}
        return result


class _PinnedKnowledge:
    def __init__(self, current):
        self._catalogue = current
        manifest = current["manifest"]
        self._provenance = {"knowledgeSequence": manifest["sequence"], "knowledgeSha256": current["sha256"],
                            "dataSchemaVersion": manifest["dataSchemaVersion"]}
        # Dataset ages are fixed when the package is pinned (the start of an audit), so every candidate of one audit
        # carries the same dated view of CVSS, KEV and EPSS.
        self._scores = current.get("scores")
        self._pinned_at = datetime.now(timezone.utc)
        self._score_summary = self._scores.summary(self._pinned_at) if self._scores is not None else None

    def scores_for(self, cve):
        """CVSS, KEV and EPSS view of one CVE as of the pin time; None when the package carries no score dataset."""
        if self._scores is None:
            return None
        return self._scores.lookup(cve, self._pinned_at, self._score_summary)

    def nuclei_catalogue(self):
        """The reviewed Nuclei template catalogue of this package (or None) and the package provenance."""
        return self._catalogue.get("nuclei"), dict(self._provenance)

    def __call__(self, product, version, evidence_kind=None):
        if not isinstance(product, str) or not isinstance(version, str) or not product.strip() or not version.strip():
            return []
        current = self._catalogue
        legacy = current["manifest"]["dataSchemaVersion"] == LEGACY_DATA_SCHEMA
        if not legacy and evidence_kind not in EVIDENCE_KINDS:
            return []
        kind = None if legacy else evidence_kind
        product_key = (kind, product.strip().casefold())
        observed_version = version.strip()
        exact = current["index"].get((*product_key, observed_version), ())
        seen = {record["id"] for record in exact}
        matches = [(record, "exact_product_version", None) for record in exact]
        for record, rule in current["ranges"].get(product_key, ()):
            if record["id"] not in seen and (result := rule.match(observed_version)) is not None:
                basis, bounds = result
                matches.append((record, basis, bounds))
        return [self._candidate({**deepcopy(record), "matchBasis": basis, "matchedRange": bounds})
                for record, basis, bounds in matches]

    def lifecycle_for(self, sys_object_id):
        """The signed lifecycle row for one exact model OID, with the package it came from; None when absent."""
        published = self._catalogue["published"]
        row = published.lifecycle.get(sys_object_id) if published is not None and isinstance(sys_object_id, str) else None
        return None if row is None else {**row, "knowledgeSequence": self._provenance["knowledgeSequence"],
                                         "knowledgeSha256": self._provenance["knowledgeSha256"]}

    def onvif_lifecycle_for(self, manufacturer, model):
        """The signed lifecycle row for one camera or recorder model (exact device-reported text); None when absent."""
        published = self._catalogue["published"]
        if published is None or not isinstance(manufacturer, str) or not isinstance(model, str):
            return None
        row = published.lifecycle.get(onvif_model_key(manufacturer, model))
        return None if row is None else {**row, "knowledgeSequence": self._provenance["knowledgeSequence"],
                                         "knowledgeSha256": self._provenance["knowledgeSha256"]}

    def windows_lifecycle_for(self, build, caption):
        """The signed Windows lifecycle row for one build line and OS caption, with the package it came from; None when absent or ambiguous."""
        published = self._catalogue["published"]
        row = published.windows.lifecycle_for(build, caption) if published is not None else None
        return None if row is None else {**row, **self._provenance}

    def windows_updates_for(self, build):
        """The signed update catalogue of one Windows build line, with its package; None when the package has none for this build."""
        published = self._catalogue["published"]
        row = published.windows.updates_for(build) if published is not None else None
        return None if row is None else {**row, **self._provenance}

    def security_products(self):
        """The signed security-product records of this package (a ``WindowsRecords``) and its provenance, or (None, provenance) for a package without any."""
        published = self._catalogue["published"]
        records = published.windows if published is not None and published.windows else None
        return records, dict(self._provenance)

    def _candidate(self, record):
        candidate = {**record, **self._provenance, "matchStatus": "candidate", "manualValidationRequired": True,
                     "limitation": "Versiya mosligini ishlab chiqaruvchi va patch dalili bilan tasdiqlash kerak."}
        scores = self.scores_for(record.get("id"))
        if scores is not None:
            candidate["scores"] = scores
        return candidate

    def match_inventory(self, observations):
        result = InventoryMatches()
        published = self._catalogue["published"]
        for index, observed in enumerate(observations):
            matches = self(observed.product, observed.version, observed.kind)
            if matches:
                result.candidates[index] = matches
            if published is None or (observed.kind, observed.product.casefold()) in self._catalogue["ranges"] or matches:
                result.checked.add(index)
        if published is not None:
            published.match(observations, result)
        for index, matches in result.candidates.items():
            dedup = {}
            for row in matches:
                identifier, provider = row["id"], row.get("provider")
                if identifier not in dedup:
                    dedup[identifier] = self._candidate(row)
                if provider:
                    sources = dedup[identifier].setdefault("providers", [])
                    if provider not in sources:
                        sources.append(provider)
            result.candidates[index] = list(dedup.values())
        result.backports = [{**row, **self._provenance} for row in result.backports]
        result.unsupported = [{**row, **self._provenance} for row in result.unsupported]
        result.ambiguous = [{**row, **self._provenance} for row in result.ambiguous]
        return result
