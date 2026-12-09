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
PUBLISHED_DATA_SCHEMAS = (PUBLISHED_DATA_SCHEMA, DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA)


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


def verify_license(blob, public_key, organization=None, device_id=None):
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
    now = datetime.now(timezone.utc)
    issued, expires = _when(payload.get("issuedAt")), _when(payload.get("expiresAt"))
    if issued > now + timedelta(minutes=5) or expires <= issued:
        raise ValueError("Litsenziya vaqt oralig‘i noto‘g‘ri.")
    if expires <= now:
        raise ValueError("Litsenziya muddati tugagan.")
    if not isinstance(payload.get("licenseId"), str) or not 1 <= len(payload["licenseId"]) <= 128:
        raise ValueError("Litsenziya ID kerak.")
    if not isinstance(payload.get("organization"), str) or not 1 <= len(payload["organization"]) <= 200:
        raise ValueError("Litsenziyada tashkilot bo‘lishi kerak.")
    if organization is not None and payload["organization"] != organization:
        raise ValueError("Litsenziya tashkilotga mos emas.")
    if payload.get("deviceId") and device_id is not None and payload["deviceId"] != device_id:
        raise ValueError("Litsenziya bu qurilmaga bog‘lanmagan.")
    if payload.get("features") is not None and (not isinstance(payload["features"], list) or any(not isinstance(item, str) for item in payload["features"])):
        raise ValueError("Litsenziya features formati noto‘g‘ri.")
    return {"valid": True, "payload": payload, "sha256": hashlib.sha256(blob).hexdigest(),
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
        self._cached = None
        self._cache_hash = None

    def _validate(self, blob):
        if self._key is None:
            raise ValueError("Bilim bazasi uchun ishonchli Ed25519 public key sozlanmagan.")
        if not isinstance(blob, bytes) or not 1 <= len(blob) <= MAX_BUNDLE:
            raise ValueError("Bilim paketi 32 MiB dan oshmasligi kerak.")
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                members = archive.infolist()
                names = [item.filename for item in members]
                if len(names) != len(set(names)) or set(names) != {"manifest.json", "manifest.sig", "advisories.json"}:
                    raise ValueError("Paketda faqat manifest.json, manifest.sig va advisories.json bo‘lishi kerak.")
                for member in members:
                    path = PurePosixPath(member.filename)
                    if path.is_absolute() or ".." in path.parts or "\\" in member.filename or member.flag_bits & 1:
                        raise ValueError("Paket yo‘li yoki shifrlash formati noto‘g‘ri.")
                    file_type = stat.S_IFMT(member.external_attr >> 16)
                    if file_type not in {0, stat.S_IFREG}:
                        raise ValueError("Paketda symlink yoki maxsus fayl bo‘lishi mumkin emas.")
                if sum(item.file_size for item in members) > MAX_EXPANDED:
                    raise ValueError("Ochilgan paket 64 MiB chegarasidan oshdi.")
                if archive.getinfo("manifest.json").file_size > 65536 or archive.getinfo("manifest.sig").file_size > 1024:
                    raise ValueError("Manifest yoki imzo juda katta.")
                manifest_bytes = archive.read("manifest.json")
                self._key.verify(_signature(archive.read("manifest.sig")), manifest_bytes)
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
                files = manifest.get("files")
                if not isinstance(files, dict) or set(files) != {"advisories.json"}:
                    raise ValueError("Manifest fayllari noto‘g‘ri.")
                advisory_bytes = archive.read("advisories.json")
                if hashlib.sha256(advisory_bytes).hexdigest() != files["advisories.json"]:
                    raise ValueError("Bilim fayli SHA-256 xeshi mos emas.")
                advisories = decode_knowledge_json(advisory_bytes)
        except (zipfile.BadZipFile, InvalidSignature, json.JSONDecodeError, UnicodeError, KeyError, RuntimeError) as exc:
            raise ValueError("Bilim paketi imzosi yoki tarkibi tekshiruvdan o‘tmadi.") from exc
        if not isinstance(advisories, list) or len(advisories) > 100000:
            raise ValueError("Advisory ro‘yxati noto‘g‘ri yoki 100000 yozuvdan katta.")
        index = {}
        ranges = {}
        identities = set()
        published = (PublishedCatalogue(distribution_fixes=data_schema in (DISTRIBUTION_DATA_SCHEMA, LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA),
                                    lifecycle=data_schema in (LIFECYCLE_DATA_SCHEMA, WINDOWS_DATA_SCHEMA),
                                    windows=data_schema == WINDOWS_DATA_SCHEMA)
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
                "index": index, "ranges": ranges, "published": published,
                "sha256": hashlib.sha256(blob).hexdigest()}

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
            status = {"configured": True, "installed": True, "sequence": manifest["sequence"],
                      "createdAt": manifest["createdAt"], "advisoryCount": current["advisory_count"],
                      "sha256": current["sha256"], "signatureVerified": True,
                      "minAppVersion": manifest["minAppVersion"], "maxAppVersion": manifest["maxAppVersion"],
                      "dataSchemaVersion": manifest["dataSchemaVersion"]}
            return status, _PinnedKnowledge(current)

    def install_bundle(self, blob, allow_rollback=False):
        with self._lock:
            candidate = self._validate(blob)
            current = self._current()
            if current and candidate["manifest"]["sequence"] <= current["manifest"]["sequence"] and not allow_rollback:
                raise ValueError("Paket sequence yangiroq emas; rollback/rerun rad etildi.")
            temporary = self.directory / ("bundle-" + os.urandom(8).hex() + ".tmp")
            try:
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(blob)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self._bundle)
            finally:
                temporary.unlink(missing_ok=True)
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


class _PinnedKnowledge:
    def __init__(self, current):
        self._catalogue = current
        manifest = current["manifest"]
        self._provenance = {"knowledgeSequence": manifest["sequence"], "knowledgeSha256": current["sha256"],
                            "dataSchemaVersion": manifest["dataSchemaVersion"]}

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
        return {**record, **self._provenance, "matchStatus": "candidate", "manualValidationRequired": True,
                "limitation": "Versiya mosligini ishlab chiqaruvchi va patch dalili bilan tasdiqlash kerak."}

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
        return result
