"""Signed source records and applicability to one device's observed inventory."""
from dataclasses import dataclass, field
from itertools import chain
import re

from .cpe import compile_binding, compile_configurations, index_observations
from .debian_backports import compile_backport


_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_BUILD = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}")
_DOCUMENT = re.compile(r"[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)")


@dataclass(frozen=True, slots=True)
class InventoryVersion:
    product: str
    version: str
    kind: str
    check_id: str
    sha256: str | None
    package_manager: str | None = None
    architecture: str | None = None
    architecture_evidence_sha256: str | None = None
    distro_id: str | None = None
    distro_release: str | None = None
    distro_evidence_sha256: str | None = None
    source_package: str | None = None
    source_version: str | None = None


@dataclass(slots=True)
class InventoryMatches:
    candidates: dict[int, list[dict]] = field(default_factory=dict)
    backports: list[dict] = field(default_factory=list)
    checked: set[int] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class _Binding:
    cpe: object | None
    msrc_product: str | None
    architecture: str | None
    version_prefix: str | None

    def applies(self, observation):
        if self.architecture and (observation.architecture or "").casefold() != self.architecture:
            return False
        prefix = self.version_prefix
        return not prefix or observation.version == prefix or observation.version.startswith(prefix + ".")


def _text(value, field, limit=256):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or value != value.strip() or not value.isprintable():
        raise ValueError(f"Bilim bazasidagi {field} maydoni yaroqsiz.")
    return value


class PublishedCatalogue:
    def __init__(self):
        self.bindings = {}
        self.nvd = {}
        self.msrc = {}
        self.debian = {}
        self._seen = set()

    def _unique(self, *identity):
        if identity in self._seen:
            raise ValueError("Bilim bazasida manba yozuvi takrorlangan.")
        self._seen.add(identity)

    def add(self, record):
        kind = record.get("kind")
        if kind == "binding":
            self._add_binding(record)
            return
        identifier = record.get("id")
        if not isinstance(identifier, str) or not _CVE.fullmatch(identifier):
            raise ValueError("Manba yozuviga yaroqli CVE identifikatori kerak.")
        if kind == "nvd":
            self._unique(kind, identifier)
            config = compile_configurations(record.get("configurations"))
            for key in config.product_keys:
                self.nvd.setdefault(key, []).append((identifier, config))
        elif kind == "msrc":
            self._add_msrc(record, identifier)
        elif kind == "debian":
            rule = compile_backport(record)
            self._unique(kind, identifier, rule.release, rule.package)
            self.debian.setdefault((rule.release, rule.package), []).append(rule)
        else:
            raise ValueError("Bilim bazasi manba turi qo‘llanmaydi.")

    def _add_binding(self, record):
        product = _text(record.get("product"), "product").casefold()
        kind = record.get("evidenceKind")
        if kind not in ("linux-package", "operating-system"):
            raise ValueError("Inventar bog‘lanishida evidenceKind yaroqsiz.")
        cpe = msrc = architecture = prefix = None
        if "cpe" in record:
            cpe = compile_binding(record["cpe"])
            if not cpe.product_key or not cpe.version_is_any:
                raise ValueError("Inventar CPE bog‘lanishida aniq mahsulot va * versiya kerak.")
        if "architecture" in record:
            architecture = _text(record["architecture"], "architecture", 100).casefold()
        if "versionPrefix" in record:
            prefix = _text(record["versionPrefix"], "versionPrefix", 30)
            if not _BUILD.fullmatch(prefix):
                raise ValueError("Inventar bog‘lanishida raqamli build prefiksi kerak.")
        if "msrcProduct" in record:
            msrc = _text(record["msrcProduct"], "msrcProduct", 512)
            if kind != "operating-system" or architecture not in ("x86", "x64", "arm64") or not prefix:
                raise ValueError("MSRC bog‘lanishi Windows tizimi, arxitektura va build prefiksiga tayanadi.")
        if cpe is None and msrc is None:
            raise ValueError("Inventar bog‘lanishiga CPE yoki MSRC mahsuloti kerak.")
        self._unique("binding", kind, product, record.get("cpe"), msrc, architecture, prefix)
        bindings = self.bindings.setdefault((kind, product), [])
        if len(bindings) >= 16:
            raise ValueError("Inventar nomi uchun 16 tadan ortiq bog‘lanish berilgan.")
        bindings.append(_Binding(cpe, msrc, architecture, prefix))

    def _add_msrc(self, record, identifier):
        document = _text(record.get("documentId"), "documentId", 8)
        if not _DOCUMENT.fullmatch(document):
            raise ValueError("MSRC hujjat identifikatori yaroqsiz.")
        self._unique("msrc", document, identifier)
        products = record.get("products")
        if not isinstance(products, list) or not 1 <= len(products) <= 500:
            raise ValueError("MSRC ta’sirlangan mahsulotlar ro‘yxati yaroqsiz.")
        seen = set()
        for product in products:
            if not isinstance(product, dict):
                raise ValueError("MSRC mahsulot yozuvi yaroqsiz.")
            name = _text(product.get("name"), "name", 512)
            product_id = _text(product.get("productId"), "productId", 100)
            if product_id in seen:
                raise ValueError("MSRC mahsuloti identifikatori takrorlangan.")
            seen.add(product_id)
            base = {"id": identifier, "provider": "MSRC", "documentId": document,
                    "providerProduct": name, "providerProductId": product_id}
            fixed_build = product.get("fixedBuild")
            if fixed_build is not None:
                if not isinstance(fixed_build, str) or not _BUILD.fullmatch(fixed_build):
                    raise ValueError("MSRC tuzatish build raqami yaroqsiz.")
                base["fixedBuild"] = fixed_build
            self.msrc.setdefault(name, []).append(base)

    def match(self, observations, result):
        observed_cpes = {}
        configurations = {}
        for index, observed in enumerate(observations):
            bindings = [binding for binding in self.bindings.get((observed.kind, observed.product.casefold()), ())
                        if binding.applies(observed)]
            cpes = {}
            for binding in bindings:
                if binding.cpe is None:
                    continue
                try:
                    cpes[binding.cpe.with_version(observed.version)] = binding.cpe.product_key
                except ValueError:
                    continue
            if len(cpes) == 1 and observed.sha256:
                form, key = next(iter(cpes.items()))
                observed_cpes[index] = form
                configurations.update(self.nvd.get(key, ()))
                if self.nvd:
                    result.checked.add(index)

            names = {binding.msrc_product for binding in bindings if binding.msrc_product}
            if len(names) == 1 and observed.check_id == "WIN-OS" and observed.sha256 and observed.architecture_evidence_sha256:
                if self.msrc:
                    result.checked.add(index)
                for record in self.msrc.get(next(iter(names)), ()):
                    row = {**record, "matchBasis": "msrc_affected_product",
                           "contextEvidenceSha256": [observed.architecture_evidence_sha256]}
                    result.candidates.setdefault(index, []).append(row)

        indexed = index_observations(list(observed_cpes.items()))
        hashes = sorted({observations[index].sha256 for index in observed_cpes})
        for identifier, config in configurations.items():
            for index in sorted(config.match_index(indexed)):
                result.candidates.setdefault(index, []).append({"id": identifier, "provider": "NVD",
                    "matchBasis": "cpe_configuration", "cpe": observed_cpes[index], "contextEvidenceSha256": hashes})

        for index, observed in enumerate(observations):
            self._apply_debian(index, observed, result)

    def _apply_debian(self, index, observed, result):
        if (observed.package_manager != "dpkg" or observed.distro_id != "debian" or
                not observed.source_version or not observed.sha256 or not observed.distro_evidence_sha256):
            return
        exact = self.debian.get((observed.distro_release, observed.source_package), ())
        backports = self.debian.get((f"{observed.distro_release}-backports", observed.source_package), ())
        for rule in chain(exact, backports):
            order = rule.compare_installed(observed.source_version)
            if order is None:
                continue
            result.checked.add(index)
            row = {"id": rule.id, "provider": "Debian", "fixedVersion": rule.fixed_version,
                   "sourcePackage": rule.package, "installedSourceVersion": observed.source_version,
                   "distributionRelease": rule.release, "contextEvidenceSha256": [observed.distro_evidence_sha256]}
            candidates = result.candidates.get(index, [])
            if order >= 0:
                result.backports.append({**row, "observedProduct": observed.product,
                    "inventoryEvidenceSha256": observed.sha256, "matchBasis": "debian_fixed_threshold"})
                for candidate in candidates:
                    if candidate["id"] == rule.id:
                        candidate["debianFixThreshold"] = row.copy()
            else:
                result.candidates[index] = [{**row, "matchBasis": "debian_package_version"}, *candidates]
