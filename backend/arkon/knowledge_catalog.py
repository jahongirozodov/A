"""Signed source records and applicability to one device's observed inventory."""
from dataclasses import dataclass, field
import re
import unicodedata

from .advisory_versions import EVIDENCE_KINDS
from .cpe import compile_binding, compile_configurations, index_observations
from .debian_backports import compile_backport
from .device_lifecycle import compile_lifecycle, onvif_model_key
from .distribution_fixes import compile_distribution_fix, rpm_release_key
from .windows_knowledge import WindowsRecords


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
    distro_version: str | None = None
    full_build: str | None = None
    build_evidence_sha256: str | None = None


# Reasons a CPE range could not be ordered against an observed version, in plain Uzbek for the candidate that carries them.
AMBIGUITY_TEXT = {
    "range_bound_not_numeric": "Zaiflik oralig‘ining chegarasi raqamli emas (masalan, harf bilan tugaydi); o‘rnatilgan versiya shu oraliqda ekani aniq solishtirilmadi.",
    "range_bounds_differ_in_length": "Zaiflik oralig‘ining ikki chegarasi turli uzunlikda; versiyani oraliq bilan aniq solishtirib bo‘lmadi.",
    "version_not_numeric": "O‘rnatilgan versiya sof raqamli emas (qo‘shimcha belgilar bor); zaiflik oralig‘i bilan aniq solishtirilmadi.",
    "component_count_differs": "O‘rnatilgan versiya va zaiflik oralig‘ining chegaralari turli sondagi raqamlardan iborat; aniq solishtirilmadi.",
}
MAX_AMBIGUOUS_PER_OBSERVATION = 25


def normalise_product(name: str) -> str:
    """The comparison key of an inventory product name: Unicode NFKC, case-folded, runs of white space collapsed.

    Nothing fuzzier happens (no stripping of vendor words, versions or architectures): two names are the same
    product only when the signed binding table says so for exactly this key.
    """
    return " ".join(unicodedata.normalize("NFKC", name).casefold().split())


@dataclass(slots=True)
class InventoryMatches:
    candidates: dict[int, list[dict]] = field(default_factory=dict)
    backports: list[dict] = field(default_factory=list)
    checked: set[int] = field(default_factory=set)
    # Installed versions a signed fix rule exists for but could not be ordered against (RPM module streams, another
    # release's marker, a malformed version): unknown, never fixed and never vulnerable.
    unsupported: list[dict] = field(default_factory=list)
    # Matches that could not be settled and are therefore not claimed: an inventory name with more than one possible
    # CPE product ("ambiguous_binding") and candidates whose version range could not be ordered, counted when more
    # than the per-observation limit of them exist ("undecided_omitted").
    ambiguous: list[dict] = field(default_factory=list)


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


def _windows_build_order(observed, fixed_build):
    """Compare the observed UBR with an MSRC fix build of the same Windows build line."""
    if not fixed_build or not observed.full_build or not observed.build_evidence_sha256:
        return None
    fixed, installed = fixed_build.split("."), observed.full_build.split(".")
    if len(fixed) != 4 or len(installed) != 4 or fixed[:3] != installed[:3] or observed.version != ".".join(installed[:3]):
        return None
    return (int(installed[3]) > int(fixed[3])) - (int(installed[3]) < int(fixed[3]))


def _record_threshold(result, index, row, observed):
    """Keep fix-threshold evidence and attach it to source candidates for the same CVE."""
    result.backports.append({**row, "observedProduct": observed.product, "inventoryEvidenceSha256": observed.sha256})
    for candidate in result.candidates.get(index, []):
        if candidate["id"] == row["id"]:
            candidate["fixThreshold"] = row.copy()


class PublishedCatalogue:
    def __init__(self, distribution_fixes=False, lifecycle=False, windows=False, advisory_ids=False):
        self.lifecycle = {}
        self._advisory_ids = advisory_ids
        self._lifecycle = lifecycle
        self.windows = WindowsRecords()
        self._windows = windows
        self.bindings = {}
        self.nvd = {}
        self.msrc = {}
        self.debian = {}
        self.distribution = {}
        self._distribution_fixes = distribution_fixes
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
        if kind == "lifecycle" and self._lifecycle:
            row = compile_lifecycle(record)
            key = (onvif_model_key(row["onvifManufacturer"], row["onvifModel"]) if row.get("onvifManufacturer")
                   else row["sysObjectId"])
            self._unique("lifecycle", key)
            self.lifecycle[key] = row
            return
        if kind in ("windows-lifecycle", "windows-updates", "security-product", "windows-service") and self._windows:
            self.windows.add(record)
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
            rule = compile_backport(record, self._advisory_ids)
            self._unique(kind, identifier, rule.release, rule.package)
            self.debian.setdefault((rule.release, rule.package), []).append(rule)
        elif kind in ("ubuntu", "rpm") and self._distribution_fixes:
            rule = compile_distribution_fix(record, self._advisory_ids)
            self._unique(kind, identifier, rule.release, rule.package)
            self.distribution.setdefault((kind, rule.release, rule.package), []).append(rule)
        else:
            raise ValueError("Bilim bazasi manba turi qo‘llanmaydi.")

    def _add_binding(self, record):
        product = normalise_product(_text(record.get("product"), "product"))
        kind = record.get("evidenceKind")
        if kind not in EVIDENCE_KINDS:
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
        context_hashes = set()
        msrc_names = {}
        for index, observed in enumerate(observations):
            bindings = [binding for binding in self.bindings.get((observed.kind, normalise_product(observed.product)), ())
                        if binding.applies(observed)]
            build_known = bool(observed.full_build and observed.build_evidence_sha256
                               and observed.full_build.startswith(observed.version + "."))
            cpe_version = observed.full_build if build_known else observed.version
            cpes = {}
            for binding in bindings:
                if binding.cpe is None:
                    continue
                try:
                    cpes[binding.cpe.with_version(cpe_version)] = binding.cpe.product_key
                except ValueError:
                    continue
            if len(cpes) > 1 and observed.sha256:
                result.ambiguous.append({"reason": "ambiguous_binding", "observedProduct": observed.product, "observedVersion": observed.version,
                                         "evidenceKind": observed.kind, "alternatives": sorted(cpes)[:16],
                                         "inventoryEvidenceSha256": observed.sha256})
            if len(cpes) == 1 and observed.sha256:
                form, key = next(iter(cpes.items()))
                observed_cpes[index] = form
                context_hashes.add(observed.sha256)
                if build_known:
                    context_hashes.add(observed.build_evidence_sha256)
                configurations.update(self.nvd.get(key, ()))
                if self.nvd:
                    result.checked.add(index)

            names = {binding.msrc_product for binding in bindings if binding.msrc_product}
            if len(names) == 1 and observed.check_id == "WIN-OS" and observed.sha256 and observed.architecture_evidence_sha256:
                msrc_names[index] = next(iter(names))

        indexed = index_observations(list(observed_cpes.items()))
        hashes = sorted(context_hashes)
        undecided = {}
        for identifier, config in sorted(configurations.items(), key=lambda item: item[0]):
            matched, unclear = config.match_detail(indexed)
            for index in sorted(matched):
                result.candidates.setdefault(index, []).append({"id": identifier, "provider": "NVD",
                    "matchBasis": "cpe_configuration", "cpe": observed_cpes[index], "contextEvidenceSha256": hashes})
            for index, reason in unclear.items():
                undecided.setdefault(index, []).append((identifier, reason))
        # A candidate with the reason it is uncertain: the product matched but the version bound could not be ordered.
        # Never a pass, never confirmed; capped per observation so one odd version cannot flood the list.
        for index in sorted(undecided):
            taken = {row["id"] for row in result.candidates.get(index, ())}
            rows = [(identifier, reason) for identifier, reason in undecided[index] if identifier not in taken]
            for identifier, reason in rows[:MAX_AMBIGUOUS_PER_OBSERVATION]:
                result.candidates.setdefault(index, []).append({"id": identifier, "provider": "NVD",
                    "matchBasis": "cpe_range_undecided", "cpe": observed_cpes[index], "contextEvidenceSha256": hashes,
                    "ambiguity": {"reason": reason, "text": AMBIGUITY_TEXT.get(reason, "Versiya mosligi aniq hal qilinmadi.")}})
            if len(rows) > MAX_AMBIGUOUS_PER_OBSERVATION:
                observed = observations[index]
                result.ambiguous.append({"reason": "undecided_omitted", "observedProduct": observed.product, "observedVersion": observed.version,
                                         "evidenceKind": observed.kind, "omitted": len(rows) - MAX_AMBIGUOUS_PER_OBSERVATION,
                                         "inventoryEvidenceSha256": observed.sha256})

        for index, name in msrc_names.items():
            self._apply_msrc(index, observations[index], name, result)
        for index, observed in enumerate(observations):
            self._apply_distribution(index, observed, result)

    def _apply_msrc(self, index, observed, name, result):
        if self.msrc:
            result.checked.add(index)
        for record in self.msrc.get(name, ()):
            order = _windows_build_order(observed, record.get("fixedBuild"))
            context = [observed.architecture_evidence_sha256]
            if order is None:
                row = {**record, "matchBasis": "msrc_affected_product", "contextEvidenceSha256": context}
                result.candidates[index] = [row, *result.candidates.get(index, [])]
                continue
            row = {**record, "installedBuild": observed.full_build,
                   "contextEvidenceSha256": [*context, observed.build_evidence_sha256]}
            if order >= 0:
                _record_threshold(result, index, {**row, "matchBasis": "msrc_fixed_build"}, observed)
            else:
                result.candidates[index] = [{**row, "matchBasis": "msrc_build_below_fix"}, *result.candidates.get(index, [])]

    def _distribution_rules(self, observed):
        """Select fix rules whose package manager, distribution and release come from audit evidence."""
        if not observed.source_version or not observed.sha256 or not observed.distro_evidence_sha256:
            return "", ()
        package = observed.source_package
        if observed.package_manager == "dpkg" and observed.distro_id == "debian":
            exact = self.debian.get((observed.distro_release, package), ())
            backports = self.debian.get((f"{observed.distro_release}-backports", package), ())
            return "debian", (*exact, *backports)
        if observed.package_manager == "dpkg" and observed.distro_id == "ubuntu":
            return "ubuntu", self.distribution.get(("ubuntu", observed.distro_release, package), ())
        release = rpm_release_key(observed.distro_id, observed.distro_version)
        if observed.package_manager == "rpm" and release:
            return "rpm", self.distribution.get(("rpm", release, package), ())
        return "", ()

    def _apply_distribution(self, index, observed, result):
        kind, rules = self._distribution_rules(observed)
        for rule in rules:
            order = rule.compare_installed(observed.source_version)
            if order is None:
                reason = rule.unsupported_reason(observed.source_version)
                if reason is not None:
                    result.unsupported.append({"id": rule.id, "sourcePackage": rule.package, "distributionRelease": rule.release,
                                               "installedSourceVersion": observed.source_version, "reason": reason,
                                               "inventoryEvidenceSha256": observed.sha256})
                continue
            result.checked.add(index)
            provider = "Debian" if kind == "debian" else rule.provider
            row = {"id": rule.id, "provider": provider, "fixedVersion": rule.fixed_version,
                   "sourcePackage": rule.package, "installedSourceVersion": observed.source_version,
                   "distributionRelease": rule.release, "contextEvidenceSha256": [observed.distro_evidence_sha256]}
            if rule.advisory:
                row["vendorAdvisory"] = rule.advisory
            if order >= 0:
                _record_threshold(result, index, {**row, "matchBasis": f"{kind}_fixed_threshold"}, observed)
            else:
                candidates = result.candidates.get(index, [])
                result.candidates[index] = [{**row, "matchBasis": f"{kind}_package_version"}, *candidates]
