"""Conservative CPE 2.3 applicability for signed NVD-style configurations."""
from __future__ import annotations

from dataclasses import dataclass
import re
from string import ascii_letters, digits, punctuation


_PREFIX = "cpe:2.3:"
_UNRESERVED = frozenset(ascii_letters + digits + "-._")
_ESCAPABLE = frozenset(punctuation) - frozenset("-._")
_LANGUAGE = re.compile(r"[A-Za-z]{2,3}(?:-(?:[A-Za-z]{2}|[0-9]{3}))?")
_DOTTED = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){1,7}")
_MAX_NAME = 4096
_MAX_FIELD = 512
_MAX_CONFIGURATIONS = 256
_MAX_DEPTH = 12
_MAX_EXPRESSIONS = 4096
_MAX_OBSERVATIONS = 10_000
_LOWER = ("versionStartIncluding", "versionStartExcluding")
_UPPER = ("versionEndIncluding", "versionEndExcluding")
_ProductKey = tuple[str, str, str]
_Version = tuple[int, ...]
_Bound = tuple[_Version, bool]
_Evaluation = tuple[bool | None, set[int]]


@dataclass(frozen=True, slots=True)
class _Attribute:
    kind: str
    value: str = ""


def _fields(name: str) -> tuple[str, ...]:
    parts = []
    start = position = len(_PREFIX)
    while position < len(name):
        character = name[position]
        if character == "\\":
            position += 2
            continue
        if character == ":":
            parts.append(name[start:position])
            start = position + 1
        position += 1
    parts.append(name[start:])
    if len(parts) != 11 or any(not part or len(part) > _MAX_FIELD for part in parts):
        raise ValueError("CPE 2.3 nomida 11 ta yaroqli atribut bo‘lishi kerak.")
    return tuple(parts)


def _attribute(raw: str) -> _Attribute:
    if raw == "*":
        return _Attribute("any")
    if raw == "-":
        return _Attribute("na")

    literal, prefix, suffix = [], [], []
    characters = iter(raw)
    for character in characters:
        if character in "*?":
            (suffix if literal else prefix).append(character)
            continue
        if suffix:
            raise ValueError("CPE andoza belgisi atribut boshida yoki oxirida bo‘lishi mumkin.")
        if character == "\\":
            character = next(characters, "")
            if character not in _ESCAPABLE:
                raise ValueError("CPE atributidagi himoyalangan belgi yaroqsiz.")
        elif character not in _UNRESERVED:
            raise ValueError("CPE atributidagi belgi yaroqsiz.")
        literal.append(character)

    if not literal or any(group and group != ["*"] and any(char != "?" for char in group)
                          for group in (prefix, suffix)):
        raise ValueError("CPE atributidagi andoza yaroqsiz.")
    if prefix or suffix:
        # The format recognizes these patterns; applicability does not guess their meaning.
        return _Attribute("pattern")
    return _Attribute("literal", "".join(literal).lower())


@dataclass(frozen=True, slots=True)
class CpeBinding:
    fields: tuple[str, ...]
    attributes: tuple[_Attribute, ...]

    @property
    def product_key(self) -> _ProductKey | None:
        part, vendor, product = self.attributes[:3]
        if all(attribute.kind == "literal" for attribute in (part, vendor, product)):
            return part.value, vendor.value, product.value
        return None

    @property
    def version_is_any(self) -> bool:
        return self.attributes[3].kind == "any"

    def with_version(self, version: str) -> str:
        if not self.version_is_any:
            raise ValueError("Kuzatilgan versiya faqat CPE versiya maydoni * bo‘lsa bog‘lanadi.")
        if (not isinstance(version, str) or not version or version == "-" or len(version) > _MAX_FIELD
                or any(character not in _UNRESERVED and character not in _ESCAPABLE for character in version)):
            raise ValueError("Kuzatilgan versiya CPE atributiga to‘liq bog‘lanmadi.")
        encoded = "".join(character if character in _UNRESERVED else "\\" + character for character in version)
        result = _PREFIX + ":".join((*self.fields[:3], encoded, *self.fields[4:]))
        if len(encoded) > _MAX_FIELD or len(result) > _MAX_NAME:
            raise ValueError("Kuzatilgan CPE versiyasi juda uzun.")
        return result


def compile_binding(name: object) -> CpeBinding:
    if not isinstance(name, str) or len(name) > _MAX_NAME or not name.startswith(_PREFIX):
        raise ValueError("CPE 2.3 formatidagi nom kerak.")
    fields = _fields(name)
    if fields[0].lower() not in {"a", "o", "h", "*", "-"}:
        raise ValueError("CPE qurilma yoki dastur turi yaroqsiz.")
    if fields[6] not in {"*", "-"} and _LANGUAGE.fullmatch(fields[6]) is None:
        raise ValueError("CPE til atributi yaroqsiz.")
    return CpeBinding(fields, tuple(_attribute(raw) for raw in fields))


parse_cpe = compile_binding
_ObservationIndex = dict[_ProductKey, list[tuple[int, CpeBinding]]]


def index_observations(observations: list[tuple[int, str]]) -> _ObservationIndex:
    """Parse and index the observed CPE names once for multiple advisories."""
    inventory: _ObservationIndex = {}
    if len(observations) > _MAX_OBSERVATIONS:
        return inventory
    for index, name in observations:
        if type(index) is not int or index < 0:
            continue
        try:
            binding = compile_binding(name)
        except ValueError:
            continue
        key = binding.product_key
        if key is not None:
            inventory.setdefault(key, []).append((index, binding))
    return inventory


def _numeric_version(value: str) -> _Version | None:
    if _DOTTED.fullmatch(value) is None:
        return None
    return tuple(int(component) for component in value.split("."))


@dataclass(frozen=True, slots=True)
class _VersionRange:
    lower: _Bound | None
    upper: _Bound | None
    comparable: bool
    # Why the range cannot be ordered against an observed version (``""`` when it can).
    reason: str = ""

    def undecided_reason(self, version: _Attribute) -> str | None:
        """Why ``contains`` is unknown for this version: a stable code, or None when the answer is decided."""
        if not self.comparable:
            return self.reason or "range_not_comparable"
        if self.lower is None and self.upper is None:
            return None
        numeric = _numeric_version(version.value) if version.kind == "literal" else None
        if numeric is None:
            return "version_not_numeric"
        if any(len(numeric) != len(bound[0]) for bound in (self.lower, self.upper) if bound):
            return "component_count_differs"
        return None

    def contains(self, version: _Attribute) -> bool | None:
        if not self.comparable:
            return None
        if self.lower is None and self.upper is None:
            return True
        numeric = _numeric_version(version.value) if version.kind == "literal" else None
        if numeric is None or any(len(numeric) != len(bound[0]) for bound in (self.lower, self.upper) if bound):
            return None
        if self.lower:
            value, inclusive = self.lower
            if numeric < value or (not inclusive and numeric == value):
                return False
        if self.upper:
            value, inclusive = self.upper
            if numeric > value or (not inclusive and numeric == value):
                return False
        return True


def _range(raw: dict) -> _VersionRange:
    lower_keys = [key for key in _LOWER if key in raw]
    upper_keys = [key for key in _UPPER if key in raw]
    if len(lower_keys) > 1 or len(upper_keys) > 1:
        raise ValueError("CPE versiya oralig‘ida bir chegaraning ikki turi berilgan.")
    endpoints = {}
    comparable = True
    for key in lower_keys + upper_keys:
        value = raw[key]
        if not isinstance(value, str) or not value or value != value.strip() or len(value) > 128 or not value.isprintable():
            raise ValueError("CPE versiya chegarasi yaroqsiz.")
        numeric = _numeric_version(value)
        if numeric is None:
            comparable = False
        else:
            endpoints[key] = (numeric, key.endswith("Including"))
    if not comparable:
        return _VersionRange(None, None, False, "range_bound_not_numeric")
    lower = endpoints[lower_keys[0]] if lower_keys else None
    upper = endpoints[upper_keys[0]] if upper_keys else None
    if lower and upper:
        if len(lower[0]) != len(upper[0]):
            return _VersionRange(None, None, False, "range_bounds_differ_in_length")
        if lower[0] > upper[0] or (lower[0] == upper[0] and not (lower[1] and upper[1])):
            raise ValueError("CPE versiya oralig‘i bo‘sh yoki chegaralari teskari.")
    return _VersionRange(lower, upper, True)


def _attribute_matches(expected: _Attribute, observed: _Attribute) -> bool | None:
    if expected.kind == "pattern" or observed.kind == "pattern":
        return None
    if expected.kind == "any":
        return True
    if observed.kind == "any":
        return None
    return expected == observed


@dataclass(frozen=True, slots=True)
class _Criterion:
    binding: CpeBinding
    vulnerable: bool
    versions: _VersionRange

    def _matches(self, observed: CpeBinding) -> bool | None:
        if any(attribute.kind == "pattern" for attribute in self.binding.attributes):
            return None
        fields = [_attribute_matches(expected, actual)
                  for expected, actual in zip(self.binding.attributes, observed.attributes)]
        version = observed.attributes[3]
        fields.append(self.versions.contains(version))
        if False in fields:
            return False
        if None in fields or (self.vulnerable and version.kind == "any"):
            return None
        return True

    def undecided(self, inventory: _ObservationIndex) -> dict[int, str]:
        """Observations of this criterion's product that match in every attribute except a version that cannot be ordered.

        Only a vulnerable criterion with plain (non-pattern) attributes reports; the answer for an observation is
        the reason the version bound could not be compared. It never decides a match, it only explains an unknown.
        """
        if (not self.vulnerable or self.binding.attributes[3].kind != "any"
                or any(attribute.kind == "pattern" for attribute in self.binding.attributes)):
            return {}  # an exact version in the criterion is decided by the attribute comparison itself
        found = {}
        for index, observed in inventory.get(self.binding.product_key, ()):
            others = [_attribute_matches(expected, actual)
                      for position, (expected, actual) in enumerate(zip(self.binding.attributes, observed.attributes)) if position != 3]
            version = observed.attributes[3]
            if version.kind != "literal" or any(state is not True for state in others):
                continue
            reason = self.versions.undecided_reason(version)
            if reason is not None:
                found[index] = reason
        return found

    def evaluate(self, inventory: _ObservationIndex, negate: bool) -> _Evaluation:
        # Only observations of this product can provide evidence about a mismatch.
        observations = inventory.get(self.binding.product_key, ())
        if not observations:
            return None, set()
        supported = set()
        unknown = False
        for index, binding in observations:
            state = self._matches(binding)
            if state is True:
                supported.add(index)
            elif state is None:
                unknown = True
        if supported:
            return (False, set()) if negate else (True, supported if self.vulnerable else set())
        # A disjoint observation on this host leaves the absence of other
        # installed instances unproven. Only direct matches settle negation.
        if unknown or negate:
            return None, set()
        return False, set()


@dataclass(frozen=True, slots=True)
class _Group:
    operator: str | None
    negate: bool
    members: tuple[_Criterion | _Group, ...]

    def undecided(self, inventory: _ObservationIndex) -> dict[int, str]:
        """Version-ordering obstacles that alone keep this group from a decision, by observation index.

        Nothing is reported under negation, and in an AND group (or one without an operator) nothing is reported
        when any member is false or unknown for a reason other than an unorderable version: an unsettled
        platform condition must not be hidden behind a version reason.
        """
        if self.negate:
            return {}
        found: dict[int, str] = {}
        and_like = self.operator != "OR"
        for member in self.members:
            reasons = member.undecided(inventory)
            state, _ = member.evaluate(inventory, False)
            if and_like and (state is False or (state is None and not reasons)):
                return {}
            for index, reason in reasons.items():
                found.setdefault(index, reason)
        return found

    def evaluate(self, inventory: _ObservationIndex, negate: bool = False) -> _Evaluation:
        effective_negation = negate != self.negate
        require_all = (self.operator == "AND") != effective_negation
        supported = set()
        any_true = any_false = unknown = False
        for member in self.members:
            state, indices = member.evaluate(inventory, effective_negation)
            if state is False:
                if require_all and self.operator is not None:
                    return False, set()
                any_false = True
            elif state is True:
                any_true = True
                supported.update(indices)
            else:
                unknown = True
        if self.operator is None:
            # An omitted root operator proves only a result shared by AND and OR.
            return (None, set()) if unknown or (any_true and any_false) else (any_true, supported)
        if unknown and (require_all or not any_true):
            return None, set()
        return require_all or any_true, supported


@dataclass(frozen=True, slots=True)
class CompiledConfigurations:
    groups: tuple[_Group, ...]
    product_keys: frozenset[_ProductKey]

    def match(self, observations: list[tuple[int, str]]) -> set[int]:
        return self.match_index(index_observations(observations))

    def match_index(self, inventory: _ObservationIndex) -> set[int]:
        return self.match_detail(inventory)[0]

    def match_detail(self, inventory: _ObservationIndex) -> tuple[set[int], dict[int, str]]:
        """``(matched, undecided)``: matched observations as before, and for configurations that stayed unknown the
        observations whose only obstacle was a version bound that cannot be ordered, with a stable reason code."""
        matched: set[int] = set()
        undecided: dict[int, str] = {}
        for group in self.groups:
            truth, supporting = group.evaluate(inventory)
            if truth is True:
                matched.update(supporting)
            elif truth is None:
                for index, reason in group.undecided(inventory).items():
                    undecided.setdefault(index, reason)
        return matched, {index: reason for index, reason in undecided.items() if index not in matched}


@dataclass(slots=True)
class _Compiler:
    product_keys: set[_ProductKey]
    expressions: int = 0

    def count(self, amount: int) -> None:
        self.expressions += amount
        if self.expressions > _MAX_EXPRESSIONS:
            raise ValueError("CPE shartlari soni chegaradan oshdi.")

    def criterion(self, raw: object) -> _Criterion:
        allowed = {"criteria", "vulnerable", "matchCriteriaId", *_LOWER, *_UPPER}
        if not isinstance(raw, dict) or raw.keys() - allowed or type(raw.get("vulnerable")) is not bool:
            raise ValueError("CPE moslik sharti yaroqsiz.")
        if "matchCriteriaId" in raw:
            identifier = raw["matchCriteriaId"]
            if not isinstance(identifier, str) or not identifier.strip() or len(identifier) > 128:
                raise ValueError("CPE moslik sharti identifikatori yaroqsiz.")
        binding = compile_binding(raw.get("criteria"))
        if raw["vulnerable"] and binding.product_key is not None:
            self.product_keys.add(binding.product_key)
        return _Criterion(binding, raw["vulnerable"], _range(raw))

    def group(self, raw: object, depth: int, *, root: bool = False) -> _Group:
        allowed = {"operator", "negate", "nodes"} if root else {"operator", "negate", "cpeMatch", "children"}
        if not isinstance(raw, dict) or raw.keys() - allowed or depth > _MAX_DEPTH:
            raise ValueError("CPE shartlari guruhi yaroqsiz yoki ichma-ichlik chegarasidan oshdi.")
        operator = raw.get("operator")
        negate = raw.get("negate", False)
        criteria = raw.get("cpeMatch", [])
        children = raw.get("nodes" if root else "children", [])
        if ((operator not in ("AND", "OR") and not (root and "operator" not in raw))
                or type(negate) is not bool or not isinstance(criteria, list)
                or not isinstance(children, list) or not (criteria or children)):
            raise ValueError("CPE shartlari uchun yaroqli AND yoki OR guruhi kerak.")
        self.count(1 + len(criteria))
        members = tuple(self.criterion(raw_criterion) for raw_criterion in criteria)
        return _Group(operator, negate, members + tuple(self.group(child, depth + 1) for child in children))


def compile_configurations(raw: object) -> CompiledConfigurations:
    if not isinstance(raw, list) or len(raw) > _MAX_CONFIGURATIONS:
        raise ValueError("CPE konfiguratsiyalari chegaralangan ro‘yxat bo‘lishi kerak.")
    compiler = _Compiler(set())
    groups = tuple(compiler.group(configuration, 0, root=True) for configuration in raw)
    return CompiledConfigurations(groups, frozenset(compiler.product_keys))
