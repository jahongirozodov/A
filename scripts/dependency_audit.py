#!/usr/bin/env python3
r"""SEC-18: check the dependencies named by an ARKON SBOM against a local advisory file. Standard library only; it never connects anywhere.

    python scripts/dependency_audit.py --advisories advisories/pypi.json
    python scripts/dependency_audit.py --advisories advisories/ --sbom docs/SBOM.source.cdx.json --max-age-days 30 --json audit.json

The advisory data is brought in by the operator (see docs/SBOM_AND_ADVISORIES.md): one file or a folder of files in the OSV schema
(https://ossf.github.io/osv-schema/), as a single advisory object, a list of them, or an object ``{"generatedAt": "...", "advisories": [...]}``. ``generatedAt`` is the
day the data was exported; without it the newest ``modified`` of the advisories is used.

Verdicts and exit codes
  vulnerable        (1)  at least one component version is inside an advisory's affected versions or ranges;
  inconclusive      (2)  nothing vulnerable was found, but the check cannot say "nothing is known": no advisory data, unreadable files, no PyPI advisories, data older than
                         ``--max-age-days`` or of unknown age, a version or range this tool cannot compare;
  no_known_advisories (0)  every checked component was compared and none matched. This means "not listed in the supplied data on that day", never "secure".

A component is ``no_match`` only when its version and every candidate range were compared. An unparseable version, an unsupported range or an advisory that is not
understood makes it ``unknown``, and unknown is never reported as clean. What the tool cannot check (the bundled CPython, fonts, JavaScript inside wheels, the
operating system) is listed under ``notCovered``; coverage is reported next to the verdict, never folded into it.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SBOM = Path("docs") / "SBOM.source.cdx.json"
NOT_COVERED = ("The bundled CPython runtime is not matched by this checker; follow the python.org security announcements for its version.",
               "Vendored font files are checked for licence, not for vulnerabilities.",
               "JavaScript inside Python wheels, the Windows host, .NET and WebView2 are not enumerated by the SBOM and so are not checked.")
INFINITY = float("inf")


class AuditError(ValueError):
    """The inputs cannot be read as asked."""


# ---- versions (PEP 440 subset) -------------------------------------------------------------------------------------------------------------------------------

_VERSION = re.compile(r"""^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$""", re.X)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def parse_version(text):
    """A sort key for a PEP 440 version, or None when the text is not one this tool understands (never guessed)."""
    match = _VERSION.match(str(text).strip().lower()) if isinstance(text, str) else None
    if not match:
        return None
    release = [int(part) for part in match.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre_letter = match.group("pre_l")
    post = match.group("post_n1") is not None or match.group("post_l") is not None
    dev = match.group("dev_l") is not None
    if pre_letter:
        pre = (_PRE[pre_letter], int(match.group("pre_n") or 0))
    elif dev and not post:
        pre = (-1, 0)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (INFINITY, 0)
    post_number = -1 if not post else int(match.group("post_n1") or match.group("post_n2") or 0)
    dev_number = INFINITY if not dev else int(match.group("dev_n") or 0)
    return (int(match.group("epoch") or 0), tuple(release), pre, post_number, dev_number)


def canonical(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()


# ---- advisories -------------------------------------------------------------------------------------------------------------------------------------------------

def _entries(value):
    if isinstance(value, list):
        return value, {}
    if isinstance(value, dict):
        for key in ("advisories", "vulns", "vulnerabilities"):
            if isinstance(value.get(key), list):
                return value[key], {name: value[name] for name in ("generatedAt", "source") if name in value}
        if "id" in value:
            return [value], {}
    raise AuditError("not an OSV advisory, a list of them, or an object with an «advisories» list")


def load_advisories(location):
    """(advisories, header, problems). Every file that cannot be read becomes a problem, never an empty success."""
    path = Path(location)
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    advisories, header, problems = [], {}, []
    if not files or not any(item.is_file() for item in files):
        return [], {}, [f"{location}: no advisory file found"]
    for item in files:
        try:
            value = json.loads(item.read_text(encoding="utf-8"))
            entries, meta = _entries(value)
        except (OSError, ValueError, AuditError) as error:
            problems.append(f"{item.name}: {error}")
            continue
        for key, content in meta.items():
            if key == "generatedAt":
                parsed = parse_time(content)
                if parsed is None:
                    problems.append(f"{item.name}: generatedAt is not an ISO date")
                elif "generatedAt" not in header or parsed < header["generatedAt"]:
                    header["generatedAt"] = parsed  # the oldest file decides how fresh the whole set is
            else:
                header.setdefault(key, content)
        advisories.extend(entry for entry in entries)
    return advisories, header, problems


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def freshness(advisories, header):
    if "generatedAt" in header:
        value = header["generatedAt"]
        return value if isinstance(value, datetime) else parse_time(value)  # an unreadable date is an unknown age, never a fresh one
    stamps = [parse_time(item.get("modified")) for item in advisories if isinstance(item, dict)]
    stamps = [stamp for stamp in stamps if stamp]
    return max(stamps) if stamps else None


def _intervals(ranges):
    """OSV ranges -> list of (lower, upper, upper_inclusive) as version keys, or None when a range is not understood."""
    result = []
    for entry in ranges:
        if not isinstance(entry, dict) or entry.get("type") not in {"ECOSYSTEM", "SEMVER"}:
            return None
        start, lower = None, None
        for event in entry.get("events") or []:
            if not isinstance(event, dict) or len(event) != 1:
                return None
            (kind, value), = event.items()
            if kind == "introduced":
                lower = (0, ((0,)), (-2, 0), -1, 0) if value == "0" else parse_version(value)
                if lower is None:
                    return None
                start = lower
            elif kind in {"fixed", "last_affected"}:
                upper = parse_version(value)
                if upper is None or start is None:
                    return None
                result.append((start, upper, kind == "last_affected"))
                start = None
            elif kind != "limit":
                return None
        if start is not None:
            result.append((start, None, False))  # introduced and never fixed
    return result


def judge(version_text, advisory_entry):
    """('affected'|'clear'|'unknown', reason) for one ``affected`` item of an advisory and one concrete version."""
    version = parse_version(version_text)
    if version is None:
        return "unknown", f"version «{version_text}» is not a PEP 440 version this tool can compare"
    listed = advisory_entry.get("versions") or []
    if listed and any(parse_version(item) == version for item in listed if isinstance(item, str)):
        return "affected", "listed version"
    ranges = advisory_entry.get("ranges") or []
    if not ranges:
        if listed:
            return "clear", ""
        return "unknown", "the advisory names no versions and no ranges"
    intervals = _intervals(ranges)
    if intervals is None:
        return "unknown", "the advisory uses a range type or event this tool does not compare"
    for lower, upper, inclusive in intervals:
        if version >= lower and (upper is None or version < upper or (inclusive and version == upper)):
            return "affected", "inside an affected range"
    return "clear", ""


def fixed_versions(advisory_entry):
    found = []
    for entry in advisory_entry.get("ranges") or []:
        for event in entry.get("events") or [] if isinstance(entry, dict) else []:
            if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                found.append(event["fixed"])
    return found


def components_of(sbom):
    result = []
    for component in sbom.get("components", []) if isinstance(sbom, dict) else []:
        if isinstance(component, dict) and str(component.get("purl", "")).startswith("pkg:pypi/"):
            result.append({"name": canonical(component.get("name", "")), "version": str(component.get("version", "")), "scope": component.get("scope", "required"),
                           "ref": component.get("bom-ref")})
    return result


def audit(sbom, advisories, header=None, problems=(), *, max_age_days=45, accept_undated=False, include_build=False, now=None):
    header = header or {}
    now = now or datetime.now(timezone.utc)
    reasons = list(problems)
    by_package, withdrawn, other_ecosystems, unreadable = {}, 0, 0, 0
    for advisory in advisories:
        if not isinstance(advisory, dict) or not isinstance(advisory.get("id"), str) or not isinstance(advisory.get("affected", []), list):
            unreadable += 1
            continue
        if advisory.get("withdrawn"):
            withdrawn += 1
            continue
        pypi = False
        for entry in advisory.get("affected", []):
            package = entry.get("package") if isinstance(entry, dict) else None
            if isinstance(package, dict) and str(package.get("ecosystem", "")).split(":")[0] == "PyPI" and package.get("name"):
                by_package.setdefault(canonical(package["name"]), []).append((advisory, entry))
                pypi = True
        if not pypi:
            other_ecosystems += 1
    if unreadable:
        reasons.append(f"{unreadable} advisory record(s) are not understood (no id or a broken «affected»)")
    if not advisories:
        reasons.append("the advisory data is empty")
    elif not by_package:
        reasons.append("the advisory data contains no PyPI advisory")
    stamp = freshness(advisories, header)
    if stamp is None:
        if not accept_undated:
            reasons.append("the age of the advisory data is unknown (no generatedAt and no modified dates)")
    elif now - stamp > timedelta(days=max_age_days):
        reasons.append(f"the advisory data is {max((now - stamp).days, 0)} days old (limit {max_age_days})")
    elif stamp - now > timedelta(days=1):
        reasons.append("the advisory data is dated in the future")
    results = []
    for component in components_of(sbom):
        if component["scope"] == "excluded" and not include_build:
            continue
        found, unknown = [], []
        for advisory, entry in by_package.get(component["name"], []):
            verdict, why = judge(component["version"], entry)
            if verdict == "affected":
                found.append({"id": advisory["id"], "aliases": [item for item in advisory.get("aliases", []) if isinstance(item, str)][:8], "fixed": fixed_versions(entry),
                              "summary": str(advisory.get("summary", ""))[:200]})
            elif verdict == "unknown":
                unknown.append({"id": advisory["id"], "reason": why})
        status = "vulnerable" if found else "unknown" if unknown else "no_match"
        results.append({"name": component["name"], "version": component["version"], "status": status, "advisories": found, "unknown": unknown})
    if not results:
        reasons.append("the SBOM names no Python distribution to check")
    unknown_components = [item for item in results if item["status"] == "unknown"]
    if unknown_components:
        reasons.append(f"{len(unknown_components)} component(s) could not be compared with every advisory")
    vulnerable = [item for item in results if item["status"] == "vulnerable"]
    verdict = "vulnerable" if vulnerable else "inconclusive" if reasons else "no_known_advisories"
    return {"verdict": verdict, "exitCode": {"vulnerable": 1, "inconclusive": 2, "no_known_advisories": 0}[verdict], "checked": len(results),
            "vulnerable": len(vulnerable), "unknown": len(unknown_components), "noMatch": sum(item["status"] == "no_match" for item in results),
            "advisoryData": {"advisories": len(advisories), "pypiPackages": len(by_package), "withdrawnIgnored": withdrawn, "otherEcosystemIgnored": other_ecosystems,
                             "generatedAt": stamp.strftime("%Y-%m-%dT%H:%M:%SZ") if stamp else None, "source": header.get("source")},
            "reasons": reasons, "components": results, "notCovered": list(NOT_COVERED),
            "meaning": "no_known_advisories means: not listed in the supplied advisory data on its date. It is not a statement that the product is secure."}


def render(report):
    lines = [f"Verdict: {report['verdict']}  (checked {report['checked']} Python distributions: {report['vulnerable']} vulnerable, {report['unknown']} unknown, "
             f"{report['noMatch']} not listed)"]
    data = report["advisoryData"]
    lines.append(f"Advisory data: {data['advisories']} advisories, {data['pypiPackages']} PyPI packages, dated {data['generatedAt'] or 'unknown'}")
    for item in report["components"]:
        if item["status"] == "vulnerable":
            for advisory in item["advisories"]:
                fix = ", fixed in " + ", ".join(advisory["fixed"]) if advisory["fixed"] else ""
                lines.append(f"  VULNERABLE {item['name']} {item['version']}: {advisory['id']}{fix}")
        elif item["status"] == "unknown":
            for entry in item["unknown"]:
                lines.append(f"  UNKNOWN    {item['name']} {item['version']}: {entry['id']}: {entry['reason']}")
    for reason in report["reasons"]:
        lines.append(f"  NOT CONCLUSIVE: {reason}")
    lines.append(report["meaning"])
    lines.extend("Not covered: " + text for text in report["notCovered"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline vulnerability check of the SBOM against a local OSV advisory file.")
    parser.add_argument("--advisories", required=True, help="an OSV JSON file or a folder of them")
    parser.add_argument("--sbom", default=str(ROOT / DEFAULT_SBOM), help=f"CycloneDX file (default {DEFAULT_SBOM})")
    parser.add_argument("--max-age-days", type=int, default=45, help="older advisory data is reported as inconclusive (default 45)")
    parser.add_argument("--accept-undated", action="store_true", help="accept data that carries no date at all (the operator vouches for its age)")
    parser.add_argument("--include-build", action="store_true", help="also check build tools (components of scope excluded)")
    parser.add_argument("--json", dest="json_out", default=None, help="also write the full report here")
    args = parser.parse_args(argv)
    try:
        sbom = json.loads(Path(args.sbom).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"SBOM cannot be read: {error}", file=sys.stderr)
        return 2
    advisories, header, problems = load_advisories(args.advisories)
    report = audit(sbom, advisories, header, problems, max_age_days=args.max_age_days, accept_undated=args.accept_undated, include_build=args.include_build)
    print(render(report))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report["exitCode"]


if __name__ == "__main__":
    sys.exit(main())
