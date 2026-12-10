#!/usr/bin/env python3
r"""SEC-17: a CycloneDX 1.6 software bill of materials of ARKON Desktop, built from the files the product is built from. Standard library only, no network.

    python scripts/generate_sbom.py                 writes docs/SBOM.source.cdx.json
    python scripts/generate_sbom.py --check         exits 1 when that file is not what the inputs say now (a lock, a font or the version changed)
    python scripts/generate_sbom.py --output x.json --use-installed    also reads licences from the Python environment running this script

What goes in
  * the bundled CPython runtime (version, URL and SHA-256 of the pinned embeddable archive, from ``scripts/package_portable.py``);
  * every pinned Python distribution of ``requirements-windows.lock`` (runtime, ``scope: required``) and of ``requirements-build-windows.lock`` /
    ``requirements-bootstrap-windows.lock`` (build tools, ``scope: excluded``): name, version, purl, the accepted artifact SHA-256 values of the lock, whether the
    requirement is direct, and the dependency edges (the lock's ``# via`` lines);
  * the JavaScript side: ``package.json`` dependencies (none today), and the vendored font files of ``assets/fonts`` with their hashes and licences;
  * licences. The licence of a Python distribution comes from ``docs/SBOM.cdx.json`` (assembled from the wheels' own metadata by
    ``scripts/package_portable.py``) or from the wheel metadata recorded in ``docs/WINDOWS_RUNTIME_PROVENANCE.json`` when they name the same version; with
    ``--use-installed`` the metadata of the running environment fills the rest. A component whose licence no source names stays without one and is listed in
    ``arkon:componentsWithoutLicence`` - it is never guessed, and a declared licence is never "improved" from the licence text.

What it does not cover (also written into the file): third-party JavaScript that lives inside Python wheels (for example the front-end libraries NiceGUI ships),
the Windows host, .NET and WebView2. Those are listed under ``arkon:notEnumerated``; the packaged ``docs/SBOM.cdx.json`` says the same.

The output has no timestamp unless ``SOURCE_DATE_EPOCH`` is set or ``--timestamp`` is given, and the serial number is derived from the content, so the same inputs
always give the same file and ``--check`` can tell a stale one from a current one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
from uuid import NAMESPACE_URL, uuid5

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = Path("docs") / "SBOM.source.cdx.json"
RUNTIME_LOCK = "requirements-windows.lock"
BUILD_LOCKS = ("requirements-build-windows.lock", "requirements-bootstrap-windows.lock")
DIRECT_FILES = ("requirements-native.txt", "requirements.txt")
PACKAGED_SBOM = Path("docs") / "SBOM.cdx.json"
NOT_ENUMERATED = ("Third-party JavaScript inside Python wheels (for example NiceGUI's front-end libraries), the Windows host, .NET, WebView2 and the browser are not "
                  "enumerated here. Node.js is a build tool only: the product has no npm dependencies.")
FONT_LICENCES = {  # file name prefix -> (SPDX id, licence file shipped next to the fonts)
    "Inter": ("OFL-1.1", "Inter-LICENSE.txt"), "JetBrainsMono": ("OFL-1.1", "JetBrainsMono-LICENSE.txt"),
    "Rajdhani": ("OFL-1.1", "Rajdhani-LICENSE.txt"), "OpenSans": ("Apache-2.0", "OpenSans-LICENSE.txt"),
}
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s\\;]+)(?:\s*\\)?\s*$")
HASH = re.compile(r"^\s+--hash=sha256:([0-9a-f]{64})(?:\s*\\)?\s*$")
VIA_ONE = re.compile(r"^\s+# via (.+?)\s*$")
VIA_ITEM = re.compile(r"^\s+#\s{3}(\S.*?)\s*$")


class SbomError(ValueError):
    """The inputs cannot be turned into an honest bill of materials."""


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_lock(text, label="lock"):
    """``name==version`` pins with their SHA-256 values and ``# via`` parents. Only pinned, hashed entries are accepted: anything else is an error, because a
    loose line is a dependency the bill would not describe."""
    entries, current, collecting = {}, None, False
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            collecting = False
            continue
        if line.startswith(("-r ", "-c ")):
            continue  # an include of another file, read separately
        pin = PIN.match(line)
        if pin:
            name = canonical(pin.group(1))
            if name in entries:
                raise SbomError(f"{label}:{number}: «{name}» is pinned twice.")
            current = entries[name] = {"name": name, "version": pin.group(2), "hashes": [], "via": [], "direct": False}
            collecting = False
            continue
        if current is None:
            raise SbomError(f"{label}:{number}: unsupported line before the first pin.")
        digest = HASH.match(line)
        if digest:
            current["hashes"].append(digest.group(1))
            collecting = False
            continue
        one = VIA_ONE.match(line)
        if one:
            _add_via(current, one.group(1))
            collecting = False
            continue
        if re.match(r"^\s+# via\s*$", line):
            collecting = True
            continue
        item = VIA_ITEM.match(line)
        if item and collecting:
            _add_via(current, item.group(1))
            continue
        if line.lstrip().startswith("#"):
            collecting = False
            continue
        raise SbomError(f"{label}:{number}: unsupported lock syntax; only pinned, hashed entries are accepted.")
    for entry in entries.values():
        if not entry["hashes"]:
            raise SbomError(f"{label}: «{entry['name']}» has no SHA-256 hash; an unverifiable artifact is not accepted.")
        entry["hashes"] = sorted(set(entry["hashes"]))
        entry["via"] = sorted(set(entry["via"]))
    return entries


def _add_via(entry, value):
    if value.startswith("-r ") or value.startswith("-c "):
        entry["direct"] = True
        return
    entry["via"].append(canonical(value))


def parse_direct(text):
    names = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:==|>=|<=|~=|!=|<|>|$)", line)
        if match and not line.startswith("-"):
            names.add(canonical(match.group(1)))
    return names


def load_runtime_constants(root=ROOT):
    """The pinned CPython archive, read from the packager's source text (never imported or run)."""
    source = (Path(root) / "scripts" / "package_portable.py").read_text(encoding="utf-8")
    found = {}
    for key in ("PYTHON_VERSION", "PYTHON_SHA256", "PYTHON_URL"):
        match = re.search(rf'^{key}\s*=\s*"([^"]+)"', source, re.M)
        if not match:
            raise SbomError(f"scripts/package_portable.py does not define {key}.")
        found[key] = match.group(1)
    if not re.fullmatch(r"[0-9a-f]{64}", found["PYTHON_SHA256"]):
        raise SbomError("PYTHON_SHA256 is not a SHA-256 value.")
    return found


def reviewed_licences(root=ROOT):
    """name -> version -> licences taken from the packaged SBOM (made from the wheels' own metadata); {} when that file is missing or unreadable."""
    path = Path(root) / PACKAGED_SBOM
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    table = {}
    for component in document.get("components", []) if isinstance(document, dict) else []:
        if isinstance(component, dict) and component.get("licenses") and component.get("purl", "").startswith("pkg:pypi/"):
            table.setdefault(canonical(str(component.get("name", ""))), {})[str(component.get("version", ""))] = component["licenses"]
    return table


def provenance_licences(root=ROOT):
    """name -> version -> licences read from the wheel metadata the packager recorded in ``docs/WINDOWS_RUNTIME_PROVENANCE.json`` (declared expression, licence
    field or the ``License ::`` classifiers; several classifiers stay several licences). Nothing is inferred from licence texts."""
    try:
        document = json.loads((Path(root) / "docs" / "WINDOWS_RUNTIME_PROVENANCE.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    table = {}
    for package in document.get("packages", []) if isinstance(document, dict) else []:
        if not isinstance(package, dict) or not package.get("name") or not package.get("version"):
            continue
        if package.get("licenseExpression"):
            found = [{"expression": str(package["licenseExpression"])}]
        elif package.get("licenseField") and len(str(package["licenseField"]).splitlines()) == 1:
            found = [{"license": {"name": str(package["licenseField"])[:250]}}]
        else:
            names = [str(item).split("::")[-1].strip() for item in package.get("licenseClassifiers") or [] if str(item).startswith("License ::")]
            found = [{"license": {"name": name}} for name in names if name and name.upper() != "UNKNOWN"]
        if found:
            table.setdefault(canonical(str(package["name"])), {})[str(package["version"])] = found
    return table


def installed_licence(name, version):
    """The licence the running environment's own metadata names for this exact version, or None (``--use-installed`` only)."""
    from importlib import metadata
    try:
        distribution = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return None
    if distribution.version != version:
        return None
    meta = distribution.metadata
    expression = meta.get("License-Expression")
    if expression:
        return [{"expression": expression.strip()}]
    field = (meta.get("License") or "").strip()
    if field and field.upper() != "UNKNOWN" and len(field.splitlines()) == 1:
        return [{"license": {"name": field[:250]}}]
    return None


def font_components(root=ROOT):
    folder = Path(root) / "assets" / "fonts"
    components = []
    if not folder.is_dir():
        return components
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".woff2", ".woff", ".ttf", ".otf"}:
            continue
        family = next((prefix for prefix in sorted(FONT_LICENCES, key=len, reverse=True) if path.name.startswith(prefix)), None)
        item = {"type": "file", "bom-ref": f"file:assets/fonts/{path.name}", "name": f"assets/fonts/{path.name}", "scope": "required",
                "hashes": [{"alg": "SHA-256", "content": sha256_file(path)}]}
        if family:
            spdx, licence_file = FONT_LICENCES[family]
            item["licenses"] = [{"license": {"id": spdx}}]
            item["properties"] = [{"name": "arkon:licenseFile", "value": f"assets/fonts/{licence_file}"}]
            if not (folder / licence_file).is_file():
                raise SbomError(f"The licence file assets/fonts/{licence_file} of {path.name} is missing.")
        else:
            item["properties"] = [{"name": "arkon:licenseSource", "value": "unknown"}]
        components.append(item)
    return components


def js_components(root=ROOT):
    """``package.json`` dependencies. The product has none; a dependency added later appears here, without licence data it cannot know."""
    try:
        package = json.loads((Path(root) / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SbomError(f"package.json cannot be read: {error}") from error
    components = []
    for scope, key in (("required", "dependencies"), ("excluded", "devDependencies")):
        for name, spec in sorted((package.get(key) or {}).items()):
            version = re.sub(r"^[\^~=v]+", "", str(spec))
            components.append({"type": "library", "bom-ref": f"pkg:npm/{name}@{version}", "purl": f"pkg:npm/{name}@{version}", "name": name, "version": version, "scope": scope,
                               "properties": [{"name": "arkon:versionSpec", "value": str(spec)}, {"name": "arkon:licenseSource", "value": "unknown"}]})
    return components, package


def build(root=ROOT, use_installed=False, timestamp=None):
    root = Path(root)
    runtime_text = (root / RUNTIME_LOCK).read_text(encoding="utf-8")
    runtime = parse_lock(runtime_text, RUNTIME_LOCK)
    build_tools = {}
    for name in BUILD_LOCKS:
        path = root / name
        if path.is_file():
            for key, value in parse_lock(path.read_text(encoding="utf-8"), name).items():
                build_tools.setdefault(key, value)
    for key in set(runtime) & set(build_tools):
        if runtime[key]["version"] != build_tools[key]["version"]:
            raise SbomError(f"«{key}» is pinned to {runtime[key]['version']} for the runtime and {build_tools[key]['version']} for the build.")
        build_tools.pop(key)  # it ships; the runtime entry stands
    direct = set()
    for name in DIRECT_FILES:
        if (root / name).is_file():
            direct |= parse_direct((root / name).read_text(encoding="utf-8"))
    for entry in runtime.values():
        entry["direct"] = entry["direct"] or entry["name"] in direct
    constants = load_runtime_constants(root)
    version = re.search(r'__version__\s*=\s*"([^"]+)"', (root / "backend" / "arkon" / "__init__.py").read_text(encoding="utf-8"))
    if not version:
        raise SbomError("backend/arkon/__init__.py has no __version__.")
    app_ref = f"pkg:generic/arkon-desktop@{version.group(1)}"
    reviewed, declared = reviewed_licences(root), provenance_licences(root)
    without_licence = []
    components = []
    cpython_ref = f"pkg:generic/cpython@{constants['PYTHON_VERSION']}?arch=amd64&os=windows"
    components.append({"type": "application", "bom-ref": cpython_ref, "name": "CPython embeddable runtime", "version": constants["PYTHON_VERSION"], "scope": "required",
                       "hashes": [{"alg": "SHA-256", "content": constants["PYTHON_SHA256"]}],
                       "externalReferences": [{"type": "distribution", "url": constants["PYTHON_URL"]}], "licenses": [{"license": {"id": "PSF-2.0"}}],
                       "properties": [{"name": "arkon:role", "value": "bundled runtime (Windows x64 portable)"}]})
    for scope, group in (("required", runtime), ("excluded", build_tools)):
        for name in sorted(group):
            entry = group[name]
            ref = f"pkg:pypi/{name}@{entry['version']}"
            component = {"type": "library", "bom-ref": ref, "purl": ref, "name": name, "version": entry["version"], "scope": scope,
                         "properties": [{"name": "arkon:lockSha256", "value": json.dumps(entry["hashes"])}, {"name": "arkon:direct", "value": str(bool(entry["direct"])).lower()},
                                        {"name": "arkon:lockFile", "value": RUNTIME_LOCK if scope == "required" else "build lock"}]}
            licences, source = reviewed.get(name, {}).get(entry["version"]), "packaged-sbom"
            if licences is None:
                licences, source = declared.get(name, {}).get(entry["version"]), "wheel-metadata"
            if licences is None and use_installed:
                licences, source = installed_licence(name, entry["version"]), "installed-metadata"
            if licences:
                component["licenses"] = licences
                component["properties"].append({"name": "arkon:licenseSource", "value": source})
            else:
                component["properties"].append({"name": "arkon:licenseSource", "value": "unknown"})
                without_licence.append(f"{name}=={entry['version']}")
            components.append(component)
    scripts, package = js_components(root)
    components.extend(scripts)
    without_licence.extend(f"{item['name']}@{item['version']}" for item in scripts)
    for item in font_components(root):
        components.append(item)
        if item["properties"][0]["value"] == "unknown":
            without_licence.append(item["name"])
    refs = {item["bom-ref"] for item in components}
    if len(refs) != len(components):
        raise SbomError("Two components share one bom-ref.")
    dependencies = [{"ref": app_ref, "dependsOn": sorted([cpython_ref] + [f"pkg:pypi/{name}@{entry['version']}" for name, entry in runtime.items() if entry["direct"]]
                                                         + [item["bom-ref"] for item in scripts if item.get("scope") == "required"])}]
    children = {name: [] for name in runtime}
    for name, entry in runtime.items():
        for parent in entry["via"]:
            if parent in runtime:
                children[parent].append(f"pkg:pypi/{name}@{entry['version']}")
    for name in sorted(runtime):
        dependencies.append({"ref": f"pkg:pypi/{name}@{runtime[name]['version']}", "dependsOn": sorted(set(children[name]))})
    inputs = {name: sha256_file(root / name) for name in (RUNTIME_LOCK, *BUILD_LOCKS, *DIRECT_FILES, "package.json", "scripts/package_portable.py") if (root / name).is_file()}
    properties = [{"name": "arkon:scope", "value": "Bundled CPython, pinned Python distributions (runtime and build), vendored fonts, package.json dependencies."},
                  {"name": "arkon:notEnumerated", "value": NOT_ENUMERATED},
                  {"name": "arkon:inputs", "value": json.dumps(inputs, sort_keys=True)},
                  {"name": "arkon:componentsWithoutLicence", "value": json.dumps(sorted(without_licence))},
                  {"name": "arkon:npmDependencies", "value": str(len(scripts))},
                  {"name": "arkon:generatedFrom", "value": "scripts/generate_sbom.py (source files, not a built package; see docs/SBOM.cdx.json for the packaged one)"}]
    metadata = {"tools": {"components": [{"type": "application", "name": "ARKON generate_sbom.py", "version": "1"}]},
                "component": {"type": "application", "bom-ref": app_ref, "name": "ARKON Desktop", "version": version.group(1), "purl": app_ref}, "properties": properties}
    if timestamp:
        metadata["timestamp"] = timestamp
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": metadata, "components": components, "dependencies": dependencies}
    seed = json.dumps({key: document[key] for key in ("components", "dependencies")}, sort_keys=True)
    document["serialNumber"] = "urn:uuid:" + str(uuid5(NAMESPACE_URL, "arkon-sbom:" + hashlib.sha256(seed.encode()).hexdigest()))
    return {key: document[key] for key in ("bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies")}


def render(document):
    return json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def validate(document):
    """The structural rules of the CycloneDX 1.6 JSON this tool writes; returns a list of problems (empty = fine)."""
    problems = []
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        problems.append("bomFormat/specVersion")
    if not re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", str(document.get("serialNumber", ""))):
        problems.append("serialNumber")
    refs = set()
    for component in [document.get("metadata", {}).get("component", {})] + list(document.get("components", [])):
        for key in ("type", "name", "bom-ref"):
            if not component.get(key):
                problems.append(f"component without {key}: {component.get('name')}")
        if component.get("bom-ref") in refs:
            problems.append(f"duplicate bom-ref {component.get('bom-ref')}")
        refs.add(component.get("bom-ref"))
        for item in component.get("hashes", []):
            if item.get("alg") != "SHA-256" or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("content", ""))):
                problems.append(f"bad hash on {component.get('name')}")
        if str(component.get("purl", "")).startswith("pkg:") and not re.fullmatch(r"pkg:[a-z]+/[^@\s]+@[^\s]+", component["purl"]):
            problems.append(f"bad purl on {component.get('name')}")
    for edge in document.get("dependencies", []):
        if edge.get("ref") not in refs or any(target not in refs for target in edge.get("dependsOn", [])):
            problems.append(f"dependency edge points nowhere: {edge.get('ref')}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write or check the source CycloneDX SBOM of ARKON Desktop.")
    parser.add_argument("--root", default=str(ROOT), help="project root (default: this checkout)")
    parser.add_argument("--output", default=None, help=f"file to write (default {DEFAULT_OUTPUT})")
    parser.add_argument("--check", action="store_true", help="do not write; exit 1 when the file is not current")
    parser.add_argument("--use-installed", action="store_true", help="also read licences from the Python environment running this script")
    parser.add_argument("--timestamp", action="store_true", help="add a timestamp (also taken from SOURCE_DATE_EPOCH)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    output = Path(args.output) if args.output else root / DEFAULT_OUTPUT
    stamp = None
    if os.environ.get("SOURCE_DATE_EPOCH", "").isdigit():
        stamp = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    elif args.timestamp:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        document = build(root, use_installed=args.use_installed, timestamp=stamp)
    except (SbomError, OSError) as error:
        print(f"SBOM could not be built: {error}", file=sys.stderr)
        return 2
    problems = validate(document)
    if problems:
        print("SBOM is not valid CycloneDX: " + "; ".join(problems), file=sys.stderr)
        return 2
    text = render(document)
    if args.check:
        try:
            current = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print(f"{output} is missing or unreadable; run: python scripts/generate_sbom.py", file=sys.stderr)
            return 1
        if stamp is None and isinstance(current, dict):
            current.get("metadata", {}).pop("timestamp", None)
        if current != document:
            print(f"{output} is out of date; run: python scripts/generate_sbom.py", file=sys.stderr)
            return 1
        print(f"{output} is current ({len(document['components'])} components).")
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8", newline="\n")
    missing = json.loads(next(item["value"] for item in document["metadata"]["properties"] if item["name"] == "arkon:componentsWithoutLicence"))
    print(f"Wrote {output} ({len(document['components'])} components; {len(missing)} without a reviewed licence).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
