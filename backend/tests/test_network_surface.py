"""SEC-16: the code itself is scanned for network calls and hosts nobody approved. A new networking import, a new URL host or a telemetry/analytics
library makes this test fail until the addition is reviewed and listed here on purpose."""
from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
APP = sorted((ROOT / "backend" / "arkon").glob("*.py"))

# Modules that may open connections or speak a network protocol, and why. Each one is bound by scope checks in the engine and by the egress guard.
NETWORK_MODULES = {
    "socket": {"collectors.py": "TCP probes of the audited host", "connection_errors.py": "error classification", "engine.py": "gethostname() only",
               "local_networks.py": "address-family constants", "network.py": "port and TLS checks", "netsource.py": "the one place that connects with the chosen source address",
               "onvif.py": "ONVIF read", "restconf_acl.py": "RESTCONF read", "scope.py": "hostname resolution of the approved scope", "tls_versions.py": "TLS probing",
               "egress.py": "the guard itself"},
    "ssl": {"collectors.py", "connection_errors.py", "network.py", "onvif.py", "onvif_extended.py", "restconf_acl.py", "tls_versions.py"},
    "http.client": {"onvif.py", "onvif_extended.py", "restconf_acl.py"},
    "subprocess": {"collectors.py": "PowerShell WinRM read", "nuclei_adapter.py": "the reviewed Nuclei binary", "software_update.py": "import check of an update, by this interpreter"},
}
NETWORK_MODULES = {library: set(value) for library, value in NETWORK_MODULES.items()}
# Libraries that exist to talk to the internet or to report usage: none may be imported by the application, ever.
FORBIDDEN = {"requests", "httpx", "aiohttp", "urllib3", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc", "websocket", "websockets", "pycurl",
             "sentry_sdk", "raven", "rollbar", "bugsnag", "newrelic", "datadog", "posthog", "mixpanel", "segment", "analytics", "amplitude", "opentelemetry",
             "google.analytics", "firebase_admin", "boto3", "azure", "pymongo", "redis", "psycopg2", "mysql", "paho"}
# Hosts that may appear in the code as literals: XML namespaces and identifiers (never contacted), loopback, and the issuer-only tool module.
URL_HOSTS = {"www.onvif.org", "docs.oasis-open.org", "www.w3.org", "127.0.0.1", "localhost", "example.invalid", "example.com", "security-tracker.debian.org"}
ISSUER_ONLY = {"debian_backports.py"}


def imported(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module
            for alias in node.names:
                yield node.module + "." + alias.name


class ImportSurfaceTests(unittest.TestCase):
    def test_no_internet_or_telemetry_library_is_imported_anywhere_in_the_application(self):
        offenders = []
        for path in APP + [ROOT / "run_arkon.py"]:
            for name in imported(ast.parse(path.read_text("utf-8"))):
                head = name.split(".")[0]
                if head in FORBIDDEN or name in FORBIDDEN:
                    offenders.append((path.name, name))
        self.assertEqual(offenders, [], "an internet or telemetry library was imported")

    def test_networking_modules_are_used_only_where_they_were_reviewed(self):
        found = {library: set() for library in NETWORK_MODULES}
        for path in APP:
            for name in imported(ast.parse(path.read_text("utf-8"))):
                for library in NETWORK_MODULES:
                    if name == library or name.startswith(library + "."):
                        if library == "http.client" or name.split(".")[0] != "http":
                            found[library].add(path.name)
        for library, files in found.items():
            self.assertLessEqual(files, NETWORK_MODULES[library], f"{library} is imported by a module that was not reviewed: {sorted(files - NETWORK_MODULES[library])}")

    def test_urllib_request_is_used_only_for_its_header_parsers_never_to_open_a_url(self):
        for path in APP:
            tree = ast.parse(path.read_text("utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "urllib.request":
                    self.assertTrue({alias.name for alias in node.names} <= {"parse_http_list", "parse_keqv_list"}, path.name)
                if isinstance(node, ast.Import) and any(alias.name.startswith("urllib.request") for alias in node.names):
                    self.fail(f"{path.name} imports urllib.request as a module")
            self.assertNotIn("urlopen", path.read_text("utf-8"), path.name)

    def test_webbrowser_is_only_asked_to_open_the_loopback_address(self):
        source = (ROOT / "run_arkon.py").read_text("utf-8")
        self.assertEqual(len(re.findall(r"webbrowser\.open", source)), 1)
        self.assertIn('url = f"http://127.0.0.1:{port}/"', source)
        for path in APP:
            self.assertNotIn("webbrowser", path.read_text("utf-8"), path.name)

    def test_the_issuer_only_module_is_not_part_of_the_running_application(self):
        for path in APP:
            if path.name in ISSUER_ONLY:
                continue
            for name in imported(ast.parse(path.read_text("utf-8"))):
                self.assertNotIn(name.split(".")[-1], {"debian_backports"}, f"{path.name} imports an issuer-only module")
                self.assertFalse(name.endswith("debian_backports") or ".debian_backports" in name, path.name)

    def test_requirements_pin_no_telemetry_or_http_client_package(self):
        banned = {item.replace("_", "-") for item in FORBIDDEN if "." not in item}

        def packages(name):
            result = set()
            for line in (ROOT / name).read_text("utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith(("#", "-")):
                    result.add(re.split(r"[=<>!~\[; ]", line, maxsplit=1)[0].casefold().replace("_", "-"))
            return result
        for name in ("requirements.txt", "requirements-native.txt"):
            self.assertEqual(packages(name) & banned, set(), f"{name}: a direct dependency is an internet or telemetry library")
        # The Windows lock also carries what the native window brings along (NiceGUI, uvicorn). These are the only such packages; ARKON code never imports
        # them (see the import test above) and the egress guard refuses their non-loopback connections at run time.
        transitive = {"aiohttp": "NiceGUI", "websockets": "uvicorn/NiceGUI", "wsproto": "NiceGUI", "h11": "uvicorn"}
        self.assertLessEqual(packages("requirements-windows.lock") & banned, set(transitive))


class AddressSurfaceTests(unittest.TestCase):
    def test_every_url_host_in_the_application_code_is_a_namespace_loopback_or_reviewed(self):
        for path in APP + [ROOT / "run_arkon.py"]:
            source = "\n".join(line for line in path.read_text("utf-8").splitlines() if not line.lstrip().startswith("#"))
            for match in re.finditer(r"https?://([A-Za-z0-9._-]+)", source):
                self.assertIn(match.group(1), URL_HOSTS, f"{path.name} mentions the host {match.group(1)}")

    def test_the_web_interface_only_talks_to_its_own_origin(self):
        scripts = sorted((ROOT / "src").glob("*.js"))
        self.assertTrue(scripts)
        for path in scripts:
            text = path.read_text("utf-8")
            for match in re.finditer(r"https?://([A-Za-z0-9._-]+)", text):
                self.assertEqual(match.group(1), "www.w3.org", f"{path.name} mentions {match.group(1)} (only the SVG namespace is allowed)")
            for forbidden in ("sendBeacon", "XMLHttpRequest", "new WebSocket", "EventSource(", "importScripts"):
                self.assertNotIn(forbidden, text, f"{path.name} uses {forbidden}")
        client = (ROOT / "src" / "backend-client.js").read_text("utf-8")
        self.assertEqual(len(re.findall(r"host\.fetch\(", client)), 1, "all requests leave through the one reviewed client")
        built = (ROOT / "index.html").read_text("utf-8")
        for match in re.finditer(r"""(?:src|href)=["'](https?:)?//([^"']+)""", built):
            self.fail("the built page loads an external resource: " + match.group(0)[:80])
        self.assertNotRegex(built, r"""@import\s+url\(\s*['"]?https?:""")


class StaticClaimTests(unittest.TestCase):
    def test_the_guard_is_armed_by_the_launcher_and_by_the_application_lifespan(self):
        self.assertIn("egress.install()", (ROOT / "run_arkon.py").read_text("utf-8"))
        self.assertIn("egress.install()", (ROOT / "backend/arkon/api.py").read_text("utf-8"))

    def test_every_audit_start_passes_through_the_approval(self):
        engine = (ROOT / "backend/arkon/engine.py").read_text("utf-8")
        self.assertIn("egress.permit(plan.addresses", engine)
        self.assertIn("egress.release(", engine)
        probe = (ROOT / "backend/arkon/credential_probe.py").read_text("utf-8")
        self.assertIn("egress.allowed([ip])", probe)


if __name__ == "__main__":
    unittest.main()
