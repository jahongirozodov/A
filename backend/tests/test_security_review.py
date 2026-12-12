"""SEC-12 / SEC-19: what can be proven without a certificate and without a reviewer.

The PowerShell scripts are read as text here (there is no PowerShell and no certificate in this environment): the tests prove that a release build cannot be asked
to be signed without naming a certificate, that every signing path is followed by a verification that fails closed, and that no private key or signing
certificate is in the repository. They do NOT prove that a signed installer exists; none does."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKIP_DIRECTORIES = {".git", "node_modules", "__pycache__", "dist", ".work", "runtime", "scratch", ".venv", "venv"}
PEM_PRIVATE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40,}")


def text(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def repository_files():
    for path in ROOT.rglob("*"):
        if path.is_file() and not any(part in SKIP_DIRECTORIES for part in path.relative_to(ROOT).parts):
            yield path


class SigningScriptTests(unittest.TestCase):
    def test_the_signing_script_stops_without_a_certificate_a_timestamp_choice_or_a_usable_certificate(self):
        script = text("scripts/sign_release.ps1")
        self.assertIn("if (-not $CertificateThumbprint -and -not $PfxPath)", script)
        self.assertRegex(script, r"if \(-not \$CertificateThumbprint -and -not \$PfxPath\) \{\s*throw ")
        self.assertIn("if (-not $NoTimestamp -and -not $TimestampServer)", script)
        for requirement in ("HasPrivateKey", "NotAfter", "1.3.6.1.5.5.7.3.3"):
            self.assertIn(requirement, script)
        self.assertNotIn("-NoTimestamp:$true", script)

    def test_a_signature_that_does_not_verify_afterwards_is_an_error_not_a_warning(self):
        script = text("scripts/sign_release.ps1")
        for check in ("$signature.Status -ne 'Valid'", "SignerCertificate.Thumbprint -ne $certificate.Thumbprint", "TimeStamperCertificate"):
            self.assertIn(check, script)
        self.assertGreaterEqual(len(re.findall(r"throw .*imzo|throw .*Vaqt", script, re.I)), 2)
        self.assertNotIn("SilentlyContinue", script.split("Set-AuthenticodeSignature")[1])

    def test_the_verification_script_fails_closed_when_asked_to_require_signatures(self):
        script = text("scripts/verify_signatures.ps1")
        self.assertIn("Get-AuthenticodeSignature", script)
        self.assertIn("-eq 'Valid'", script)
        self.assertRegex(script, r"if \(\$RequireSigned\) \{[^}]*exit 1", "an unsigned release must end with a failing exit code")
        self.assertIn("UnexpectedSigner", script)
        self.assertIn("NoTimestamp", script)
        self.assertIn("throw", script, "nothing to verify is an error, not a pass")

    def test_both_build_scripts_refuse_a_required_signature_without_a_certificate_before_building(self):
        for name in ("build_windows.ps1", "build_setup.ps1"):
            script = text("scripts/" + name)
            guard = re.search(r"if \(\$RequireSigned -and -not \$CertificateThumbprint\) \{\s*throw", script)
            self.assertIsNotNone(guard, name)
            for later in ("PyInstaller", "iscc", "ISCC"):
                if later in script:
                    self.assertLess(guard.start(), script.index(later), f"{name}: the guard must come before {later}")
            self.assertIn("verify_signatures.ps1", script)
            self.assertIn("-RequireSigned", script)

    def test_an_unsigned_build_is_still_reported_as_unsigned(self):
        self.assertIn("Write-Warning 'Bajariladigan fayl imzosiz.'", text("scripts/build_windows.ps1"))
        self.assertIn("Write-Warning 'Installer imzosiz.'", text("scripts/build_setup.ps1"))

    def test_the_scripts_are_plain_ascii_so_windows_powershell_reads_them_as_written(self):
        for name in ("sign_release.ps1", "verify_signatures.ps1", "build_windows.ps1", "build_setup.ps1"):
            data = (ROOT / "scripts" / name).read_bytes()
            self.assertTrue(all(byte < 128 for byte in data), name)

    def test_no_secret_is_taken_on_the_command_line(self):
        script = text("scripts/sign_release.ps1")
        self.assertIn("[securestring]$PfxPassword", script)
        self.assertNotRegex(script, r"\[string\]\$(Pfx)?Password")


class NoKeyMaterialTests(unittest.TestCase):
    def test_no_private_key_or_signing_certificate_is_in_the_repository(self):
        offenders = []
        for path in repository_files():
            if path.suffix.lower() in {".pfx", ".p12", ".snk", ".jks", ".keystore"}:
                offenders.append(str(path.relative_to(ROOT)))
                continue
            if path.suffix.lower() in {".woff", ".woff2", ".ttf", ".png", ".pyc", ".sqlite3", ".zip", ".ico", ".whl"}:
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if PEM_PRIVATE.search(content):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_the_trust_folder_ships_only_its_readme(self):
        self.assertEqual(sorted(path.name for path in (ROOT / "trust").iterdir()), ["README.md"])
        readme = text("trust/README.md")
        for name in ("knowledge-public.pem", "license-public.pem", "software-public.pem"):
            self.assertIn(name, readme)

    def test_the_packager_copies_the_trust_readme_and_nothing_else_from_trust(self):
        self.assertIn('"trust/README.md"', text("scripts/rebuild_portable.py"))
        self.assertRegex(text("scripts/build_windows.ps1"), r"trust/README\.md")
        self.assertNotRegex(text("scripts/build_windows.ps1"), r"trust/\*|trust['\"]?\s*;")


class ReviewDocumentTests(unittest.TestCase):
    def setUp(self):
        self.document = text("docs/SECURITY_REVIEW.md")

    def test_it_says_plainly_that_no_independent_review_and_no_signed_artifact_exist(self):
        self.assertIn("Mustaqil ko‘rik o‘tkazilganmi | **Yo‘q.**", self.document)
        self.assertIn("Imzolangan installer va bajariladigan fayllar bormi | **Yo‘q.**", self.document)
        self.assertIn("hech qachon ishga tushirilmagan", self.document)
        self.assertIn("SEC-19 shu sababli `not_implemented` holatida qoladi", self.document)

    def test_the_checklist_is_not_pre_ticked(self):
        self.assertNotRegex(self.document, r"- \[[xX]\]")
        self.assertGreater(len(re.findall(r"- \[ \]", self.document)), 20)

    def test_every_code_file_and_test_it_names_exists(self):
        named = set(re.findall(r"`((?:backend/arkon|backend/tests|scripts|docs|tools|trust)/[A-Za-z0-9_./-]+)`", self.document))
        named |= {f"backend/arkon/{name}" for name in re.findall(r"`([a-z_]+\.py)`", self.document) if (ROOT / "backend" / "arkon" / name).exists()}
        for name in re.findall(r"`(test_[a-z_]+\.py)`", self.document):
            named.add(f"backend/tests/{name}")
        operator_supplied = {item for item in named if item.startswith("trust/") and item.endswith(".pem")}  # the organisation places its public keys; none ships
        missing = sorted(item for item in named - operator_supplied if not (ROOT / item).exists() and "*" not in item)
        self.assertEqual(missing, [])

    def test_the_known_limitations_name_the_real_gaps(self):
        for gap in ("Bazaning ochiq metadatasi", "Linuxdagi master kalit", "faqat Python soketlarini", "Imzo.", "SBOM qamrovi", "Real qurilmalar"):
            self.assertIn(gap, self.document)


if __name__ == "__main__":
    unittest.main()
