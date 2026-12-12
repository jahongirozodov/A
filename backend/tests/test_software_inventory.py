"""TZ 20 software_inventory / TZ 21.1 «dasturlar»: the programs and packages of one device, from stored evidence only."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest

from fastapi.testclient import TestClient

from backend.arkon.api import create_app
from backend.arkon.network import check, evidence
from backend.arkon.software_inventory import MAX_ITEMS, device_software
from backend.tests import linux_fixtures as lx
from backend.tests import windows_fixtures as fx


def windows_device(*rows, truncated=False, errors=0, ident="win-1"):
    checks = fx.device_checks(extended=[fx.software(*rows, truncated=truncated, errors=errors)])
    return {"id": ident, "ip": fx.IP, "name": "PC1", "checks": checks}


def linux_device(packages=lx.UBUNTU_PACKAGES, **flags):
    checks = lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", packages, **flags)
    return {"id": "lin-1", "ip": lx.HOST, "name": "srv-1", "checks": checks}


PROGRAMS = [fx.software_row("Mozilla Firefox", "118.0.1", publisher="Mozilla"), fx.software_row("7-Zip", "23.01", key="7Z", publisher="Igor Pavlov"),
            fx.software_row("Legacy Tool", "1.0", key="LT", hive="32", publisher="Old Corp")]


def names(view):
    return [item["name"] for item in view["items"]]


class WindowsListTests(unittest.TestCase):
    def test_a_complete_registry_read_is_listed_with_version_publisher_and_architecture(self):
        view = device_software(windows_device(*PROGRAMS))
        self.assertEqual(names(view), ["7-Zip", "Legacy Tool", "Mozilla Firefox"])
        first = view["items"][0]
        self.assertEqual((first["version"], first["publisher"], first["arch"], first["origin"]), ("23.01", "Igor Pavlov", "64", "windows"))
        self.assertEqual(view["items"][1]["arch"], "32")
        source = view["sources"][0]
        self.assertEqual((source["kind"], source["state"], source["reason"], source["rows"]), ("windows", "read", None, 3))
        self.assertTrue(source["evidence"]["sha256"])
        self.assertTrue(view["complete"])
        self.assertTrue(any("portativ" in text for text in view["limits"]))

    def test_an_item_carries_only_what_the_device_reported_and_no_verdict(self):
        view = device_software(windows_device(*PROGRAMS))
        for item in view["items"]:
            self.assertEqual(set(item), {"name", "version", "publisher", "arch", "origin", "repeats"})
        self.assertTrue(any("solishtirilmaydi" in text for text in view["limits"]))

    def test_a_cut_list_is_partial_and_says_it_is_not_complete(self):
        view = device_software(windows_device(*PROGRAMS, truncated=True))
        self.assertEqual(view["sources"][0]["state"], "partial")
        self.assertIn("to‘liq emas", view["sources"][0]["reason"])
        self.assertEqual(len(view["items"]), 3)
        self.assertFalse(view["complete"])

    def test_rows_the_collector_found_unusable_make_the_list_partial_and_are_not_listed(self):
        view = device_software(windows_device(fx.software_row("Real", "1.0"), {"Hive": "64", "Key": "K", "DisplayName": None, "DisplayVersion": "2"},
                                              {"Hive": "64", "Key": "M", "DisplayName": "  "}, {"Hive": "9", "Key": "N", "DisplayName": "Odd hive"}))
        self.assertEqual((names(view), view["sources"][0]["state"], view["complete"]), (["Real"], "partial", False))
        self.assertIn("yaroqsiz", view["sources"][0]["reason"])

    def test_read_errors_make_the_list_partial(self):
        view = device_software(windows_device(*PROGRAMS, errors=2))
        self.assertEqual(view["sources"][0]["state"], "partial")
        self.assertFalse(view["complete"])

    def test_an_empty_answer_is_not_an_empty_machine(self):
        view = device_software(windows_device())
        self.assertEqual((view["sources"][0]["state"], view["items"], view["total"]), ("not_read", [], 0))
        self.assertIn("ro‘yxat o‘qilmaganini", view["sources"][0]["reason"])
        self.assertFalse(view["complete"])

    def test_a_list_with_only_32_bit_entries_is_not_read_because_the_main_key_is_missing(self):
        view = device_software(windows_device(fx.software_row("Only 32", "1", hive="32")))
        self.assertEqual((view["sources"][0]["state"], view["total"]), ("not_read", 0))

    def test_rows_without_a_name_are_skipped_and_counted(self):
        device = windows_device(fx.software_row("Real", "1.0"))
        item = next(row for row in device["checks"] if row["id"] == "WIN-SOFTWARE")
        item["evidence"]["details"]["records"] += [{"Hive": "64", "Key": "K", "DisplayName": None, "DisplayVersion": "2"}, {"Hive": "64", "Key": "L", "DisplayName": "  "},
                                                  {"Hive": "64", "Key": "M", "DisplayName": 7}]  # a hand-damaged record the view must still survive
        view = device_software(device)
        self.assertEqual((names(view), view["sources"][0]["skipped"]), (["Real"], 3))

    def test_a_missing_version_or_publisher_stays_empty_and_is_not_invented(self):
        view = device_software(windows_device(fx.software_row("Edge", None, publisher=None)))
        item = view["items"][0]
        self.assertEqual((item["version"], item["publisher"]), (None, None))

    def test_identical_rows_are_shown_once_with_the_number_of_repeats(self):
        row = fx.software_row("Dup", "1.0", key="A")
        view = device_software(windows_device(row, {**row, "Key": "B"}, {**row, "Key": "C"}, fx.software_row("Dup", "2.0", key="D")))
        self.assertEqual([(item["name"], item["version"], item["repeats"]) for item in view["items"]], [("Dup", "1.0", 2), ("Dup", "2.0", 0)])
        self.assertEqual(view["repeated"], 2)

    def test_unprintable_text_is_cleaned_and_long_text_is_cut(self):
        view = device_software(windows_device(fx.software_row("Name\x00\x1b[31mred", "1.0\n2", publisher="P" * 500), fx.software_row("N" * 900, "v" * 900, key="L")))
        for item in view["items"]:
            self.assertTrue(item["name"].isprintable() and len(item["name"]) <= 200)
            self.assertLessEqual(len(item["version"]), 128)
            self.assertTrue(item["version"].isprintable())
        self.assertTrue(all(len(item["publisher"] or "") <= 128 for item in view["items"]))

    def test_a_replacement_character_makes_the_name_unusable(self):
        view = device_software(windows_device(fx.software_row("Broken � name", "1.0"), fx.software_row("Fine", "1.0", key="F")))
        self.assertEqual(names(view), ["Fine"])

    def test_a_duplicated_raw_check_is_invalid_and_lists_nothing(self):
        device = windows_device(*PROGRAMS)
        device["checks"].append(copy.deepcopy(next(item for item in device["checks"] if item["id"] == "WIN-SOFTWARE")))
        view = device_software(device)
        self.assertEqual((view["sources"][0]["state"], view["items"]), ("invalid", []))

    def test_a_check_from_an_import_or_a_wrong_method_is_not_a_read(self):
        device = windows_device(*PROGRAMS)
        item = next(row for row in device["checks"] if row["id"] == "WIN-SOFTWARE")
        item["evidence"] = {**item["evidence"], "source": "import"}
        view = device_software(device)
        self.assertEqual((view["sources"][0]["state"], view["items"]), ("not_read", []))

    def test_an_access_denied_read_lists_nothing_and_says_so(self):
        device = windows_device(*PROGRAMS)
        item = next(row for row in device["checks"] if row["id"] == "WIN-SOFTWARE")
        item["outcome"] = item["status"] = "permission_denied"
        view = device_software(device)
        self.assertEqual((view["sources"][0]["state"], view["items"]), ("not_read", []))
        self.assertIn("ruxsat yo‘q", view["sources"][0]["reason"])


class LinuxListTests(unittest.TestCase):
    def test_dpkg_packages_are_listed_and_only_installed_ones(self):
        view = device_software(linux_device())
        self.assertEqual(names(view), ["apparmor", "bash", "openssh-server", "ufw"])  # «olddriver» is config-files only, not installed
        self.assertEqual({item["origin"] for item in view["items"]}, {"dpkg"})
        source = view["sources"][0]
        self.assertEqual((source["kind"], source["state"], source["manager"]), ("linux", "read", "dpkg"))
        self.assertTrue(view["complete"])

    def test_rpm_packages_are_listed(self):
        view = device_software(linux_device(lx.RPM_PACKAGES))
        self.assertEqual(names(view), ["bash", "firewalld", "kernel", "openssh-server"])
        self.assertEqual(view["items"][0]["origin"], "rpm")

    def test_invalid_rows_make_the_list_partial(self):
        view = device_software(linux_device(lx.UBUNTU_PACKAGES + "garbage line\n"))
        self.assertEqual(view["sources"][0]["state"], "partial")
        self.assertEqual(view["sources"][0]["invalid"], 1)
        self.assertFalse(view["complete"])

    def test_a_cut_or_altered_output_is_not_read(self):
        for flags in ({"truncated": True}, {"altered": True}):
            view = device_software(linux_device(**flags))
            self.assertEqual((view["sources"][0]["state"], view["items"]), ("not_read", []), flags)

    def test_a_missing_package_manager_is_not_applicable_and_an_empty_output_is_not_read(self):
        none = device_software({"id": "x", "checks": lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", "", 64)})
        self.assertEqual(none["sources"][0]["state"], "not_applicable")
        self.assertFalse(none["complete"])
        failed = device_software({"id": "x", "checks": lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", "", 127)})  # neither dpkg nor rpm answered: not read
        self.assertEqual((failed["sources"][0]["state"], failed["items"]), ("not_read", []))
        empty = device_software({"id": "x", "checks": lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", "\n")})
        self.assertEqual((empty["sources"][0]["state"], empty["items"]), ("not_read", []))

    def test_a_denied_read_is_not_read_and_says_so(self):
        view = device_software({"id": "x", "checks": lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", "", 77)})
        self.assertEqual((view["sources"][0]["state"], view["items"]), ("not_read", []))


class NoReadTests(unittest.TestCase):
    def test_a_device_with_no_software_read_has_no_source_and_is_not_complete(self):
        view = device_software({"id": "d", "ip": "10.0.0.2", "checks": [check("TCP-22", "ssh", "observed", evidence("tcp_connect", "10.0.0.2", {"open": True}))]})
        self.assertEqual((view["sources"], view["items"], view["total"], view["complete"]), ([], [], 0, False))

    def test_damaged_input_gives_an_empty_view_and_never_raises(self):
        for value in (None, [], "text", {}, {"checks": None}, {"checks": ["a", None, {"id": "WIN-SOFTWARE"}, {"id": "LIN-PACKAGES", "evidence": "x"}]}):
            view = device_software(value)
            self.assertEqual(view["items"], [])
            self.assertFalse(view["complete"])

    def test_both_sources_on_one_device_are_listed_apart(self):
        device = windows_device(*PROGRAMS)
        device["checks"] += lx.host_checks("ubuntu-24.04", True)
        view = device_software(device)
        self.assertEqual({source["kind"] for source in view["sources"]}, {"windows", "linux"})
        self.assertEqual({item["origin"] for item in view["items"]}, {"windows", "dpkg"})

    def test_a_very_long_list_is_cut_by_the_view_and_the_total_stays_true(self):
        packages = "".join(f"dpkg\tpackage-{index:05d}\tinstalled\t1.{index}\tsrc\t1.{index}\n" for index in range(MAX_ITEMS + 25))
        view = device_software(linux_device(packages))
        self.assertEqual((len(view["items"]), view["total"], view["viewLimited"]), (MAX_ITEMS, MAX_ITEMS + 25, True))

    def test_the_view_never_changes_the_device(self):
        device = windows_device(*PROGRAMS)
        before = json.dumps(device, sort_keys=True)
        device_software(device)
        self.assertEqual(json.dumps(device, sort_keys=True), before)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))

    def login(self):
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)

    def save(self, devices, ident="audit-1", **extra):
        value = {"auditId": ident, "scope": "127.0.0.1", "source": "network", "complete": True, "resultStatus": "complete", "partial": False,
                 "finishedAt": "2026-01-01T00:00:00Z", "devices": devices, **extra}
        return self.app.state.arkon.store.save_run(value)

    def test_it_needs_a_session_an_audit_and_a_device(self):
        self.assertEqual(self.client.get("/api/audits/audit-1/devices/win-1/software").status_code, 401)
        self.login()
        self.assertEqual(self.client.get("/api/audits/missing/devices/win-1/software").status_code, 404)
        self.save([windows_device(*PROGRAMS)])
        self.assertEqual(self.client.get("/api/audits/audit-1/devices/nobody/software").status_code, 404)

    def test_a_stored_device_gives_its_list_and_the_snapshot_stays_byte_identical(self):
        self.login()
        self.save([windows_device(*PROGRAMS)])
        before = json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True)
        response = self.client.get("/api/audits/audit-1/devices/win-1/software")
        self.assertEqual(response.status_code, 200, response.text)
        view = response.json()
        self.assertEqual((view["schema"], view["deviceId"], view["total"]), ("arkon-software-1", "win-1", 3))
        self.assertEqual(json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True), before)
        self.assertEqual(view["sources"][0]["state"], "read")

    def test_the_response_carries_no_credentials(self):
        self.login()
        secret = "S3cret-Passw0rd-xyz"
        self.save([windows_device(*PROGRAMS)], configuration={"credentials": {"password": secret}})
        self.assertNotIn(secret, self.client.get("/api/audits/audit-1/devices/win-1/software").text)


class RussianTextTests(unittest.TestCase):
    def test_every_reason_and_limit_the_view_can_give_has_a_russian_entry(self):
        from backend.arkon import i18n
        reasons = []
        reasons += device_software(windows_device())["sources"][0:1]  # empty answer: not read
        reasons += device_software(windows_device(*PROGRAMS, truncated=True))["sources"]
        reasons += device_software(windows_device(fx.software_row("Only 32", "1", hive="32")))["sources"]
        reasons += device_software(linux_device(""))["sources"]
        texts = [source["reason"] for source in reasons if source["reason"]] + list(device_software(windows_device(*PROGRAMS))["limits"])
        texts += [source["label"] for source in device_software(windows_device(*PROGRAMS))["sources"]]
        self.assertGreaterEqual(len(texts), 5)
        for text in texts:
            self.assertNotEqual(i18n.tr(text, "ru"), text, text)


if __name__ == "__main__":
    unittest.main()
