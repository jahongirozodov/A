"""Configured device readers cannot turn on for a broad target scope."""
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from arkon.collectors import capabilities, collect_for_host
from arkon.storage import Store


class NetworkProfileVaultTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(directory.name)
        self.addCleanup(self.store.close)

    def test_regular_snmp_preserves_an_existing_network_scope(self):
        value = self.store.vault_put({
            "kind": "snmp", "scope": "192.0.2.0/24", "username": "fixture",
            "authKey": "auth-fixture", "privKey": "priv-fixture",
        })
        self.assertEqual(value["scope"], "192.0.2.0/24")
        self.assertNotIn("equipmentProfile", value)
        self.assertNotIn("authKey", value)

    def test_extended_snmp_requires_one_literal_and_a_numeric_model_oid(self):
        profile = {"kind": "snmp", "equipmentProfile": "bridge-lldp-cdp",
                   "scope": "2001:0db8::10", "expectedSysObjectId": ".1.3.6.1.4.1.32473.2",
                   "username": "fixture", "authKey": "auth-fixture", "privKey": "priv-fixture"}
        for override in (
            {"scope": "192.0.2.0/24"}, {"scope": "192.0.2.5-192.0.2.5"},
            {"scope": "192.0.2.5, 192.0.2.6"}, {"scope": "fe80::1%4"},
            {"scope": "224.0.0.1"}, {"equipmentProfile": "custom"},
            {"expectedSysObjectId": "SNMPv2-SMI::enterprises.32473"}, {"expectedSysObjectId": ""},
            {"kind": "ssh"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.store.vault_put({**profile, **override})
        saved = self.store.vault_put(profile)
        self.assertEqual(saved["scope"], "2001:db8::10")
        self.assertEqual(saved["expectedSysObjectId"], "1.3.6.1.4.1.32473.2")
        with self.assertRaises(ValueError):
            self.store.vault_put({"id": saved["id"], "scope": "2001:db8::/64"})
        self.assertEqual(self.store.vault_get(saved["id"])["scope"], "2001:db8::10")
        cleared = self.store.vault_put({"id": saved["id"], "equipmentProfile": "", "scope": "192.0.2.0/24"})
        self.assertNotIn("expectedSysObjectId", cleared)
        self.assertEqual(cleared["scope"], "192.0.2.0/24")

    def test_restconf_exact_target_and_model_are_saved_without_exposing_password(self):
        profile = {"kind": "restconf", "scope": "192.0.2.5", "expectedModel": " Model-2 ",
                   "username": "fixture", "password": "restconf-fixture"}
        for override in (
            {"scope": "192.0.2.5/32"}, {"scope": ["192.0.2.5", "192.0.2.6"]},
            {"expectedModel": ""}, {"expectedModel": "line\ncontrol"},
            {"expectedHostname": "https://test.example"}, {"username": ""}, {"password": ""},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.store.vault_put({**profile, **override})
        saved = self.store.vault_put(profile)
        self.assertEqual(saved["scope"], "192.0.2.5")
        self.assertEqual(saved["expectedModel"], "Model-2")
        self.assertEqual(saved["port"], 443)
        self.assertTrue(saved["hasPassword"])
        self.assertNotIn("password", saved)

    def test_restconf_is_advertised_and_dispatches_only_to_the_matching_target(self):
        modules = {item["id"]: item for item in capabilities()}
        self.assertTrue(modules["restconf"]["available"])
        self.assertTrue(modules["restconf"]["readOnly"])
        saved = self.store.vault_put({
            "kind": "restconf", "scope": "192.0.2.5", "expectedModel": "Fixture-M1",
            "username": "fixture", "password": "restconf-fixture",
        })
        credential = self.store.vault_get(saved["id"])
        proof = {"checks": [], "findings": [], "inventory": {"restconfHardware": {"model": "Fixture-M1"}}, "limitations": []}
        with patch("arkon.restconf_acl.collect_restconf", return_value=proof) as collect:
            self.assertFalse(collect_for_host("192.0.2.6", [credential])["inventory"])
            collect.assert_not_called()
            actual = collect_for_host("192.0.2.5", [credential])
            self.assertEqual(actual["inventory"], proof["inventory"])
            self.assertEqual(collect.call_args.args[:2], ("192.0.2.5", credential))
