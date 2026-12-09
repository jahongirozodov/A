"""Local network detection only turns this computer's interface table into suggestions."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon.api import create_app
from arkon.local_networks import local_network_suggestions, suggest_networks
from arkon.scope import parse_scope


def row(name, address, netmask, up=True):
    return {"name": name, "address": address, "netmask": netmask, "isUp": up}


class SuggestNetworksTests(unittest.TestCase):
    def test_single_lan_becomes_the_preferred_suggestion(self):
        items = suggest_networks([row("lo", "127.0.0.1", "255.0.0.0"), row("Wi-Fi", "192.168.1.37", "255.255.255.0")])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0], {
            "interface": "Wi-Fi", "address": "192.168.1.37", "cidr": "192.168.1.0/24", "prefix": 24,
            "hostCount": 254, "tooLarge": False, "scope": "192.168.1.0/24", "scopeHostCount": 254,
            "virtual": False, "preferred": True})

    def test_host_count_matches_the_scope_planner(self):
        for address, mask in (("192.168.1.37", "255.255.255.0"), ("10.20.3.9", "255.255.252.0"),
                              ("172.16.5.1", "255.255.255.254"), ("192.168.7.130", "255.255.255.128")):
            with self.subTest(address=address, mask=mask):
                item = suggest_networks([row("eth0", address, mask)])[0]
                self.assertEqual(item["hostCount"], len(parse_scope(item["scope"], max_hosts=4096).addresses))

    def test_loopback_link_local_public_down_and_single_host_are_left_out(self):
        items = suggest_networks([
            row("lo", "127.0.0.1", "255.0.0.0"),
            row("Ethernet 2", "169.254.12.9", "255.255.0.0"),
            row("WAN", "8.8.4.4", "255.255.255.0"),
            row("Ethernet 3", "192.168.50.2", "255.255.255.0", up=False),
            row("ppp0", "10.9.0.2", "255.255.255.255"),
            row("any", "0.0.0.0", "0.0.0.0"),
            row("mcast", "224.0.0.5", "255.255.255.0"),
        ])
        self.assertEqual(items, [])

    def test_malformed_rows_are_ignored_without_failing(self):
        items = suggest_networks([None, "eth0", {}, row("a", "not-an-ip", "255.255.255.0"),
                                  row("b", "192.168.1.2", "255.0.255.0"), row("c", "fe80::1", "64"),
                                  row("d", "192.168.9.2", None), row("ok", "192.168.2.2", "255.255.255.0")])
        self.assertEqual([item["cidr"] for item in items], ["192.168.2.0/24"])

    def test_large_network_is_flagged_and_never_offered_above_the_limit(self):
        item = suggest_networks([row("Ethernet", "10.44.7.21", "255.0.0.0")], max_hosts=4096)[0]
        self.assertTrue(item["tooLarge"])
        self.assertFalse(item["preferred"])
        self.assertEqual(item["cidr"], "10.0.0.0/8")
        self.assertEqual(item["hostCount"], 16777214)
        self.assertEqual(item["scope"], "10.44.7.0/24")
        self.assertLessEqual(item["scopeHostCount"], 4096)

    def test_narrowing_respects_a_small_limit(self):
        item = suggest_networks([row("Ethernet", "192.168.1.37", "255.255.255.0")], max_hosts=20)[0]
        self.assertTrue(item["tooLarge"])
        self.assertEqual(item["scope"], "192.168.1.32/28")
        self.assertEqual(item["scopeHostCount"], 14)
        nothing = suggest_networks([row("Ethernet", "192.168.1.37", "255.255.255.0")], max_hosts=1)[0]
        self.assertIsNone(nothing["scope"])
        self.assertEqual(nothing["scopeHostCount"], 0)

    def test_limit_is_inclusive_and_invalid_limits_fall_back_to_the_default(self):
        exact = suggest_networks([row("eth0", "10.1.0.5", "255.255.240.0")], max_hosts=4094)[0]
        self.assertFalse(exact["tooLarge"])
        over = suggest_networks([row("eth0", "10.1.0.5", "255.255.240.0")], max_hosts=4093)[0]
        self.assertTrue(over["tooLarge"])
        for bad in (None, 0, -5, 10 ** 9, "4096", True, 3.5):
            with self.subTest(limit=bad):
                item = suggest_networks([row("eth0", "10.1.0.5", "255.255.224.0")], max_hosts=bad)[0]
                self.assertTrue(item["tooLarge"])  # 8190 hosts > default 4096

    def test_virtual_adapters_are_listed_last_and_never_preferred(self):
        items = suggest_networks([
            row("docker0", "172.17.0.1", "255.255.0.0"),
            row("vEthernet (WSL)", "172.28.112.1", "255.255.240.0"),
            row("Ethernet", "192.168.10.15", "255.255.255.0"),
        ])
        self.assertEqual([item["interface"] for item in items], ["Ethernet", "vEthernet (WSL)", "docker0"])
        self.assertEqual([item["preferred"] for item in items], [True, False, False])
        only_virtual = suggest_networks([row("docker0", "172.17.0.1", "255.255.255.0")])
        self.assertFalse(only_virtual[0]["preferred"])

    def test_two_real_networks_are_offered_without_a_preferred_one(self):
        items = suggest_networks([row("Wi-Fi", "192.168.1.5", "255.255.255.0"), row("Ethernet", "10.0.5.5", "255.255.255.0")])
        self.assertEqual(len(items), 2)
        self.assertFalse(any(item["preferred"] for item in items))

    def test_duplicate_networks_are_reported_once(self):
        items = suggest_networks([row("Ethernet", "192.168.1.5", "255.255.255.0"), row("Ethernet", "192.168.1.6", "255.255.255.0")])
        self.assertEqual(len(items), 1)

    def test_real_adapter_wins_over_a_virtual_one_on_the_same_network(self):
        items = suggest_networks([row("docker0", "172.20.0.1", "255.255.255.0"),
                                  row("Ethernet", "172.20.0.9", "255.255.255.0")])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["interface"], "Ethernet")
        self.assertFalse(items[0]["virtual"])
        self.assertTrue(items[0]["preferred"])

    def test_only_dotted_contiguous_netmasks_are_accepted(self):
        for mask in ("0.0.0.255", "24", "/24", "255.0.255.0", "255.255.255.256", "", None, 24, 4294967040):
            with self.subTest(mask=mask):
                self.assertEqual(suggest_networks([row("eth0", "192.168.1.5", mask)]), [])
        self.assertEqual(len(suggest_networks([row("eth0", "192.168.1.5", "255.255.255.0")])), 1)

    def test_interface_state_is_not_guessed_into_up(self):
        for state in (False, 0):
            with self.subTest(state=state):
                self.assertEqual(suggest_networks([row("eth0", "192.168.1.5", "255.255.255.0", up=state)]), [])
        unknown = suggest_networks([row("eth0", "192.168.1.5", "255.255.255.0", up=None)])
        self.assertEqual(len(unknown), 1)

    def test_reader_failure_is_reported_as_unavailable(self):
        for error in (OSError("no interface table"), KeyError("eth0"), TypeError("bad row"), AttributeError("isup"),
                      ImportError("psutil"), RuntimeError("boom")):
            with self.subTest(error=type(error).__name__):
                def broken(error=error):
                    raise error
                result = local_network_suggestions(4096, reader=broken)
                self.assertEqual(result["items"], [])
                self.assertFalse(result["available"])
                self.assertTrue(result["message"])
        empty = local_network_suggestions(4096, reader=lambda: [])
        self.assertTrue(empty["available"])
        self.assertEqual(empty["items"], [])
        self.assertTrue(empty["message"])


class LocalNetworkEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.client = TestClient(create_app(self.tmp.name, allow_test_host=True))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.csrf = self.client.get('/api/bootstrap').json()['csrf']
        response = self.post('/api/setup', {'username': 'admin', 'password': 'Test-password-42!'})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()['csrf']

    def post(self, path, value):
        return self.client.post(path, json=value, headers={'X-CSRF-Token': self.csrf})

    def login(self, username, password):
        self.post('/api/logout', {})
        self.csrf = self.client.get('/api/bootstrap').json()['csrf']
        response = self.post('/api/login', {'username': username, 'password': password})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()['csrf']

    def test_requires_a_signed_in_admin_or_auditor(self):
        self.assertEqual(self.post('/api/users', {'username': 'observer', 'password': 'Viewer-password-42!', 'role': 'viewer'}).status_code, 200)
        self.assertEqual(self.post('/api/users', {'username': 'checker', 'password': 'Auditor-password-42!', 'role': 'auditor'}).status_code, 200)
        fixture = [row("Ethernet", "192.168.10.15", "255.255.255.0")]
        with patch('arkon.local_networks.read_local_interfaces', return_value=fixture):
            self.post('/api/logout', {})
            self.assertEqual(self.client.get('/api/network/local').status_code, 401)
            self.login('observer', 'Viewer-password-42!')
            self.assertEqual(self.client.get('/api/network/local').status_code, 403)
            self.login('checker', 'Auditor-password-42!')
            self.assertEqual(self.client.get('/api/network/local').status_code, 200)
        self.assertEqual(self.client.get('/api/network/local', headers={'Host': 'evil.example'}).status_code, 403)

    def test_returns_suggestions_within_the_saved_limit_and_starts_nothing(self):
        fixture = [row("Ethernet", "192.168.10.15", "255.255.255.0"), row("Core", "10.44.7.21", "255.0.0.0")]
        saved = self.client.put('/api/settings', json={'maxHosts': 100}, headers={'X-CSRF-Token': self.csrf})
        self.assertEqual(saved.status_code, 200, saved.text)
        with patch('arkon.api.local_network_suggestions', wraps=local_network_suggestions) as suggestions, \
                patch('arkon.local_networks.read_local_interfaces', return_value=fixture):
            response = self.client.get('/api/network/local')
        self.assertEqual(response.status_code, 200, response.text)
        suggestions.assert_called_once_with(100)
        value = response.json()
        self.assertEqual(value['maxHosts'], 100)
        self.assertTrue(value['available'])
        for item in value['items']:
            self.assertTrue(item['tooLarge'])
            self.assertLessEqual(item['scopeHostCount'], 100)
        audits = self.client.get('/api/audits').json()
        self.assertEqual(audits['items'], [])
        self.assertIsNone(audits['activeId'])
        self.assertEqual(self.client.get('/api/settings').json().get('scope', ''), '')

    def test_reader_failure_returns_an_empty_list_with_a_plain_note(self):
        with patch('arkon.local_networks.read_local_interfaces', side_effect=OSError('denied')):
            response = self.client.get('/api/network/local')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['items'], [])
        self.assertFalse(response.json()['available'])
        self.assertIn('qo‘lda', response.json()['message'])


if __name__ == '__main__':
    unittest.main()
