"""SNMPv3 collector tests, including a real authPriv agent on loopback only."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from backend.arkon.snmp import INTERFACE_COLUMNS, MAX_INTERFACES, MAX_REQUESTS, collect_snmp

HAS_PYSNMP = importlib.util.find_spec("pysnmp") is not None


def credential(port=161, **updates):
    return {"kind": "snmp", "scope": "127.0.0.1/32", "port": port,
            "username": "arkon-test", "authKey": "local-test-auth-key", "privKey": "local-test-priv-key",
            "authProtocol": "SHA256", "privProtocol": "AES128", **updates}


@contextmanager
def snmp_agent(interface_count=2):
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config, engine
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.proto import rfc1902, rfc1905
    from pysnmp.smi import instrum
    ready, stop = threading.Event(), threading.Event()
    state = {"get": 0, "next": 0, "write": 0}
    error = []
    records = {
        (1, 3, 6, 1, 2, 1, 1, 1, 0): rfc1902.OctetString("ARKON loopback SNMP fixture"),
        (1, 3, 6, 1, 2, 1, 1, 2, 0): rfc1902.ObjectIdentifier("1.3.6.1.4.1.8072.3.2.10"),
        (1, 3, 6, 1, 2, 1, 1, 3, 0): rfc1902.TimeTicks(12345),
        (1, 3, 6, 1, 2, 1, 1, 5, 0): rfc1902.OctetString("loopback-agent"),
        (1, 3, 6, 1, 2, 1, 2, 1, 0): rfc1902.Integer32(interface_count),
    }
    for index in range(1, interface_count + 1):
        for root, name in INTERFACE_COLUMNS.items():
            value = {"ifName": rfc1902.OctetString(f"eth{index}"), "ifHighSpeedMbps": rfc1902.Gauge32(1000),
                     "ifConnectorPresent": rfc1902.Integer32(1), "ifAlias": rfc1902.OctetString("loopback test")}[name]
            records[tuple(map(int, root.split("."))) + (index,)] = value
    ordered = sorted(records)

    class Instrumentation(instrum.AbstractMibInstrumController):
        def read_variables(self, *bindings, **_context):
            state["get"] += 1
            return [(oid, records.get(tuple(oid), rfc1905.noSuchInstance)) for oid, _value in bindings]

        def read_next_variables(self, *bindings, **_context):
            state["next"] += 1
            response = []
            for oid, _value in bindings:
                next_oid = next((item for item in ordered if item > tuple(oid)), None)
                response.append((rfc1902.ObjectIdentifier(next_oid), records[next_oid]) if next_oid
                                else (oid, rfc1905.endOfMibView))
            return response

        def write_variables(self, *_bindings, **_context):
            state["write"] += 1
            raise AssertionError("Test received a prohibited SNMP write")

    async def serve():
        snmp_engine = engine.SnmpEngine()
        try:
            transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
            config.add_transport(snmp_engine, udp.DOMAIN_NAME, transport)
            await transport._lport
            state["port"] = transport.transport.get_extra_info("sockname")[1]
            config.add_v3_user(snmp_engine, "arkon-test", config.USM_AUTH_HMAC192_SHA256, "local-test-auth-key",
                               config.USM_PRIV_CFB128_AES, "local-test-priv-key")
            config.add_vacm_user(snmp_engine, 3, "arkon-test", "authPriv", (1, 3, 6, 1, 2, 1))
            snmp_context = context.SnmpContext(snmp_engine)
            snmp_context.unregister_context_name(b"")
            snmp_context.register_context_name(b"", Instrumentation())
            cmdrsp.GetCommandResponder(snmp_engine, snmp_context)
            cmdrsp.NextCommandResponder(snmp_engine, snmp_context)
            ready.set()
            while not stop.is_set():
                await asyncio.sleep(.01)
        finally:
            snmp_engine.close_dispatcher()

    def target():
        try:
            asyncio.run(serve())
        except BaseException as failure:
            error.append(failure)
            ready.set()

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    if not ready.wait(3):
        raise AssertionError("SNMP loopback agent did not start")
    if error:
        raise error[0]
    try:
        yield state
    finally:
        stop.set()
        thread.join(timeout=3)


@unittest.skipUnless(HAS_PYSNMP, "Optional pysnmp is not installed")
class SnmpTests(unittest.TestCase):
    def test_actual_authpriv_get_and_ifxtable_loopback(self):
        with snmp_agent() as state:
            result = collect_snmp("127.0.0.1", credential(state["port"]), timeout=5)
        self.assertEqual(result["checks"][0]["outcome"], "observed", result)
        self.assertEqual(result["inventory"]["snmpSystem"]["sysName"], "loopback-agent")
        self.assertEqual(result["inventory"]["snmpSystem"]["ifNumber"], 2)
        self.assertEqual(len(result["inventory"]["snmpInterfaces"]), 2)
        self.assertEqual(result["inventory"]["snmpInterfaces"][0]["ifName"], "eth1")
        self.assertGreater(state["next"], 0)
        self.assertEqual(state["write"], 0)
        self.assertFalse(result["findings"])
        self.assertNotIn("local-test-auth-key", json.dumps(result))
        self.assertNotIn("local-test-priv-key", json.dumps(result))
        self.assertNotIn("category", result["inventory"])

    def test_actual_large_table_is_bounded_and_partial(self):
        with snmp_agent(interface_count=100) as state:
            result = collect_snmp("127.0.0.1", credential(state["port"]), timeout=8)
        self.assertEqual(len(result["inventory"]["snmpInterfaces"]), MAX_INTERFACES)
        self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS)
        self.assertTrue(any(item["id"] == "SNMP-WALK-COVERAGE" and item["outcome"] == "not_checked" for item in result["checks"]))
        self.assertEqual(state["write"], 0)

    def test_plaintext_and_weak_modes_rejected_before_transport(self):
        from pysnmp.hlapi.v3arch import asyncio as api
        cases = [credential(community="public"), credential(securityLevel="noAuthNoPriv"),
                 credential(authProtocol="MD5"), credential(privProtocol="DES"),
                 credential(authKey="short"), credential(scope="127.0.0.2"), credential(domainAdmin=True)]
        with patch.object(api, "SnmpEngine") as engine:
            for item in cases:
                with self.subTest(item={key: item.get(key) for key in ("authProtocol", "privProtocol", "scope", "securityLevel")}):
                    result = collect_snmp("127.0.0.1", item)
                    self.assertIn(result["checks"][0]["outcome"], ("not_checked", "not_applicable"))
            engine.assert_not_called()

    def test_stop_gate_prevents_all_network_calls(self):
        from pysnmp.hlapi.v3arch import asyncio as api
        with patch.object(api, "SnmpEngine") as engine:
            result = collect_snmp("127.0.0.1", credential(), gate=lambda: False)
            engine.assert_not_called()
        self.assertEqual(result["checks"][0]["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
