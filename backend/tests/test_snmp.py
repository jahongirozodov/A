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
MODEL_OID = "1.3.6.1.4.1.8072.3.2.10"
VLAN_NAME = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1)
VLAN_STATUS = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 5)
LLDP_NAME = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9)
LLDP_PORT = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8)
CDP_NAME = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 6)
CDP_PORT = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 7)


def credential(port=161, **updates):
    return {"kind": "snmp", "scope": "127.0.0.1/32", "port": port,
            "username": "arkon-test", "authKey": "local-test-auth-key", "privKey": "local-test-priv-key",
            "authProtocol": "SHA256", "privProtocol": "AES128", **updates}


@contextmanager
def snmp_agent(interface_count=2, *, equipment=False, vlan_count=2, malformed_vlan_index=False, model_as_text=False,
               extra_records=None, remove=()):
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config, engine
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.proto import rfc1902, rfc1905
    from pysnmp.smi import instrum
    ready, stop = threading.Event(), threading.Event()
    state = {"get": 0, "next": 0, "write": 0, "next_requests": []}
    error = []
    records = {
        (1, 3, 6, 1, 2, 1, 1, 1, 0): rfc1902.OctetString("ARKON loopback SNMP fixture"),
        (1, 3, 6, 1, 2, 1, 1, 2, 0): rfc1902.OctetString(MODEL_OID) if model_as_text else rfc1902.ObjectIdentifier(MODEL_OID),
        (1, 3, 6, 1, 2, 1, 1, 3, 0): rfc1902.TimeTicks(12345),
        (1, 3, 6, 1, 2, 1, 1, 5, 0): rfc1902.OctetString("loopback-agent"),
        (1, 3, 6, 1, 2, 1, 2, 1, 0): rfc1902.Integer32(interface_count),
    }
    for index in range(1, interface_count + 1):
        for root, name in INTERFACE_COLUMNS.items():
            value = {"ifName": rfc1902.OctetString(f"eth{index}"), "ifHighSpeedMbps": rfc1902.Gauge32(1000),
                     "ifConnectorPresent": rfc1902.Integer32(1), "ifAlias": rfc1902.OctetString("loopback test")}[name]
            records[tuple(map(int, root.split("."))) + (index,)] = value
    if equipment:
        for vlan_id in range(1, vlan_count + 1):
            records[VLAN_NAME + (vlan_id,)] = rfc1902.OctetString(f"fixture-vlan-{vlan_id}")
            records[VLAN_STATUS + (vlan_id,)] = rfc1902.Integer32(1)
        if malformed_vlan_index:
            records[VLAN_NAME + (1, 2)] = rfc1902.OctetString("discard-malformed-row")
        for local_index, remote_label in ((3, "fixture-neighbor-a"), (4, "fixture-neighbor-b")):
            remote = (20, local_index, 1)
            records[LLDP_NAME + remote] = rfc1902.OctetString(remote_label)
            records[LLDP_PORT + remote] = rfc1902.OctetString(f"fixture-port-{local_index}")
            records[CDP_NAME + (local_index, 1)] = rfc1902.OctetString(remote_label)
            records[CDP_PORT + (local_index, 1)] = rfc1902.OctetString(f"fixture-port-{local_index}")
    # ``extra_records`` adds (or replaces) standard-MIB cells for the printer and IoT profile tests; ``remove`` drops cells.
    records.update(extra_records or {})
    for oid in remove:
        records.pop(oid, None)
    ordered = sorted(records)

    class Instrumentation(instrum.AbstractMibInstrumController):
        def read_variables(self, *bindings, **_context):
            state["get"] += 1
            return [(oid, records.get(tuple(oid), rfc1905.noSuchInstance)) for oid, _value in bindings]

        def read_next_variables(self, *bindings, **_context):
            state["next"] += 1
            state["next_requests"].append([tuple(oid) for oid, _value in bindings])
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
            view = (1,) if equipment or extra_records else (1, 3, 6, 1, 2, 1)
            config.add_vacm_user(snmp_engine, 3, "arkon-test", "authPriv", view)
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
    def test_equipment_profile_uses_only_requested_tables_after_model_match(self):
        for profile, cdp_enabled in (("bridge-lldp", False), ("bridge-lldp-cdp", True)):
            with self.subTest(profile=profile), snmp_agent(equipment=True) as state:
                result = collect_snmp("127.0.0.1", credential(
                    state["port"], scope="127.0.0.1", equipmentProfile=profile, expectedSysObjectId=MODEL_OID,
                ), timeout=8)
                checks = {row["id"]: row for row in result["checks"]}
                for check_id in ("SNMP-MODEL", "SNMP-VLANS", "SNMP-LLDP"):
                    self.assertEqual(checks[check_id]["outcome"], "observed", result)
                self.assertTrue(checks["SNMP-VLANS"]["evidence"]["details"]["complete"])
                self.assertTrue(checks["SNMP-LLDP"]["evidence"]["details"]["complete"])
                self.assertEqual(result["inventory"]["snmpVlans"], [
                    {"vlanId": index, "name": f"fixture-vlan-{index}", "rowStatus": 1} for index in (1, 2)
                ])
                self.assertEqual(result["inventory"]["snmpLldpNeighbors"], [
                    {"timeMark": 20, "localPortNumber": index, "remoteIndex": 1,
                     "systemName": f"fixture-neighbor-{label}", "portDescription": f"fixture-port-{index}"}
                    for index, label in ((3, "a"), (4, "b"))
                ])
                self.assertEqual("SNMP-CDP" in checks, cdp_enabled)
                self.assertEqual("snmpCdpNeighbors" in result["inventory"], cdp_enabled)
                if cdp_enabled:
                    self.assertEqual(checks["SNMP-CDP"]["outcome"], "observed")
                    self.assertEqual(result["inventory"]["snmpCdpNeighbors"], [
                        {"localIfIndex": index, "deviceIndex": 1,
                         "deviceId": f"fixture-neighbor-{label}", "devicePort": f"fixture-port-{index}"}
                        for index, label in ((3, "a"), (4, "b"))
                    ])
                self.assertEqual(state["write"], 0)
                self.assertEqual(state["get"], 1)
                self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS)

    def test_disabled_profile_or_mismatched_model_does_not_include_equipment_columns(self):
        default = {}
        mismatch = {"equipmentProfile": "bridge-lldp-cdp", "expectedSysObjectId": "1.3.6.1.4.1.9.1.1"}
        false_type = {"equipmentProfile": "bridge-lldp-cdp", "expectedSysObjectId": MODEL_OID}
        interface_roots = [tuple(map(int, column.split("."))) for column in INTERFACE_COLUMNS]
        for profile, model_as_text in ((default, False), (mismatch, False), (false_type, True)):
            with self.subTest(profile=profile, model_as_text=model_as_text), snmp_agent(
                equipment=True, model_as_text=model_as_text,
            ) as state:
                result = collect_snmp("127.0.0.1", credential(state["port"], scope="127.0.0.1", **profile), timeout=5)
                self.assertEqual(len(result["inventory"]["snmpInterfaces"]), 2)
                self.assertTrue(all(any(oid[:len(root)] == root for root in interface_roots)
                                    for request in state["next_requests"] for oid in request))
                self.assertFalse({"snmpVlans", "snmpLldpNeighbors", "snmpCdpNeighbors"} & result["inventory"].keys())
                model = next((row for row in result["checks"] if row["id"] == "SNMP-MODEL"), None)
                self.assertEqual(model and model["outcome"], "not_checked" if profile else None)

    def test_profile_validation_rejects_invalid_or_nonmatching_target_before_transport(self):
        from pysnmp.hlapi.v3arch import asyncio as api
        for changes in ({"scope": "127.0.0.2"}, {"scope": "127.0.0.1/32"}, {"scope": ["127.0.0.1", "127.0.0.2"]},
                        {"equipmentProfile": "unsupported"}, {"expectedSysObjectId": "not-an-oid"}):
            with self.subTest(changes=changes), patch.object(api, "SnmpEngine") as engine:
                configured = {"scope": "127.0.0.1", "equipmentProfile": "bridge-lldp", "expectedSysObjectId": MODEL_OID}
                result = collect_snmp("127.0.0.1", credential(**(configured | changes)))
                self.assertIn(result["checks"][0]["outcome"], ("not_checked", "not_applicable"))
                engine.assert_not_called()

    def test_equipment_walk_shares_cap_with_if_table_and_reports_invalid_indices(self):
        for vlan_count, malformed in ((100, False), (2, True)):
            with self.subTest(vlan_count=vlan_count, malformed=malformed), snmp_agent(
                interface_count=100, equipment=True, vlan_count=vlan_count, malformed_vlan_index=malformed,
            ) as state:
                result = collect_snmp("127.0.0.1", credential(
                    state["port"], scope="127.0.0.1", equipmentProfile="bridge-lldp", expectedSysObjectId=MODEL_OID,
                ), timeout=8)
                check = next(row for row in result["checks"] if row["id"] == "SNMP-VLANS")
                self.assertTrue(check["evidence"]["details"]["truncated"])
                self.assertFalse(check["evidence"]["details"]["complete"])
                self.assertEqual(check["outcome"], "not_checked")
                self.assertGreater(len(result["inventory"]["snmpVlans"]), 0)
                self.assertNotIn("discard-malformed-row", json.dumps(result))
                self.assertFalse(any(VLAN_NAME + (1, 2) in request for request in state["next_requests"]))
                self.assertEqual(len(result["inventory"]["snmpLldpNeighbors"]), 2)
                self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS)

    def test_denied_equipment_walk_does_not_replace_observed_system_evidence(self):
        from pysnmp.hlapi.v3arch import asyncio as api

        async def denied(*_args, **_kwargs):
            return None, 6, 0, []

        with snmp_agent(equipment=True) as state, patch.object(api, "next_cmd", new=denied):
            result = collect_snmp("127.0.0.1", credential(
                state["port"], scope="127.0.0.1", equipmentProfile="bridge-lldp", expectedSysObjectId=MODEL_OID,
            ), timeout=8)
        checks = {item["id"]: item for item in result["checks"]}
        self.assertEqual(checks["SNMP-SYSTEM"]["outcome"], "observed")
        self.assertEqual(checks["SNMP-MODEL"]["outcome"], "observed")
        self.assertEqual(checks["SNMP-VLANS"]["outcome"], "not_checked")
        self.assertTrue(checks["SNMP-VLANS"]["evidence"]["details"]["truncated"])
        self.assertNotIn("snmpVlans", result["inventory"])

    def test_stop_between_pdus_preserves_partial_equipment_evidence(self):
        with snmp_agent(equipment=True) as state:
            result = collect_snmp("127.0.0.1", credential(
                state["port"], scope="127.0.0.1", equipmentProfile="bridge-lldp", expectedSysObjectId=MODEL_OID,
            ), timeout=8, gate=lambda: state["next"] < 1)
            check = next(row for row in result["checks"] if row["id"] == "SNMP-VLANS")
            self.assertEqual(state["next"], 1)
            self.assertTrue(check["evidence"]["details"]["truncated"])
            self.assertFalse(check["evidence"]["details"]["complete"])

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

    def test_sys_services_is_read_in_the_same_system_request_and_stays_a_hint(self):
        from pysnmp.proto import rfc1902
        with snmp_agent(extra_records={(1, 3, 6, 1, 2, 1, 1, 7, 0): rfc1902.Integer32(72)}) as state:
            result = collect_snmp("127.0.0.1", credential(state["port"]), timeout=5)
        self.assertEqual(result["inventory"]["snmpSystem"]["sysServices"], 72)
        self.assertIn("1.3.6.1.2.1.1.7.0", result["checks"][0]["evidence"]["details"]["oids"])
        self.assertNotIn("category", result["inventory"])
        with snmp_agent() as state:  # an agent without the object (noSuchInstance) reports no value at all
            result = collect_snmp("127.0.0.1", credential(state["port"]), timeout=5)
        self.assertNotIn("sysServices", result["inventory"]["snmpSystem"])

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
