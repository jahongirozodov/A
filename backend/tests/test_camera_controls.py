"""CAM-01 ... CAM-23 controls judged from ONVIF evidence read from a controlled localhost device."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import unittest

from backend.arkon.camera_controls import MAX_RETENTION_SPAN_SECONDS, camera_checks
from backend.arkon.network import check, evidence
from backend.tests import onvif_fixtures as fx
from backend.tests.test_onvif_extended import collect



def moment(**offset):
    """A time relative to the clock at the moment of the call. Nothing is taken from the clock when the module is imported: a long test run
    would otherwise move the fixed instant away from the recorder fixture (which reads the clock when it is built) and shift span limits."""
    return datetime.now(timezone.utc) + timedelta(**offset)


def network_checks(refused=(), opened=(), timed_out=(), attempted=(21, 23)):
    summary = evidence("tcp_connect_summary", "127.0.0.1", {"attemptedPorts": list(attempted), "openPorts": list(opened), "refusedPorts": list(refused),
                                                           "timedOutPorts": list(timed_out), "errors": [], "responded": True, "requestedPorts": list(attempted)})
    rows = [check("NET-REACHABILITY", "Belgilangan TCP portlari", "observed", summary)]
    for port in opened:
        if port in (21, 23):
            rows.append(check(f"LEGACY-{port}", f"TCP/{port}", "observed", evidence("tcp_connect", f"127.0.0.1:{port}", {"port": port, "state": "open"})))
    return rows


def web_check(identifier, outcome, port=80, scheme=None):
    body = {"sourceEvidenceSha256": "0" * 64}
    if scheme:
        body["response"] = {"scheme": scheme, "port": port}
    item = check(identifier, identifier, outcome, evidence("web_response_analysis", f"127.0.0.1:{port}", body), "fixture")
    item["port"] = port
    return item


def web_port(scheme, port, outcomes=None):
    """The checks the web analysis writes for one port: WEB-05, WEB-09 and WEB-12 always, WEB-06 only for plain HTTP."""
    ids = ["WEB-05", "WEB-09", "WEB-12"] + (["WEB-06"] if scheme == "http" else [])
    return [web_check(name, (outcomes or {}).get(name, "pass"), port, scheme) for name in ids]


def run(spec=None, extra=(), **options):
    result, state = collect(spec or fx.device(), **options)
    controls, findings = camera_checks("127.0.0.1", result["checks"] + list(extra), result["inventory"])
    return {item["id"]: item for item in controls}, findings, result


def codes(findings):
    return sorted(item["checkId"] for item in findings)


class IdentityTests(unittest.TestCase):
    def test_camera_is_identified_from_its_own_services_and_video_source(self):
        controls, findings, _result = run()
        self.assertEqual((controls["CAM-01"]["outcome"], controls["CAM-02"]["outcome"], controls["CAM-03"]["outcome"]), ("observed", "not_applicable", "observed"))
        details = controls["CAM-03"]["evidence"]["details"]
        self.assertEqual((details["manufacturer"], details["model"], details["deviceReported"]), ("Loopback Manufacturer", "CAM-1", True))
        self.assertNotIn("SN-0001", json.dumps(controls))
        self.assertEqual(controls["CAM-01"]["evidence"]["details"]["sources"][0]["checkId"], "ONVIF-DEVICE")
        self.assertEqual(len(controls["CAM-01"]["evidence"]["details"]["sources"][0]["sha256"]), 64)
        self.assertEqual(findings, [])

    def test_recorder_is_identified_from_receivers(self):
        controls, _findings, _result = run(fx.recorder(2))
        self.assertEqual((controls["CAM-01"]["outcome"], controls["CAM-02"]["outcome"]), ("not_applicable", "observed"))

    def test_a_device_with_several_sources_and_no_recorder_signal_stays_unclassified(self):
        controls, _findings, result = run(fx.device(sources=["a", "b", "c", "d"]))
        self.assertEqual((controls["CAM-01"]["outcome"], controls["CAM-02"]["outcome"]), ("not_checked", "not_checked"))
        self.assertEqual(result["inventory"]["deviceRole"], "unclassified")
        self.assertNotIn("category", result["inventory"])

    def test_a_recorder_name_alone_is_tentative_never_observed(self):
        spec = fx.device(sources=["a", "b"])
        spec["info"]["Model"] = "XVR-5216"
        controls, _findings, result = run(spec)
        self.assertEqual(controls["CAM-02"]["outcome"], "tentative")
        self.assertEqual(controls["CAM-01"]["outcome"], "not_applicable")
        self.assertEqual(result["inventory"]["deviceRole"], "nvr")

    def test_a_port_or_a_banner_never_identifies_a_device(self):
        controls, _findings, _result = run(fx.device(services={}, sources=[]), extra=[check("HTTP-80", "HTTP", "observed", evidence("http_head", "127.0.0.1:80", {"headers": {"server": "Hikvision-Webs NVR"}}))])
        self.assertEqual((controls["CAM-01"]["outcome"], controls["CAM-02"]["outcome"]), ("not_checked", "not_checked"))

    def test_denied_or_missing_identity_is_mirrored_and_never_observed(self):
        controls, _findings, _result = run(fx.device(faults={"GetDeviceInformation": "NotAuthorized"}))
        for identifier in ("CAM-01", "CAM-02", "CAM-03"):
            self.assertEqual(controls[identifier]["outcome"], "permission_denied", identifier)
        spec = fx.device()
        spec["info"] = {"Manufacturer": "", "Model": "CAM-1", "FirmwareVersion": "1.0", "SerialNumber": "", "HardwareId": ""}
        controls, _findings, _result = run(spec)
        self.assertEqual(controls["CAM-03"]["outcome"], "not_checked")

    def test_forged_or_duplicated_source_evidence_is_not_used(self):
        result, _state = collect(fx.device())
        forged = deepcopy(result["checks"])
        next(item for item in forged if item["id"] == "ONVIF-DEVICE")["evidence"]["method"] = "web_response_analysis"
        controls, _ = camera_checks("127.0.0.1", forged, result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-03"], "not_checked")
        duplicated = result["checks"] + [deepcopy(next(item for item in result["checks"] if item["id"] == "ONVIF-DEVICE"))]
        controls, _ = camera_checks("127.0.0.1", duplicated, result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-01"], "not_checked")
        self.assertEqual(camera_checks("127.0.0.1", [], {})[0], [])
        self.assertEqual(camera_checks("127.0.0.1", [check("TCP-80", "TCP", "observed")], {})[0], [])


class ProtocolTests(unittest.TestCase):
    def test_http_enabled_in_onvif_is_a_finding(self):
        spec = fx.device(protocols=[("HTTPS", True, 443), ("HTTP", True, 80)])
        controls, _findings, _result = run(spec, extra=network_checks(refused=(21, 23)))
        self.assertEqual(controls["CAM-06"]["outcome"], "finding")
        self.assertIn("ONVIF HTTP", controls["CAM-06"]["reason"])

    def test_open_telnet_and_ftp_are_findings_with_their_own_records(self):
        controls, findings, _result = run(extra=network_checks(opened=(21, 23)))
        self.assertEqual(controls["CAM-06"]["outcome"], "finding")
        self.assertEqual(sorted((item["port"], item["severity"]) for item in findings if item["checkId"] == "CAM-06"), [(21, "O‘rta"), (23, "Yuqori")])

    def test_pass_needs_onvif_protocols_and_both_ports_refused(self):
        controls, findings, _result = run(extra=network_checks(refused=(21, 23)))
        self.assertEqual(controls["CAM-06"]["outcome"], "pass")
        self.assertEqual(findings, [])

    def test_an_unanswered_or_untested_port_is_not_a_pass(self):
        for extra in (network_checks(refused=(21,), timed_out=(23,)), network_checks(refused=(21,), attempted=(21,)), []):
            controls, _findings, _result = run(extra=extra)
            self.assertEqual(controls["CAM-06"]["outcome"], "not_checked")
        controls, _findings, _result = run(fx.device(faults={"GetNetworkProtocols": "NotAuthorized"}), extra=network_checks(refused=(21, 23)))
        self.assertNotEqual(controls["CAM-06"]["outcome"], "pass")

    def test_legacy_tls_on_a_web_port_is_a_finding(self):
        controls, _findings, _result = run(extra=network_checks(refused=(21, 23)) + [web_check("WEB-04", "finding", 443)])
        self.assertEqual(controls["CAM-06"]["outcome"], "finding")

    def test_a_protocol_list_that_does_not_say_http_is_off_is_never_a_pass(self):
        cases = {"empty list": [], "only rtsp": [("RTSP", True, 554)], "only https": [("HTTPS", True, 443)],
                 "enabled element missing": [("HTTP", None, 80), ("HTTPS", True, 443)],
                 "enabled is not a boolean": [("HTTP", "maybe", 80), ("HTTPS", True, 443)],
                 "enabled is blank": [("HTTP", " ", 80), ("HTTPS", True, 443)],
                 "http listed twice": [("HTTP", False, 80), ("HTTP", False, 8080)],
                 "list cut at 32 rows": [(f"P{index}", True, 1000 + index) for index in range(1, 34)] + [("HTTP", False, 80)]}
        for name, protocols in cases.items():
            controls, findings, _result = run(fx.device(protocols=protocols), extra=network_checks(refused=(21, 23)))
            self.assertEqual((controls["CAM-06"]["outcome"], findings), ("not_checked", []), name)
            self.assertIn("HTTP", controls["CAM-06"]["reason"], name)

    def test_an_enabled_http_service_is_a_finding_even_in_an_odd_list(self):
        for protocols in ([("HTTP", True, 80)], [("HTTP", "maybe", 80), ("HTTP", "TRUE", 8080)], [("HTTP", "1", 80)]):
            controls, _findings, _result = run(fx.device(protocols=protocols), extra=network_checks(refused=(21, 23)))
            self.assertEqual(controls["CAM-06"]["outcome"], "finding", protocols)

    def test_an_explicitly_disabled_http_service_is_read_as_off(self):
        for text in ("false", "0", "FALSE"):
            controls, _findings, _result = run(fx.device(protocols=[("HTTP", text, 80)]), extra=network_checks(refused=(21, 23)))
            self.assertEqual(controls["CAM-06"]["outcome"], "pass", text)
        result, _state = collect(fx.device(protocols=[("HTTP", "maybe", 80)]))
        row = result["inventory"]["onvif"]["GetNetworkProtocols"]["protocols"][0]
        self.assertEqual((row["enabled"], row["enabledReadable"]), (False, False))
        self.assertEqual([item for item in result["findings"] if item["checkId"] == "ONVIF-HTTP-ENABLED"], [])

    def test_a_damaged_enabled_value_is_not_read_as_off(self):
        result, _state = collect(fx.device(protocols=[("HTTP", False, 80), ("HTTPS", True, 443)]))
        protocols = next(item for item in result["checks"] if item["id"] == "ONVIF-PROTOCOLS")
        protocols["evidence"]["details"]["response"]["protocols"][0]["enabled"] = "yes"
        controls, _ = camera_checks("127.0.0.1", result["checks"] + network_checks(refused=(21, 23)), result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-06"], "not_checked")

    def test_a_web_tls_check_that_could_not_be_judged_is_never_dropped(self):
        base = network_checks(refused=(21, 23))
        for outcome in ("not_checked", "error", "unreachable", "permission_denied", "surprise"):
            controls, findings, _result = run(extra=base + [web_check("WEB-04", outcome, 443)])
            self.assertEqual((controls["CAM-06"]["outcome"], findings), ("not_checked", []), outcome)
            self.assertIn("WEB-04", controls["CAM-06"]["reason"])
            self.assertNotIn("eskirgan TLS protokoli qabul qilinmadi", controls["CAM-06"]["reason"])
        controls, _findings, _result = run(extra=base + [web_check("WEB-04", "finding", 443), web_check("WEB-04", "not_checked", 8443)])
        self.assertEqual(controls["CAM-06"]["outcome"], "finding")
        controls, _findings, _result = run(extra=base + [web_check("WEB-04", "pass", 443), web_check("WEB-04", "pass", 443)])
        self.assertEqual(controls["CAM-06"]["outcome"], "not_checked")

    def test_the_pass_text_claims_web_tls_only_when_a_web_port_was_judged(self):
        base = network_checks(refused=(21, 23))
        controls, _findings, _result = run(extra=base + [web_check("WEB-04", "pass", 443), web_check("WEB-04", "not_applicable", 80)])
        self.assertEqual(controls["CAM-06"]["outcome"], "pass")
        self.assertIn("1 ta veb-portda", controls["CAM-06"]["reason"])
        self.assertEqual(controls["CAM-06"]["evidence"]["details"]["webTlsPassed"], 1)
        controls, _findings, _result = run(extra=base)
        self.assertEqual(controls["CAM-06"]["outcome"], "pass")
        self.assertIn("baholanmadi", controls["CAM-06"]["reason"])
        self.assertNotIn("qabul qilinmadi", controls["CAM-06"]["reason"])


class StreamTests(unittest.TestCase):
    def test_cleartext_stream_address_is_a_low_finding_with_a_stated_limit(self):
        controls, findings, _result = run(fx.device(streams={"p1": "rtsp://127.0.0.1:554/live/1"}))
        self.assertEqual(controls["CAM-07"]["outcome"], "finding")
        self.assertEqual([(item["checkId"], item["severity"]) for item in findings], [("CAM-07", "Past")])
        self.assertIn("rtsps", controls["CAM-07"]["reason"])

    def test_credentials_in_a_stream_address_are_high_and_never_stored(self):
        controls, findings, result = run(fx.device(streams={"p1": "rtsps://operator:stream-secret@127.0.0.1/live/1"}))
        self.assertEqual(controls["CAM-07"]["outcome"], "finding")
        self.assertEqual(findings[0]["severity"], "Yuqori")
        self.assertNotIn("stream-secret", json.dumps([controls, findings, result]))

    def test_active_multicast_is_a_finding(self):
        spec = fx.device(profiles=[{"token": "p1", "name": "main", "encoding": "H264", "multicast": ("239.1.1.1", True)}])
        controls, _findings, _result = run(spec)
        self.assertEqual(controls["CAM-07"]["outcome"], "finding")
        self.assertIn("multicast", controls["CAM-07"]["reason"])

    def test_secure_addresses_and_no_multicast_pass_only_when_complete(self):
        controls, findings, _result = run()
        self.assertEqual((controls["CAM-07"]["outcome"], findings), ("pass", []))
        profiles = [{"token": f"p{index}", "name": "x", "encoding": "H264", "multicast": ("0.0.0.0", False)} for index in range(1, 7)]
        controls, _findings, _result = run(fx.device(profiles=profiles, streams={row["token"]: "rtsps://127.0.0.1/s" for row in profiles}))
        self.assertEqual(controls["CAM-07"]["outcome"], "not_checked")  # only four of six profiles were asked
        controls, _findings, _result = run(fx.device(streams={"p1": "file:///etc/passwd"}))
        self.assertEqual(controls["CAM-07"]["outcome"], "not_checked")
        controls, _findings, _result = run(fx.device(drop={"GetStreamUri"}))
        self.assertNotEqual(controls["CAM-07"]["outcome"], "pass")
        controls, _findings, _result = run(fx.device(faults={"GetProfiles": "NotAuthorized"}))
        self.assertNotEqual(controls["CAM-07"]["outcome"], "pass")

    def test_a_pass_states_that_only_the_offered_address_was_read(self):
        item = run()[0]["CAM-07"]
        self.assertEqual(item["outcome"], "pass")
        self.assertIn("oddiy (shifrlanmagan) RTSP", item["reason"])
        self.assertIn("oqim ochilmadi", item["reason"])

    def test_a_profile_list_that_does_not_match_its_count_is_not_a_pass(self):
        result, _state = collect(fx.device())
        profile = next(item for item in result["checks"] if item["id"] == "ONVIF-PROFILES")
        profile["evidence"]["details"]["response"]["profiles"] = []
        controls, _ = camera_checks("127.0.0.1", result["checks"], result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-07"], "not_checked")

    def test_a_stream_list_that_does_not_match_the_requested_profiles_is_not_a_pass(self):
        for damage in (lambda response: response.update(streams=[]), lambda response: response["streams"].append(dict(response["streams"][0]))):
            result, _state = collect(fx.device())
            streams = next(item for item in result["checks"] if item["id"] == "ONVIF-STREAMS")
            damage(streams["evidence"]["details"]["response"])
            controls, _ = camera_checks("127.0.0.1", result["checks"], result["inventory"])
            self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-07"], "not_checked")

    def test_unknown_multicast_autostart_is_not_a_pass(self):
        result, _state = collect(fx.device())
        profile = next(item for item in result["checks"] if item["id"] == "ONVIF-PROFILES")
        profile["evidence"]["details"]["response"]["profiles"][0]["multicast"] = {"configured": True, "autoStart": False, "autoStartReadable": False}
        controls, _ = camera_checks("127.0.0.1", result["checks"], result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-07"], "not_checked")


class ChannelTests(unittest.TestCase):
    def test_all_channels_connected_pass(self):
        controls, findings, _result = run(fx.recorder(3))
        self.assertEqual((controls["CAM-09"]["outcome"], findings), ("pass", []))
        self.assertEqual(controls["CAM-09"]["evidence"]["details"]["channels"], 3)

    def test_a_disconnected_channel_is_a_finding(self):
        spec = fx.recorder(3)
        spec["receivers"][1]["state"] = "NotConnected"
        controls, findings, _result = run(spec)
        self.assertEqual(controls["CAM-09"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["CAM-09"])
        self.assertEqual(controls["CAM-09"]["evidence"]["details"]["states"]["notconnected"], 1)

    def test_incomplete_or_unclear_channel_state_is_never_a_pass(self):
        for state in ("Connecting", "Unknown", "SomethingNew"):
            spec = fx.recorder(2)
            spec["receivers"][0]["state"] = state
            controls, findings, _result = run(spec)
            self.assertEqual((controls["CAM-09"]["outcome"], findings), ("observed", []), state)
        controls, _findings, _result = run(fx.recorder(2, faults={"GetReceiverState": "Other"}))
        self.assertEqual(controls["CAM-09"]["outcome"], "observed")
        controls, _findings, _result = run(fx.recorder(0))
        self.assertEqual(controls["CAM-09"]["outcome"], "observed")

    def test_repeated_receiver_tokens_are_never_a_pass(self):
        spec = fx.recorder(2)
        spec["receivers"][1]["token"] = "rx1"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-09"]["outcome"], findings), ("observed", []))
        details = controls["CAM-09"]["evidence"]["details"]
        self.assertEqual((details["complete"], details["tokensConsistent"]), (False, False))
        self.assertIn("takrorlangan", controls["CAM-09"]["reason"])
        spec["receivers"][0]["state"] = "NotConnected"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-09"]["outcome"], codes(findings)), ("finding", ["CAM-09"]))

    def test_a_state_row_that_names_no_listed_channel_is_never_a_pass(self):
        result, _state = collect(fx.recorder(2))
        stored = next(item for item in result["checks"] if item["id"] == "ONVIF-RECEIVERS")["evidence"]["details"]["response"]
        stored["states"][1]["receiverToken"] = "ghost"
        controls, findings = camera_checks("127.0.0.1", result["checks"], result["inventory"])
        self.assertEqual({item["id"]: item["outcome"] for item in controls}["CAM-09"], "observed")
        self.assertEqual(findings, [])

    def test_a_channel_set_to_never_connect_is_not_a_fault(self):
        spec = fx.recorder(3)
        spec["receivers"][2].update(mode="NeverConnect", state="NotConnected")
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-09"]["outcome"], findings), ("pass", []))
        self.assertEqual(controls["CAM-09"]["evidence"]["details"]["neverConnectNotConnected"], 1)
        self.assertIn("NeverConnect", controls["CAM-09"]["reason"])
        spec["receivers"][1]["state"] = "NotConnected"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-09"]["outcome"], codes(findings)), ("finding", ["CAM-09"]))
        spec = fx.recorder(1)
        spec["receivers"][0].update(mode="NeverConnect", state="NotConnected")
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-09"]["outcome"], findings), ("observed", []))

    def test_a_camera_has_no_channels_and_a_denied_read_is_mirrored(self):
        controls, _findings, _result = run()
        self.assertEqual(controls["CAM-09"]["outcome"], "not_applicable")
        controls, _findings, _result = run(fx.recorder(2, faults={"GetReceivers": "NotAuthorized"}))
        self.assertEqual(controls["CAM-09"]["outcome"], "permission_denied")


class ManagementTests(unittest.TestCase):
    def test_web_interface_findings_aggregate_to_one_control_and_one_record(self):
        controls, findings, _result = run(extra=[web_check("WEB-06", "finding"), web_check("WEB-05", "pass", 443)])
        self.assertEqual(controls["CAM-11"]["outcome"], "finding")
        self.assertEqual([(item["checkId"], item["severity"]) for item in findings], [("CAM-11", "O‘rta")])

    def test_pass_needs_every_evaluated_check_to_pass(self):
        controls, _findings, _result = run(extra=web_port("http", 80) + web_port("https", 443))
        self.assertEqual(controls["CAM-11"]["outcome"], "pass")
        controls, _findings, _result = run(extra=web_port("http", 80) + web_port("https", 443, {"WEB-05": "not_checked"}))
        self.assertEqual(controls["CAM-11"]["outcome"], "observed")
        controls, _findings, _result = run(extra=web_port("http", 80, {"WEB-06": "not_checked"}) + web_port("https", 443))
        self.assertEqual(controls["CAM-11"]["outcome"], "observed")
        controls, _findings, _result = run()
        self.assertEqual(controls["CAM-11"]["outcome"], "not_checked")

    def test_an_https_only_camera_passes_without_claiming_the_cleartext_check(self):
        controls, findings, _result = run(extra=web_port("https", 443))
        item = controls["CAM-11"]
        self.assertEqual((item["outcome"], findings), ("pass", []))
        self.assertEqual((item["evidence"]["details"]["judged"], item["evidence"]["details"]["notEvaluated"]), (["WEB-05", "WEB-09", "WEB-12"], ["WEB-06"]))
        claimed, _, not_evaluated = item["reason"].partition("Baholanmagan:")
        self.assertNotIn("shifrlanmagan kanal", claimed)
        self.assertIn("WEB-06", not_evaluated)
        self.assertIn("HEAD", item["reason"])

    def test_a_pass_names_only_the_checks_that_were_judged(self):
        controls, _findings, _result = run(extra=web_port("http", 80))
        self.assertEqual(controls["CAM-11"]["outcome"], "pass")
        self.assertEqual(controls["CAM-11"]["evidence"]["details"]["judged"], ["WEB-05", "WEB-06", "WEB-09", "WEB-12"])
        self.assertIn("shifrlanmagan kanal", controls["CAM-11"]["reason"])
        self.assertNotIn("Baholanmagan", controls["CAM-11"]["reason"])

    def test_a_single_passing_check_is_never_a_pass(self):
        for check_id in ("WEB-05", "WEB-09", "WEB-12", "WEB-06"):
            controls, _findings, _result = run(extra=[web_check(check_id, "pass", 443, "https")])
            self.assertEqual(controls["CAM-11"]["outcome"], "observed", check_id)
            self.assertNotIn("pass", {controls["CAM-11"]["outcome"]})

    def test_an_incomplete_or_malformed_port_is_never_a_pass(self):
        https = web_port("https", 443)
        cases = {
            "an HTTP port without its cleartext check": [item for item in web_port("http", 80) if item["id"] != "WEB-06"],
            "a port whose scheme was not recorded": [web_check(name, "pass", 443) for name in ("WEB-05", "WEB-09", "WEB-12")],
            "a cleartext check on an HTTPS port": https + [web_check("WEB-06", "pass", 443, "https")],
            "a repeated check": https + [web_check("WEB-12", "pass", 443, "https")],
            "a missing check": [item for item in https if item["id"] != "WEB-09"],
            "an unknown outcome": web_port("https", 443, {"WEB-09": "mystery"}),
            "a failed read": web_port("https", 443, {"WEB-12": "error"}),
            "a denied read": web_port("https", 443, {"WEB-05": "permission_denied"}),
        }
        for name, extra in cases.items():
            controls, findings, _result = run(extra=extra)
            self.assertEqual(controls["CAM-11"]["outcome"], "observed", name)
            self.assertEqual(findings, [], name)
        mixed = web_port("https", 443) + [web_check("WEB-05", "pass", 8443, "https")]
        controls, _findings, _result = run(extra=mixed)
        self.assertEqual(controls["CAM-11"]["outcome"], "observed")

    def test_a_finding_on_any_port_wins_over_passes_on_the_others(self):
        controls, findings, _result = run(extra=web_port("https", 443) + web_port("http", 80, {"WEB-06": "finding"}))
        self.assertEqual((controls["CAM-11"]["outcome"], codes(findings)), ("finding", ["CAM-11"]))


class AccountTests(unittest.TestCase):
    def test_factory_like_names_are_tentative_and_the_password_is_never_tested(self):
        controls, _findings, _result = run(fx.device(users=[("admin", "Administrator"), ("viewer", "User")]))
        item = controls["CAM-13"]
        self.assertEqual(item["outcome"], "tentative")
        self.assertEqual(item["evidence"]["details"]["factoryLikeNames"], ["admin"])
        self.assertFalse(item["evidence"]["details"]["passwordTested"])

    def test_no_account_name_ever_gives_a_pass(self):
        for users in ([("installer", "Administrator")], [], [("ROOT", "Administrator")]):
            controls, _findings, _result = run(fx.device(users=users))
            self.assertIn(controls["CAM-13"]["outcome"], {"observed", "tentative"})
            self.assertNotEqual(controls["CAM-13"]["outcome"], "pass")

    def test_a_cut_account_list_does_not_claim_that_no_factory_name_exists(self):
        controls, _findings, _result = run(fx.device(users=[(f"user{index}", "User") for index in range(130)]))
        item = controls["CAM-13"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("kesilgan", item["reason"])
        self.assertNotIn("topilmadi", item["reason"])
        users = [("admin", "Administrator")] + [(f"user{index}", "User") for index in range(130)]
        self.assertEqual(run(fx.device(users=users))[0]["CAM-13"]["outcome"], "tentative")  # a factory-like name that was read still counts

    def test_a_denied_account_list_is_permission_denied(self):
        controls, _findings, _result = run(fx.device(faults={"GetUsers": "NotAuthorized"}))
        self.assertEqual((controls["CAM-13"]["outcome"], controls["CAM-22"]["outcome"]), ("permission_denied", "permission_denied"))

    def test_administrator_count_is_a_measurement_without_a_verdict(self):
        controls, findings, _result = run(fx.device(users=[("a", "Administrator"), ("b", "Administrator"), ("c", "User")]))
        self.assertEqual(controls["CAM-22"]["outcome"], "observed")
        self.assertEqual(controls["CAM-22"]["measurement"], {"value": 2, "unit": "accounts"})
        self.assertEqual(findings, [])

    def test_a_count_is_taken_only_from_accounts_read_in_full(self):
        cases = {
            "blank levels": [("a", ""), ("b", "")],
            "one blank level": [("a", "Administrator"), ("b", "")],
            "unknown level": [("a", "Weird")],
            "empty list": [],
            "nameless account": [("", "Administrator")],
            "repeated name": [("a", "Administrator"), ("A", "Administrator")],
        }
        for name, users in cases.items():
            controls, findings, _result = run(fx.device(users=users))
            self.assertEqual(controls["CAM-22"]["outcome"], "not_checked", name)
            self.assertNotIn("measurement", controls["CAM-22"], name)
            self.assertEqual(findings, [], name)
            self.assertNotIn("0 tasi administrator", controls["CAM-22"]["reason"], name)
        controls, _findings, _result = run(fx.device(users=[("a", "administrator"), ("b", "OPERATOR"), ("c", "Extended")]))
        self.assertEqual(controls["CAM-22"]["measurement"], {"value": 1, "unit": "accounts"})

    def test_an_anonymous_level_account_is_a_finding_and_a_cut_list_is_unknown(self):
        controls, findings, _result = run(fx.device(users=[("guest", "Anonymous"), ("a", "Administrator")]))
        self.assertEqual(controls["CAM-22"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["CAM-22"])
        controls, _findings, _result = run(fx.device(users=[(f"user{index}", "User") for index in range(130)]))
        self.assertEqual(controls["CAM-22"]["outcome"], "not_checked")
        self.assertNotIn("measurement", controls["CAM-22"])


class CertificateTests(unittest.TestCase):
    def tls(self, **certificate):
        base = {"sha256Fingerprint": "a" * 64, "notBefore": "2026-01-01T00:00:00+00:00", "notAfter": "2030-01-01T00:00:00+00:00", "expired": False, "notYetValid": False,
                "daysRemaining": 900, "publicKey": {"algorithm": "RSA", "bits": 2048}, "signatureHash": "sha256", "signatureReadable": True}
        return check("ONVIF-TLS", "TLS", "observed", evidence("onvif_tls_certificate", "127.0.0.1:443", {"verified": True, "certificate": {**base, **certificate}}))

    def judge(self, *extra, replace=True):
        result, _state = collect(fx.device())
        checks = [item for item in result["checks"] if item["id"] != "ONVIF-TLS"] if replace else result["checks"]
        controls, findings = camera_checks("127.0.0.1", checks + list(extra), result["inventory"])
        return {item["id"]: item for item in controls}["CAM-14"], findings

    def test_the_real_verified_certificate_passes(self):
        controls, findings, _result = run()
        self.assertEqual((controls["CAM-14"]["outcome"], findings), ("pass", []))

    def test_weak_expired_or_unreadable_certificates_do_not_pass(self):
        item, findings = self.judge(self.tls(publicKey={"algorithm": "RSA", "bits": 1024}))
        self.assertEqual((item["outcome"], codes(findings)), ("finding", ["CAM-14"]))
        item, _findings = self.judge(self.tls(signatureHash="sha1"))
        self.assertEqual(item["outcome"], "finding")
        item, _findings = self.judge(self.tls(expired=True))
        self.assertEqual(item["outcome"], "finding")
        item, _findings = self.judge(self.tls(publicKey=None))
        self.assertEqual(item["outcome"], "not_checked")
        item, _findings = self.judge(self.tls(notAfter=None))
        self.assertEqual(item["outcome"], "not_checked")

    def test_a_web_port_certificate_finding_counts_and_a_failed_verification_is_mirrored(self):
        item, findings = self.judge(web_check("WEB-03", "finding", 443), replace=False)
        self.assertEqual((item["outcome"], codes(findings)), ("finding", ["CAM-14"]))
        controls, _findings, _result = run(fx.device(), mutate=lambda credential: credential.pop("caFile"))
        self.assertEqual(controls["CAM-14"]["outcome"], "error")


class TimeTests(unittest.TestCase):
    def test_ntp_with_small_difference_passes_and_a_large_one_is_a_finding(self):
        controls, _findings, _result = run()
        self.assertEqual(controls["CAM-15"]["outcome"], "pass")
        controls, _findings, _result = run(fx.device(time={"type": "NTP", "offset": 1000}))
        self.assertEqual(controls["CAM-15"]["outcome"], "finding")
        controls, _findings, _result = run(fx.device(time={"type": "NTP", "offset": -1000}))
        self.assertEqual(controls["CAM-15"]["outcome"], "finding")

    def test_manual_time_without_ntp_is_a_finding_and_with_ntp_is_unknown(self):
        controls, findings, _result = run(fx.device(time={"type": "Manual", "offset": 0}, ntp={"fromDhcp": False, "servers": []}))
        self.assertEqual((controls["CAM-15"]["outcome"], codes(findings)), ("finding", ["CAM-15"]))
        controls, findings, _result = run(fx.device(time={"type": "Manual", "offset": 0}))
        self.assertEqual((controls["CAM-15"]["outcome"], findings), ("observed", []))

    def test_ntp_from_dhcp_counts_and_an_unread_ntp_setting_is_not_a_pass(self):
        controls, _findings, _result = run(fx.device(ntp={"fromDhcp": True, "servers": []}))
        self.assertEqual(controls["CAM-15"]["outcome"], "pass")
        self.assertIn("DHCP orqali", controls["CAM-15"]["reason"])
        self.assertNotIn("NTP serveri sozlangan", controls["CAM-15"]["reason"])
        controls, _findings, _result = run(fx.device(ntp={"fromDhcp": False, "servers": []}))
        self.assertEqual(controls["CAM-15"]["outcome"], "observed")
        controls, _findings, _result = run(fx.device(faults={"GetNTP": "NotAuthorized"}))
        self.assertEqual(controls["CAM-15"]["outcome"], "observed")
        controls, _findings, _result = run(fx.device(faults={"GetSystemDateAndTime": "NotAuthorized"}))
        self.assertEqual(controls["CAM-15"]["outcome"], "permission_denied")

    def test_the_audit_never_contacts_the_ntp_servers(self):
        controls, _findings, result = run()
        self.assertFalse(controls["CAM-15"]["evidence"]["details"]["serversContacted"])
        self.assertFalse(result["inventory"]["onvif"]["GetNTP"]["serversContacted"])


class ExternalServiceTests(unittest.TestCase):
    def test_dynamic_dns_is_a_finding_and_a_disabled_one_is_not_a_pass(self):
        controls, findings, _result = run(fx.device(ddns={"type": "ClientUpdates", "name": "camera.example.invalid"}))
        self.assertEqual((controls["CAM-17"]["outcome"], codes(findings)), ("finding", ["CAM-17"]))
        controls, findings, _result = run()
        self.assertEqual((controls["CAM-17"]["outcome"], findings), ("observed", []))
        controls, _findings, _result = run(fx.device(faults={"GetDynamicDNS": "ActionNotSupported"}))
        self.assertEqual(controls["CAM-17"]["outcome"], "not_applicable")

    def test_streams_pointing_to_other_hosts_are_listed_not_followed(self):
        controls, _findings, _result = run(fx.device(streams={"p1": "rtsps://cloud-relay.invalid:322/live"}))
        self.assertEqual(controls["CAM-17"]["evidence"]["details"]["externalStreamHosts"], ["cloud-relay.invalid"])


class RecordingTests(unittest.TestCase):
    def test_active_jobs_with_fresh_data_pass(self):
        controls, findings, _result = run(fx.recorder(2))
        self.assertEqual((controls["CAM-19"]["outcome"], findings), ("pass", []))

    def test_error_idle_and_stale_recording_are_findings(self):
        spec = fx.recorder(2)
        spec["jobs"][0]["state"] = "Error"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-19"]["outcome"], codes(findings)), ("finding", ["CAM-19"]))
        spec = fx.recorder(2)
        spec["jobs"][1]["mode"] = "Idle"
        controls, _findings, _result = run(spec)
        self.assertEqual(controls["CAM-19"]["outcome"], "finding")
        spec = fx.recorder(2)
        spec["summary"]["until"] = moment(hours=-2)
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-19"]["outcome"], codes(findings)), ("finding", ["CAM-19"]))

    def test_stale_data_is_a_suspected_finding_because_recording_may_follow_motion(self):
        spec = fx.recorder(2)
        spec["summary"]["until"] = moment(hours=-2)
        controls, findings, _result = run(spec)
        self.assertEqual([(item["checkId"], item["confidence"]) for item in findings], [("CAM-19", "suspected")])
        self.assertIn("Harakat bo‘yicha", controls["CAM-19"]["reason"])

    def test_a_job_state_that_is_not_confirmed_active_is_never_a_pass(self):
        for state in ("Stalled", "", "   ", None, "Unknown", "Activee"):
            spec = fx.recorder(2)
            spec["jobs"][0]["state"] = state
            controls, findings, _result = run(spec)
            self.assertEqual((controls["CAM-19"]["outcome"], findings), ("observed", []), repr(state))
            details = controls["CAM-19"]["evidence"]["details"]
            self.assertEqual((details["statesUnconfirmed"], details["complete"], details["confirmedActive"]), (1, False, 1), repr(state))
            self.assertIn("faol (Active) deb ko‘rsatilmadi", controls["CAM-19"]["reason"])

    def test_a_job_whose_own_state_is_idle_is_a_finding_even_when_it_is_configured_active(self):
        for state in ("Idle", "idle", " IDLE "):
            spec = fx.recorder(2)
            spec["jobs"][1]["state"] = state
            controls, findings, _result = run(spec)
            self.assertEqual((controls["CAM-19"]["outcome"], codes(findings)), ("finding", ["CAM-19"]), state)
            self.assertIn("Idle", controls["CAM-19"]["reason"])
            self.assertEqual(controls["CAM-19"]["evidence"]["details"]["idle"], 1)

    def test_active_is_read_without_regard_to_case_and_a_missing_state_row_is_unread(self):
        spec = fx.recorder(2)
        for row in spec["jobs"]:
            row["state"] = "active"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-19"]["outcome"], findings), ("pass", []))
        result, _state = collect(fx.recorder(2))
        stored = next(item for item in result["checks"] if item["id"] == "ONVIF-RECORDING-JOBS")["evidence"]["details"]["response"]
        del stored["states"][0]
        controls, _findings = camera_checks("127.0.0.1", result["checks"], result["inventory"])
        item = {row["id"]: row for row in controls}["CAM-19"]
        self.assertEqual((item["outcome"], item["evidence"]["details"]["statesUnread"]), ("observed", 1))

    def test_repeated_job_tokens_are_never_a_pass(self):
        spec = fx.recorder(2)
        spec["jobs"][1]["token"] = "job1"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-19"]["outcome"], findings), ("observed", []))
        details = controls["CAM-19"]["evidence"]["details"]
        self.assertEqual((details["complete"], details["tokensConsistent"]), (False, False))
        self.assertIn("takrorlangan", controls["CAM-19"]["reason"])
        spec["jobs"][0]["state"] = "Error"
        controls, findings, _result = run(spec)
        self.assertEqual((controls["CAM-19"]["outcome"], codes(findings)), ("finding", ["CAM-19"]))

    def test_unknown_or_unconfirmed_recording_is_never_a_pass(self):
        cases = {"no jobs": fx.recorder(2, jobs=[]), "state read dropped": fx.recorder(2, drop={"GetRecordingJobState"}),
                 "no summary": fx.recorder(2, faults={"GetRecordingSummary": "NotAuthorized"}),
                 "data from the future": fx.recorder(2)}
        cases["data from the future"]["summary"]["until"] = moment(hours=3)
        for name, spec in cases.items():
            controls, findings, _result = run(spec)
            self.assertEqual((controls["CAM-19"]["outcome"], findings), ("observed", []), name)
        controls, _findings, _result = run(fx.recorder(2, faults={"GetRecordingJobs": "NotAuthorized"}))
        self.assertEqual(controls["CAM-19"]["outcome"], "permission_denied")

    def test_a_camera_without_a_recording_service_is_not_checked(self):
        controls, _findings, _result = run()
        self.assertEqual((controls["CAM-19"]["outcome"], controls["CAM-20"]["outcome"]), ("not_checked", "not_checked"))


class RetentionTests(unittest.TestCase):
    def test_effective_span_is_a_measurement_in_seconds(self):
        controls, findings, _result = run(fx.recorder(2))
        item = controls["CAM-20"]
        self.assertEqual((item["outcome"], findings), ("observed", []))
        self.assertEqual(item["measurement"]["unit"], "seconds")
        self.assertAlmostEqual(item["measurement"]["value"], 12 * 86400 - 30, delta=5)
        self.assertGreater(item["port"], 0)
        self.assertEqual(item["evidence"]["target"], f"127.0.0.1:{item['port']}")

    def test_configured_and_capacity_based_retention_are_only_context(self):
        spec = fx.recorder(2)
        spec["recordings"][0]["retention"] = "P7D"
        spec["recordings"][1]["retention"] = "P30D"
        details = run(spec)[0]["CAM-20"]["evidence"]["details"]
        self.assertEqual((details["configuredMaxRetentionSeconds"], details["capacityBasedRecordingPresent"]), (7 * 86400, False))
        details = run(fx.recorder(2))[0]["CAM-20"]["evidence"]["details"]
        self.assertEqual((details["configuredMaxRetentionSeconds"], details["capacityBasedRecordingPresent"]), (None, True))

    def test_a_summary_without_recordings_or_with_an_implausible_span_gives_no_measurement(self):
        def judged(**change):
            spec = fx.recorder(2)
            spec["summary"].update(change)
            item = run(spec)[0]["CAM-20"]
            self.assertNotIn("measurement", item, change)
            return item
        self.assertEqual(judged(number=0)["outcome"], "observed")
        for number in ("", "many", "-1", None):
            self.assertEqual(judged(number=number)["outcome"], "not_checked", number)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(judged(**{"from": epoch})["outcome"], "not_checked")
        self.assertEqual(judged(**{"from": datetime(1999, 12, 31, tzinfo=timezone.utc)})["outcome"], "not_checked")
        self.assertEqual(judged(until=moment(days=2))["outcome"], "not_checked")
        controls, _findings, _result = run(fx.recorder(2))
        self.assertEqual(controls["CAM-20"]["measurement"]["unit"], "seconds")
        # The span limit is tested against the recorder's own newest time, so the result does not depend on how long the run has been going.
        limit = MAX_RETENTION_SPAN_SECONDS
        spec = fx.recorder(2)
        spec["summary"]["from"] = spec["summary"]["until"] - timedelta(seconds=limit)
        self.assertEqual(run(spec)[0]["CAM-20"]["measurement"], {"value": limit, "unit": "seconds"})
        spec = fx.recorder(2)
        spec["summary"]["from"] = spec["summary"]["until"] - timedelta(seconds=limit + 1)
        item = run(spec)[0]["CAM-20"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertNotIn("measurement", item)
        spec = fx.recorder(2)
        spec["summary"]["from"] = spec["summary"]["until"] - timedelta(days=3651)
        self.assertEqual(run(spec)[0]["CAM-20"]["outcome"], "not_checked")

    def test_missing_or_contradictory_times_give_no_measurement(self):
        spec = fx.recorder(2)
        spec["summary"]["until"] = spec["summary"]["from"] - timedelta(days=1)
        controls, _findings, _result = run(spec)
        self.assertEqual(controls["CAM-20"]["outcome"], "not_checked")
        self.assertNotIn("measurement", controls["CAM-20"])
        controls, _findings, _result = run(fx.recorder(2, faults={"GetRecordingSummary": "ActionNotSupported"}))
        self.assertEqual(controls["CAM-20"]["outcome"], "not_applicable")


class DamagedEvidenceTests(unittest.TestCase):
    """A tampered or damaged stored snapshot leaves a control without a verdict; it never stops the device record."""

    def damage(self, check_id, change):
        result, _state = collect(fx.recorder(2))
        change(next(item for item in result["checks"] if item["id"] == check_id)["evidence"]["details"]["response"])
        return result

    def test_wrong_inner_types_give_no_verdict_and_do_not_raise(self):
        cases = {"ONVIF-RECEIVERS": ("CAM-09", lambda response: response.update(receivers="not a list")),
                 "ONVIF-RECORDING-JOBS": ("CAM-19", lambda response: response.update(jobs=7)),
                 "ONVIF-RECORDINGS": ("CAM-20", lambda response: response["recordings"][0].update(maxRetentionSeconds="week")),
                 "ONVIF-USERS": ("CAM-22", lambda response: response.update(users=None)),
                 "ONVIF-PROTOCOLS": ("CAM-06", lambda response: response.update(protocols=3))}
        for check_id, (control, change) in cases.items():
            result = self.damage(check_id, change)
            controls, _findings = camera_checks("127.0.0.1", result["checks"], result["inventory"])
            outcomes = {item["id"]: item["outcome"] for item in controls}
            self.assertEqual(outcomes[control], "not_checked", check_id)
            self.assertIn("CAM-01", outcomes)

    def test_a_non_text_firmware_leaves_the_lifecycle_controls_without_a_verdict(self):
        from backend.arkon.camera_lifecycle import camera_lifecycle_checks
        result = self.damage("ONVIF-DEVICE", lambda response: response.update(FirmwareVersion=12345))
        results, findings = camera_lifecycle_checks("127.0.0.1", 443, result["checks"], lambda vendor, model: None)
        self.assertEqual(({item["id"]: item["outcome"] for item in results}, findings), ({"CAM-04": "not_checked", "CAM-21": "not_checked"}, []))


class NotExposedTests(unittest.TestCase):
    def test_facts_onvif_does_not_show_are_not_checked_with_the_reason(self):
        controls, _findings, _result = run(fx.recorder(2))
        for identifier in ("CAM-16", "CAM-18", "CAM-23"):
            self.assertEqual(controls[identifier]["outcome"], "not_checked", identifier)
            self.assertIsNone(controls[identifier]["evidence"])
        controls, _findings, _result = run()
        self.assertNotIn("CAM-18", controls)
        self.assertIn("parol", controls["CAM-23"]["reason"])

    def test_the_audit_never_asks_for_backup_logs_or_configuration(self):
        _controls, _findings, result = run(fx.recorder(2))
        self.assertTrue(set(result["inventory"]["onvif"]).isdisjoint({"GetSystemBackup", "GetSystemLog", "GetSystemUris", "GetSystemSupportInformation"}))


if __name__ == "__main__":
    unittest.main()
