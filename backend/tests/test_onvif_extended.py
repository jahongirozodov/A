"""The extended read-only ONVIF phase against a controlled localhost device: what is read, where, and what stops it."""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from backend.arkon import onvif, onvif_services
from backend.arkon.onvif_extended import resolve_endpoint
from backend.tests import onvif_fixtures as fx
from backend.tests.test_onvif import TEST_PASSWORD, tls_fixture

BASE_OPERATIONS = {item[0] for item in onvif.OPERATIONS}


def collect(spec, gate=None, mutate=None, **options):
    with tls_fixture(script=fx.answer(spec), **options) as (credential, state):
        if mutate:
            mutate(credential)
        kwargs = {"gate": gate(state)} if gate else {}
        result = onvif.collect_onvif("127.0.0.1", credential, timeout=5, extended=True, **kwargs)
    return result, state


def by_id(result):
    found = {}
    for item in result["checks"]:
        found.setdefault(item["id"], []).append(item)
    return found


def outcomes(result):
    return {identifier: items[0]["outcome"] for identifier, items in by_id(result).items()}


class ExtendedReadTests(unittest.TestCase):
    def test_camera_read_sends_only_allowlisted_get_operations_on_the_reported_paths(self):
        result, state = collect(fx.device())
        self.assertEqual(state["unexpected"], [])
        served = state["served"]
        self.assertTrue(all(operation.startswith("Get") for operation, _path in served))
        self.assertTrue({operation for operation, _path in served} <= BASE_OPERATIONS | set(onvif_services.BY_NAME))
        media = {operation for operation, path in served if path == "/onvif/media_service"}
        self.assertEqual(media, {"GetVideoSources", "GetProfiles", "GetStreamUri"})
        self.assertTrue(all(path == "/onvif/device_service" for operation, path in served if operation in BASE_OPERATIONS | {"GetServices", "GetUsers", "GetDynamicDNS"}))
        self.assertFalse(any(operation in {"GetRecordings", "GetReceivers", "GetRecordingSummary"} for operation, _path in served))
        states = outcomes(result)
        for identifier in ("ONVIF-TLS", "ONVIF-SERVICES", "ONVIF-ENDPOINTS", "ONVIF-USERS", "ONVIF-DDNS", "ONVIF-VIDEO-SOURCES", "ONVIF-PROFILES", "ONVIF-STREAMS"):
            self.assertEqual(states[identifier], "observed", identifier)
        self.assertNotIn("ONVIF-EXTENDED", states)
        self.assertEqual(result["inventory"]["deviceRole"], "camera")
        self.assertEqual(result["inventory"]["category"], "camera")
        self.assertEqual(result["inventory"]["onvifEndpoint"]["path"], "/onvif/device_service")
        endpoints = by_id(result)["ONVIF-ENDPOINTS"][0]["evidence"]["details"]
        self.assertFalse(endpoints["xAddrsFollowedToOtherHosts"])
        self.assertFalse(state["plaintextPasswordReceived"])

    def test_no_secret_account_password_or_stream_credential_is_stored(self):
        spec = fx.device(streams={"p1": "rtsp://operator:stream-secret@127.0.0.1:554/live/1?token=query-secret"})
        result, _state = collect(spec)
        text = json.dumps(result)
        for forbidden in (TEST_PASSWORD, "do-not-export", "stream-secret", "query-secret", "UsernameToken", "operator:"):
            self.assertNotIn(forbidden, text)
        stream = result["inventory"]["onvif"]["GetStreamUri"]["streams"][0]
        self.assertTrue(stream["userInfoPresent"] and stream["queryPresent"])
        self.assertEqual(result["inventory"]["onvif"]["GetUsers"]["users"][0], {"name": "installer", "level": "Administrator"})

    def test_recorder_read_covers_search_recording_and_receivers(self):
        result, state = collect(fx.recorder(3))
        served = [operation for operation, _path in state["served"]]
        self.assertEqual(state["unexpected"], [])
        for operation, count in (("GetRecordingSummary", 1), ("GetRecordings", 1), ("GetRecordingJobs", 1), ("GetRecordingJobState", 3),
                                 ("GetReceivers", 1), ("GetReceiverState", 3)):
            self.assertEqual(served.count(operation), count, operation)
        self.assertEqual({path for operation, path in state["served"] if operation.startswith(("GetRecording", "GetReceiver")) and operation != "GetReceivers"} - {"/onvif/recording_service", "/onvif/search_service", "/onvif/receiver_service"}, set())
        data = result["inventory"]["onvif"]
        self.assertEqual(data["GetReceivers"]["receiverCount"], 3)
        self.assertEqual([row["state"] for row in data["GetReceivers"]["states"]], ["Connected"] * 3)
        self.assertEqual(data["GetRecordingJobs"]["states"][0]["state"], "Active")
        self.assertEqual(result["inventory"]["deviceRole"], "nvr")
        self.assertEqual(result["inventory"]["deviceType"], "NVR / DVR")

    def test_a_reported_address_of_another_host_is_never_contacted(self):
        spec = fx.device(services={"Media": "https://other.invalid/onvif/media_service"})
        result, state = collect(spec)
        self.assertFalse(any(path != "/onvif/device_service" for _operation, path in state["served"]))
        row = next(item for item in by_id(result)["ONVIF-ENDPOINTS"][0]["evidence"]["details"]["endpoints"] if item["service"] == "Media")
        self.assertEqual((row["followed"], row["reason"], row["reportedHost"]), (False, "other_host", "other.invalid"))
        self.assertNotIn("ONVIF-VIDEO-SOURCES", by_id(result))

    def test_only_the_path_of_an_address_naming_the_audited_host_is_used(self):
        # Same host by IP and by the TLS name the operator gave: the path is used, on the approved port and scheme.
        for address in ("http://127.0.0.1:8080/onvif/media_service", "https://loopback.test:9999/onvif/media_service", "https://127.0.0.1/ONVIF/Media_Service"):
            with self.subTest(address=address):
                result, state = collect(fx.device(services={"Media": address}))
                paths = {path for operation, path in state["served"] if operation == "GetProfiles"}
                self.assertEqual(paths, {"/" + address.split("/", 3)[3]})
                self.assertEqual(outcomes(result)["ONVIF-PROFILES"], "observed")

    def test_unusable_service_paths_are_not_followed(self):
        for address in ("https://127.0.0.1/etc/passwd", "https://127.0.0.1/onvif/../../admin", "https://127.0.0.1/onvif//media", "https://127.0.0.1/onvif/",
                        "https://127.0.0.1/onvif/media?x=1", "ftp://127.0.0.1/onvif/media", "https://[::1/onvif/media"):
            with self.subTest(address=address):
                row = resolve_endpoint("Media", {"Media": address}, "127.0.0.1", "loopback.test")
                self.assertFalse(row["followed"])
                self.assertIn(row["reason"], {"invalid_path", "other_host"})
        self.assertEqual(resolve_endpoint("Media", {}, "127.0.0.1", "x")["reason"], "not_reported")

    def test_a_denied_read_is_permission_denied_and_the_other_reads_continue(self):
        result, state = collect(fx.device(faults={"GetUsers": "NotAuthorized"}))
        states = outcomes(result)
        self.assertEqual(states["ONVIF-USERS"], "permission_denied")
        self.assertEqual(states["ONVIF-PROFILES"], "observed")
        self.assertNotIn("GetUsers", result["inventory"]["onvif"])
        self.assertEqual(state["unexpected"], [])

    def test_an_http_level_refusal_ends_the_phase_while_a_soap_fault_does_not(self):
        for status in (401, 403):
            result, state = collect(fx.device(status={"GetUsers": status}))
            states = outcomes(result)
            self.assertEqual(states["ONVIF-USERS"], "permission_denied", status)
            served = [operation for operation, _path in state["served"]]
            self.assertEqual(served.count("GetUsers"), 1)
            self.assertNotIn("GetDynamicDNS", served)
            self.assertNotIn("GetProfiles", served)
            self.assertEqual(states["ONVIF-EXTENDED"], "not_checked")
            self.assertIn("HTTP darajasida", by_id(result)["ONVIF-EXTENDED"][0]["reason"])
        result, _state = collect(fx.device(faults={"GetUsers": "NotAuthorized"}))
        self.assertNotIn("ONVIF-EXTENDED", outcomes(result))

    def test_a_refused_stream_address_read_keeps_its_permission_denied_result(self):
        result, state = collect(fx.device(status={"GetStreamUri": 403}))
        self.assertEqual(outcomes(result)["ONVIF-STREAMS"], "permission_denied")
        self.assertEqual([operation for operation, _path in state["served"]].count("GetStreamUri"), 1)
        self.assertEqual(outcomes(result)["ONVIF-EXTENDED"], "not_checked")

    def test_unsupported_operation_is_not_applicable_and_other_faults_are_errors(self):
        result, _state = collect(fx.device(faults={"GetDynamicDNS": "ActionNotSupported", "GetVideoSources": "Other"}))
        states = outcomes(result)
        self.assertEqual(states["ONVIF-DDNS"], "not_applicable")
        self.assertEqual(states["ONVIF-VIDEO-SOURCES"], "error")
        self.assertEqual(states["ONVIF-PROFILES"], "observed")

    def test_truncated_invalid_and_entity_responses_never_become_data(self):
        envelope = fx._wrap("GetProfiles", "").decode()
        bad = {"GetProfiles": envelope[: len(envelope) // 2].encode(),
               "GetUsers": b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
               "GetDynamicDNS": b"\xff\xfe not xml",
               "GetVideoSources": fx._wrap("GetProfiles", "")}
        result, _state = collect(fx.device(raw=bad))
        states = outcomes(result)
        for identifier in ("ONVIF-PROFILES", "ONVIF-USERS", "ONVIF-DDNS", "ONVIF-VIDEO-SOURCES"):
            self.assertEqual(states[identifier], "error", identifier)
        self.assertNotIn("GetUsers", result["inventory"]["onvif"])
        self.assertNotIn("root:", json.dumps(result))

    def test_a_redirect_answer_is_an_error_and_is_not_followed(self):
        result, state = collect(fx.device(status={"GetUsers": 302}))
        self.assertEqual(outcomes(result)["ONVIF-USERS"], "error")
        self.assertEqual(state["unexpected"], [])

    def test_two_transport_failures_in_a_row_end_the_phase_without_pressing_the_device(self):
        result, state = collect(fx.device(drop={"GetUsers", "GetDynamicDNS"}))
        states = outcomes(result)
        self.assertEqual((states["ONVIF-USERS"], states["ONVIF-DDNS"]), ("unreachable", "unreachable"))
        self.assertEqual(states["ONVIF-EXTENDED"], "not_checked")
        served = [operation for operation, _path in state["served"]]
        self.assertNotIn("GetProfiles", served)
        self.assertEqual(served.count("GetUsers"), 1)

    def test_one_transport_failure_does_not_stop_the_phase(self):
        result, _state = collect(fx.device(drop={"GetUsers"}))
        states = outcomes(result)
        self.assertEqual(states["ONVIF-USERS"], "unreachable")
        self.assertEqual(states["ONVIF-PROFILES"], "observed")
        self.assertNotIn("ONVIF-EXTENDED", states)

    def test_the_request_budget_ends_the_phase(self):
        with patch.object(onvif, "MAX_REQUESTS", 8):
            result, state = collect(fx.device())
        self.assertLessEqual(len(state["served"]), 8)
        extended = by_id(result)["ONVIF-EXTENDED"][0]
        self.assertEqual(extended["outcome"], "not_checked")
        self.assertNotIn("ONVIF-PROFILES", outcomes(result))

    def test_cancellation_stops_the_phase_before_the_next_request(self):
        result, state = collect(fx.device(), gate=lambda state: (lambda: len(state.get("served", [])) < 7))
        self.assertLessEqual(len(state["served"]), 7)
        self.assertEqual(outcomes(result)["ONVIF-EXTENDED"], "not_checked")

    def test_stream_addresses_are_requested_for_at_most_four_profiles(self):
        profiles = [{"token": f"p{index}", "name": f"profile {index}", "encoding": "H264", "multicast": ("0.0.0.0", False)} for index in range(1, 7)]
        streams = {row["token"]: f"rtsp://127.0.0.1/{row['token']}" for row in profiles}
        result, state = collect(fx.device(profiles=profiles, streams=streams))
        self.assertEqual([operation for operation, _path in state["served"]].count("GetStreamUri"), onvif_extended_limit())
        data = result["inventory"]["onvif"]["GetStreamUri"]
        self.assertEqual((data["requested"], len(data["streams"]), data["truncated"], data["profileCount"]), (4, 4, True, 6))

    def test_http_digest_challenge_is_answered_for_every_extended_read(self):
        result, state = collect(fx.device(), digest=True)
        self.assertEqual(outcomes(result)["ONVIF-PROFILES"], "observed")
        self.assertGreater(len(state["operations"]), len(state["served"]))
        self.assertNotIn("nonce-do-not-export", json.dumps(result))

    def test_untrusted_tls_or_wrong_credentials_send_nothing_extended(self):
        result, state = collect(fx.device(), mutate=lambda credential: credential.pop("caFile"))
        self.assertEqual(state["operations"], [])
        self.assertEqual(outcomes(result)["ONVIF-EXTENDED"], "not_checked")
        result, state = collect(fx.device(), mutate=lambda credential: credential.update(password="wrong-password"))
        self.assertEqual(state["served"] if "served" in state else [], [])
        self.assertEqual(outcomes(result)["ONVIF-DEVICE"], "permission_denied")
        self.assertEqual(outcomes(result)["ONVIF-EXTENDED"], "not_checked")
        self.assertNotIn("wrong-password", json.dumps(result))

    def test_default_collection_is_unchanged_without_the_extended_flag(self):
        with tls_fixture(script=fx.answer(fx.device())) as (credential, state):
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=5)
        self.assertEqual(len(result["checks"]), 5)
        self.assertEqual(len(state["served"]), 5)
        self.assertNotIn("onvifEndpoint", result["inventory"])


def onvif_extended_limit():
    from backend.arkon.onvif_extended import MAX_STREAM_URIS
    return MAX_STREAM_URIS


class ServiceHelperTests(unittest.TestCase):
    def test_durations_accept_only_unambiguous_forms(self):
        for value, seconds in (("PT0S", 0), ("P7D", 604800), ("P1DT12H", 129600), ("PT90M", 5400), ("PT1.5S", 1)):
            self.assertEqual(onvif_services.parse_duration(value), seconds, value)
        for value in ("P1Y", "P1M", "P", "PT", "P1DT", "7 days", "", "-P1D", "P1W", None, 5):
            self.assertIsNone(onvif_services.parse_duration(value), value)

    def test_times_need_a_zone_and_a_valid_form(self):
        self.assertEqual(onvif_services.parse_time("2026-12-01T10:00:00Z"), "2026-12-01T10:00:00+00:00")
        self.assertEqual(onvif_services.parse_time("2026-12-01T12:00:00+02:00"), "2026-12-01T10:00:00+00:00")
        for value in ("2026-12-01T10:00:00", "not a time", "", None, "9" * 60):
            self.assertIsNone(onvif_services.parse_time(value), value)

    def test_stream_addresses_drop_credentials_and_queries(self):
        facts = onvif_services.stream_address("rtsp://user:pass@127.0.0.1:554/live?token=1", {"127.0.0.1"})
        self.assertEqual((facts["scheme"], facts["host"], facts["port"], facts["hostIsAudited"], facts["userInfoPresent"], facts["queryPresent"]),
                         ("rtsp", "127.0.0.1", 554, True, True, True))
        self.assertNotIn("pass", json.dumps(facts))
        self.assertFalse(onvif_services.stream_address("file:///etc/passwd", {"127.0.0.1"})["readable"])
        self.assertFalse(onvif_services.stream_address("rtsp://[::1/x", {"127.0.0.1"})["readable"])
        self.assertFalse(onvif_services.stream_address("", {"127.0.0.1"})["readable"])

    def test_operations_outside_the_allowlist_cannot_be_built(self):
        for name in ("SetNTP", "SystemReboot", "CreateRecording", "DeleteRecording", "GetSystemBackup", "GetSystemLog", "StartFirmwareUpgrade"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                onvif._envelope(name, "user", "password")
        self.assertTrue(all(operation.name.startswith("Get") for operation in onvif_services.EXTENDED_OPERATIONS))


if __name__ == "__main__":
    unittest.main()
