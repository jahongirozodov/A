import io
import unittest
from unittest.mock import Mock, patch

from tools.knowledge_fetch import fetch_json


class KnowledgeFetchTests(unittest.TestCase):
    def test_only_official_https_provider_paths_are_requestable(self):
        with patch("tools.knowledge_fetch._OPENER") as opener:
            for url in (
                "https://services.nvd.nist.gov.evil.invalid/rest/json/cves/2.0",
                "https://services.nvd.nist.gov/rest/json/cves/2.0/extra",
                "http://services.nvd.nist.gov/rest/json/cves/2.0",
                "https://other@api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Feb",
                "https://api.msrc.microsoft.com:444/cvrf/v3.0/cvrf/2024-Feb",
                "https://security-tracker.debian.org/tracker/data/json?unexpected=1",
            ):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    fetch_json(url)
            opener.open.assert_not_called()

    def test_body_limit_and_json_parser_fail_closed(self):
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0"
        for data, length in ((b"[123456]", None), (b"{}", "100"), (b"{", None)):
            with self.subTest(data=data, length=length), patch("tools.knowledge_fetch._OPENER") as opener:
                response = Mock()
                response.headers = {"Content-Length": length} if length is not None else {}
                response.read = io.BytesIO(data).read
                opener.open.return_value.__enter__.return_value = response
                with self.assertRaises(ValueError):
                    fetch_json(url, limit=5)

    def test_requests_for_selected_providers_carry_only_explicit_headers(self):
        url = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Feb"
        with patch("tools.knowledge_fetch._OPENER") as opener:
            response = Mock(headers={})
            response.read = io.BytesIO(b'{"Vulnerability":[]}').read
            opener.open.return_value.__enter__.return_value = response
            self.assertEqual(fetch_json(url), {"Vulnerability": []})
            request = opener.open.call_args.args[0]
            self.assertEqual(request.full_url, url)
            self.assertEqual(request.get_header("Accept"), "application/json")
            self.assertIsNone(request.get_header("Apikey"))
            with self.assertRaises(ValueError):
                fetch_json(url, headers={"apiKey": "fixture-token"})
            opener.open.assert_called_once()
