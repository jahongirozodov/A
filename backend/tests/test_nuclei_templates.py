"""The strict YAML subset reader and the reviewed Nuclei template catalogue gate (VUL-07, VUL-08) with synthetic templates."""
import hashlib
import unittest

from arkon import simple_yaml
from arkon.nuclei_templates import FORBIDDEN_TAGS, TemplateRejected, compile_catalogue, inspect_template
from backend.tests.package_fixtures import catalogue_document, catalogue_row, nuclei_files, template_yaml


class SimpleYamlTests(unittest.TestCase):
    def test_plain_template_shapes_are_read(self):
        document = simple_yaml.load(
            "# comment\nid: demo\ninfo:\n  name: 'It''s a \"demo\"'\n  tags: a,b\n  list: [x, \"y z\", 3]\n"
            "  text: |\n    first\n    second\nitems:\n  - one\n  - key: value\n    other: true\n  - ~\nnumber: 42\nflag: false\n")
        self.assertEqual(document["id"], "demo")
        self.assertEqual(document["info"]["name"], 'It\'s a "demo"')
        self.assertEqual(document["info"]["list"], ["x", "y z", 3])
        self.assertEqual(document["info"]["text"], "first\nsecond\n")
        self.assertEqual(document["items"], ["one", {"key": "value", "other": True}, None])
        self.assertEqual((document["number"], document["flag"]), (42, False))

    def test_unsupported_or_dangerous_yaml_is_refused_not_guessed(self):
        bad = {
            "anchor": "a: &x 1\nb: *x\n", "tag": "a: !!python/object:os.system 1\n", "merge": "a: &x\n  k: 1\nb:\n  <<: *x\n",
            "two documents": "a: 1\n---\nb: 2\n", "tab": "a:\n\tb: 1\n", "duplicate key": "a: 1\na: 2\n",
            "flow mapping": "a: {b: 1}\n", "multi-line quote": "a: \"x\n  y\"\n", "bad indent": "a:\n  b: 1\n c: 2\n",
            "unterminated": "a: \"x\n", "directive": "%YAML 1.2\na: 1\n", "empty": "", "only comment": "# nothing\n",
            "deep": "a:\n" + "".join(" " * (2 * i) + "k:\n" for i in range(1, 40)),
        }
        for label, text in bad.items():
            with self.subTest(label), self.assertRaises(simple_yaml.YamlError):
                simple_yaml.load(text)

    def test_size_and_encoding_limits(self):
        with self.assertRaises(simple_yaml.YamlError):
            simple_yaml.load(b"a: " + b"x" * simple_yaml.MAX_BYTES)
        with self.assertRaises(simple_yaml.YamlError):
            simple_yaml.load(b"a: \xff\xfe\n")
        with self.assertRaises(simple_yaml.YamlError):
            simple_yaml.load("a: " + "[" * 100 + "]" * 100 + "\n")


class InspectTemplateTests(unittest.TestCase):
    def test_a_read_only_template_is_accepted_and_summarised(self):
        info = inspect_template(template_yaml())
        self.assertEqual((info["id"], info["severity"], info["methods"], info["cve"]), ("fixture-version-page", "info", ["GET"], ["CVE-2026-99001"]))
        self.assertEqual(info["tags"], ["tech", "fixture"])
        self.assertEqual(inspect_template(template_yaml(method="HEAD"))["methods"], ["HEAD"])

    def test_forbidden_tags_are_rejected(self):
        for tag in sorted(FORBIDDEN_TAGS):
            with self.subTest(tag=tag), self.assertRaisesRegex(TemplateRejected, "taqiqlangan"):
                inspect_template(template_yaml(tags=f"tech,{tag}"))
        for tag in ("Intrusive", "DOS"):
            with self.subTest(tag=tag), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(tags=f"tech,{tag}"))

    def test_only_get_and_head_are_allowed(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "get", "GET POST"):
            with self.subTest(method=method), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(method=method))

    def test_workflow_code_headless_javascript_and_other_protocols_are_rejected(self):
        for section in ("workflows:\n  - template: x.yaml\n", "code:\n  - engine: [bash]\n    source: id\n", "headless:\n  - steps: []\n",
                        "javascript:\n  - code: 'x'\n", "dns:\n  - name: x\n", "tcp:\n  - host: [x]\n", "file:\n  - extensions: [all]\n",
                        "ssl:\n  - address: x\n", "flow: http(1)\n", "variables:\n  a: b\n", "self-contained: true\n"):
            with self.subTest(section=section.splitlines()[0]), self.assertRaisesRegex(TemplateRejected, "bo‘lim"):
                inspect_template(template_yaml(extra_top=section))

    def test_dangerous_request_features_are_rejected(self):
        extras = {
            "raw": "    raw:\n      - |\n        GET / HTTP/1.1\n", "body": "    body: x=1\n", "payloads": "    payloads:\n      a: [1]\n",
            "attack": "    attack: clusterbomb\n", "redirects": "    redirects: true\n", "unsafe": "    unsafe: true\n",
            "race": "    race: true\n", "threads": "    threads: 50\n", "max-redirects": "    max-redirects: 5\n",
            "unknown": "    something: 1\n", "cookie-reuse": "    cookie-reuse: true\n",
        }
        for label, text in extras.items():
            with self.subTest(label), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(extra_request=text))

    def test_paths_must_stay_under_the_target(self):
        bad = ("http://other.invalid/x", "/admin", "{{BaseURL}}/../../etc/passwd", "{{BaseURL}}/%2e%2e/x", "{{BaseURL}}//x",
               "{{BaseURL}}/a b", "{{interactsh-url}}/x", "{{BaseURL}}/{{rand_text_alpha(5)}}", "{{BaseURL}}/x\\y", "{{Hostname}}/x",
               "{{BaseURL}}/%00", "{{BaseURL}}/<script>")
        for path in bad:
            with self.subTest(path=path), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(path=path))
        self.assertEqual(inspect_template(template_yaml(path="{{BaseURL}}/a/b.php?x=1&y=2"))["paths"], 1)

    def test_text_after_the_target_variable_cannot_change_the_host(self):
        # {{BaseURL}} expands to http://127.0.0.1:80, so each of these would send the request to another host or port.
        redirecting = ("{{BaseURL}}@192.168.1.5/x", "{{BaseURL}}@evil.example", "{{RootURL}}@10.0.0.1/", "{{BaseURL}}:81/x",
                       "{{BaseURL}}.evil.example/x", "{{RootURL}}.evil.example", "{{BaseURL}}{{Hostname}}", "{{BaseURL}}{{BaseURL}}/x",
                       "{{RootURL}}{{Host}}", "{{BaseURL}}x", "{{BaseURL}}-x/y", "{{BaseURL}}%2f%2fevil.example/x",
                       "{{BaseURL}}#@evil/x", "{{BaseURL}}:@evil.example/", "{{BaseURL}}@", "{{BaseURL}}:", "{{BaseURL}}.")
        for path in redirecting:
            with self.subTest(path=path), self.assertRaisesRegex(TemplateRejected, "dan keyin faqat"):
                inspect_template(template_yaml(path=path))
        # a variable later in the path is not part of the target either: the path stays literal
        for path in ("{{BaseURL}}/{{Hostname}}", "{{BaseURL}}/x?host={{Host}}", "{{RootURL}}/a/{{BaseURL}}", "{{BaseURL}}//evil.example/x"):
            with self.subTest(path=path), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(path=path))
        for path in ("{{BaseURL}}", "{{BaseURL}}/", "{{BaseURL}}/a/b", "{{BaseURL}}/a/b?x=1", "{{BaseURL}}?x=1", "{{RootURL}}/x", "{{RootURL}}",
                     "{{BaseURL}}/user@example.invalid", "{{BaseURL}}/path:80/x", "{{BaseURL}}?next=@x"):
            with self.subTest(path=path):
                self.assertEqual(inspect_template(template_yaml(path=path))["paths"], 1)

    def test_every_path_of_a_request_is_checked_not_only_the_first(self):
        body = template_yaml().replace(b'      - "{{BaseURL}}/fixture-version"\n',
                                       b'      - "{{BaseURL}}/fixture-version"\n      - "{{BaseURL}}@192.168.1.5/x"\n')
        self.assertIn(b"192.168.1.5", body)
        with self.assertRaises(TemplateRejected):
            inspect_template(body)

    def test_variables_headers_matchers_and_extractors_are_limited(self):
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml(words="{{base64_decode('x')}}"))
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml(extra_request="    headers:\n      Authorization: Bearer x\n"))
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml(extra_request="    headers:\n      Cookie: a=b\n"))
        inspect_template(template_yaml(extra_request="    headers:\n      Accept: text/html\n"))
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml().replace(b"type: word", b"type: dsl"))
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml(extra_request="    extractors:\n      - type: json\n        json: [x]\n"))
        with self.assertRaises(TemplateRejected):
            inspect_template(template_yaml().replace(b"    matchers:\n      - type: word\n        part: body\n        words:\n          - \"Fixture-Server/1.2\"\n", b""))

    def test_extractors_never_capture_session_or_secret_values(self):
        def request(extractor):
            return "    extractors:\n" + extractor
        for extractor in ("      - type: kval\n        kval:\n          - set_cookie\n", "      - type: kval\n        kval:\n          - Authorization\n",
                          "      - type: kval\n        kval:\n          - x_auth_token\n", "      - type: kval\n        kval:\n          - proxy-authenticate\n",
                          "      - type: kval\n        kval:\n          - \"bad key\"\n", "      - type: kval\n        kval:\n          - Server\n",
                          "      - type: regex\n        regex:\n          - \"session=([a-z0-9]+)\"\n",
                          "      - type: regex\n        regex:\n          - \"(?i)token[\\\"':= ]+([^\\\"']+)\"\n"):
            with self.subTest(extractor=extractor), self.assertRaises(TemplateRejected):
                inspect_template(template_yaml(extra_request=request(extractor)))
        for extractor in ("      - type: kval\n        kval:\n          - server\n          - x_powered_by\n",
                          "      - type: regex\n        regex:\n          - \"Fixture-Server/([0-9.]+)\"\n        group: 1\n"):
            with self.subTest(extractor=extractor):
                inspect_template(template_yaml(extra_request=request(extractor)))

    def test_structural_problems_are_rejected(self):
        for body in (b"", b"[]\n", b"just a line\n", b"id: Bad Id\ninfo:\n  name: x\n", template_yaml().replace(b"info:", b"information:"),
                     template_yaml(tags=""), template_yaml(severity="catastrophic"),
                     template_yaml().replace(b"CVE-2026-99001", b"not-a-cve"), template_yaml() + b"extra: 1\n",
                     template_yaml().replace(b"http:", b"requests:") + b"http:\n  - method: GET\n"):
            with self.subTest(body=body[:40]), self.assertRaises(TemplateRejected):
                inspect_template(body)


NO_ROWS = object()


class CatalogueTests(unittest.TestCase):
    def compile(self, files, hashes=None, rows=NO_ROWS):
        document = files["nuclei-catalogue.json"] if rows is NO_ROWS else catalogue_document(rows)
        templates = {name: body for name, body in files.items() if name.startswith("templates/")}
        declared = hashes if hashes is not None else {name: hashlib.sha256(body).hexdigest() for name, body in templates.items()}
        return compile_catalogue(document, templates, declared)

    def test_reviewed_catalogue_lists_template_without_content(self):
        catalogue = self.compile(nuclei_files())
        row, = catalogue.listing()
        self.assertEqual((row["id"], row["allowedTags"], row["tags"]), ("fixture-version-page", ["tech", "fixture"], ["tech", "fixture"]))
        self.assertNotIn("content", row)
        self.assertEqual(row["reviewer"], "Sinov ko‘rib chiquvchisi")
        self.assertEqual(len(catalogue.verified_templates()), 1)

    def test_file_hash_must_match_catalogue_and_signed_manifest(self):
        files = nuclei_files()
        name = "templates/fixture-version-page.yaml"
        with self.assertRaisesRegex(TemplateRejected, "xeshi"):
            self.compile({**files, name: files[name] + b"# changed\n"}, hashes={name: hashlib.sha256(files[name] + b"# changed\n").hexdigest()})
        with self.assertRaisesRegex(TemplateRejected, "xeshi"):
            self.compile(files, hashes={name: "0" * 64})
        with self.assertRaisesRegex(TemplateRejected, "xeshi"):
            self.compile(files, hashes={})

    def test_template_tags_must_be_inside_the_reviewed_allowed_tags(self):
        body = template_yaml(tags="tech,fixture,extra")
        with self.assertRaisesRegex(TemplateRejected, "allowedTags"):
            self.compile(nuclei_files(body))
        self.compile(nuclei_files(body, allowed=("tech", "fixture", "extra")))

    def test_forbidden_tag_cannot_be_allowed_even_by_a_reviewer(self):
        body = template_yaml(tags="tech,intrusive")
        with self.assertRaises(TemplateRejected):
            self.compile(nuclei_files(body, allowed=("tech", "intrusive")))
        with self.assertRaises(TemplateRejected):
            self.compile(nuclei_files(template_yaml(), allowed=("tech", "dos")))

    def test_unsafe_template_is_refused_even_with_a_matching_hash(self):
        body = template_yaml().replace(b"method: GET", b"method: POST")
        with self.assertRaises(TemplateRejected):
            self.compile(nuclei_files(body))

    def test_catalogue_row_problems(self):
        files = nuclei_files()
        body = files["templates/fixture-version-page.yaml"]
        row = catalogue_row(body)
        bad_rows = (
            [{**row, "id": "other-id"}], [{**row, "file": "templates/../x.yaml"}], [{**row, "file": "x.yaml"}],
            [{**row, "sha256": "short"}], [{**row, "reviewer": ""}], [{**row, "reviewer": " x "}], [{**row, "reviewedAt": "2999-01-01"}],
            [{**row, "reviewedAt": "yesterday"}], [{**row, "allowedTags": []}], [{**row, "extra": 1}],
            [{k: v for k, v in row.items() if k != "reviewer"}], [row, row], [], "templates", None,
        )
        for rows in bad_rows:
            with self.subTest(rows=str(rows)[:80]), self.assertRaises(TemplateRejected):
                self.compile(files, rows=rows)
        with self.assertRaises(TemplateRejected):
            compile_catalogue({"schema": "2.0", "source": catalogue_document([])["source"], "templates": [row]}, {row["file"]: body}, {row["file"]: row["sha256"]})
        with self.assertRaises(TemplateRejected):
            compile_catalogue([], {}, {})

    def test_verified_templates_drop_content_that_changed_after_loading(self):
        catalogue = self.compile(nuclei_files())
        only = next(iter(catalogue.templates.values()))
        only["content"] = only["content"].replace(b"GET", b"POST")
        self.assertEqual(catalogue.verified_templates(), [], "a template re-checked before use must still pass the same gate")


if __name__ == "__main__":
    unittest.main()
