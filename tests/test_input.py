import json
import unittest

from http_security_lab.input import InputError, MAX_BYTES, parse_capture
from tests.helpers import fixture


class CaptureInputTests(unittest.TestCase):
    def test_preserves_repeated_headers_and_discards_url_details(self):
        obj = fixture()
        obj["url"] = "https://EXAMPLE.test:8443/private?token=do-not-export#fragment"
        capture = parse_capture(json.dumps(obj).encode())
        self.assertEqual(capture.origin, "https://example.test:8443")
        self.assertEqual(len(capture.values("set-cookie")), 2)
        self.assertNotIn("synthetic-example", repr(capture))
        self.assertNotIn("do-not-export", repr(capture))

    def test_rejects_duplicate_keys_non_json_constants_and_root_types(self):
        for data in (b'{"schema_version":1,"schema_version":1}', b'{"status":NaN}',
                     b'{"status":Infinity}', b'[]', b'null', b'{'):
            with self.subTest(data=data), self.assertRaises(InputError):
                parse_capture(data)

    def test_rejects_schema_type_errors_and_unknown_fields(self):
        cases = [("schema_version", True), ("status", True), ("status", 999),
                 ("headers", {"Content-Type": "text/html"}), ("headers", [["X", 1]]),
                 ("context", None), ("context", {"deployment": []}),
                 ("context", {"deployment": "public", "framing": {}}),
                 ("context", {"deployment": "public", "cookie_roles": {"x": []}}),
                 ("context", {"deployment": "public", "cookie_roles": {"bad name": "session"}}),
                 ("request_method", "GET\nX"), ("body", "unsupported")]
        for key, value in cases:
            with self.subTest(key=key, value=value), self.assertRaises(InputError):
                obj = fixture()
                obj[key] = value
                parse_capture(json.dumps(obj).encode())

    def test_rejects_header_injection_without_echoing_content(self):
        for pair in (["X-Demo", "hidden\r\nInjected: yes"], ["X-Demo", "hidden\x00"],
                     ["Bad Name", "hidden"], ["X-Demo", "hidden\x7f"]):
            obj = fixture()
            obj["headers"].append(pair)
            with self.subTest(pair=pair), self.assertRaises(InputError) as raised:
                parse_capture(json.dumps(obj).encode())
            self.assertNotIn("hidden", str(raised.exception))

    def test_input_limits_and_utf8(self):
        for raw in (b" " * (MAX_BYTES + 1), b"\xff"):
            with self.assertRaises(InputError):
                parse_capture(raw)
        for headers in ([["X", "a"]] * 257, [["X", "a" * 8193]]):
            obj = fixture()
            obj["headers"] = headers
            with self.assertRaises(InputError):
                parse_capture(json.dumps(obj).encode())

    def test_rejects_url_credentials_invalid_ports_and_non_http(self):
        for url in ("ftp://example.test/a", "https://name:password@example.test/", "https://example.test:99999/",
                    "https://example.test/\nsecret", "https:///missing", "https://<script>/", "http://[broken/"):
            obj = fixture()
            obj["url"] = url
            with self.subTest(url=url), self.assertRaises(InputError):
                parse_capture(json.dumps(obj).encode())

    def test_timestamp_requires_timezone(self):
        for value in ("2026-11-27T12:00:00", "not-a-date", 1):
            obj = fixture()
            obj["captured_at"] = value
            with self.subTest(value=value), self.assertRaises(InputError):
                parse_capture(json.dumps(obj).encode())
        obj = fixture()
        obj["captured_at"] = "2026-11-27T12:00:00-03:00"
        self.assertIsNotNone(parse_capture(json.dumps(obj).encode()).captured_at.tzinfo)

    def test_large_numbers_and_deep_json_fail_cleanly(self):
        for raw in (b'{"status":' + b"9" * 5000 + b"}", b"[" * 1500 + b"0" + b"]" * 1500):
            with self.assertRaises(InputError):
                parse_capture(raw)
