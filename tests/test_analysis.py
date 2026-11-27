import unittest

from tests.helpers import codes, evaluate, fixture, replace_header


class ContextRulesTests(unittest.TestCase):
    def test_supplied_contextual_fixtures_have_no_findings(self):
        for name in ("html_contextual", "api_json", "local_http"):
            with self.subTest(name=name):
                self.assertEqual(evaluate(fixture(name)).findings, [])
        risky = evaluate(fixture("html_risky"))
        self.assertTrue(any(item.severity == "high" for item in risky.findings))

    def test_json_and_structured_json_do_not_require_document_policies(self):
        for mime in ("application/json", "application/problem+json", "Application/LD+JSON; charset=UTF-8"):
            obj = fixture("api_json")
            obj["context"]["framing"] = "deny"
            replace_header(obj, "Content-Type", mime)
            self.assertEqual(evaluate(obj).scope["content_kind"], "json")
            self.assertEqual(codes(obj), set())

    def test_ambiguous_or_missing_content_type_does_not_guess_html(self):
        for values in ((), ("text/html", "application/json"), ("broken",)):
            obj = fixture()
            replace_header(obj, "Content-Type", *values)
            replace_header(obj, "Content-Security-Policy")
            with self.subTest(values=values):
                self.assertNotIn("csp.missing", codes(obj))
                self.assertTrue(codes(obj) & {"content_type.missing", "content_type.ambiguous"})

    def test_head_redirect_and_no_body_status_skip_document_rules(self):
        for status, method in ((200, "HEAD"), (204, "GET"), (205, "GET"), (304, "GET"), (302, "GET")):
            obj = fixture("api_json")
            obj["status"], obj["request_method"] = status, method
            replace_header(obj, "Content-Type")
            replace_header(obj, "X-Content-Type-Options")
            with self.subTest(status=status, method=method):
                self.assertEqual(codes(obj), set())

    def test_report_only_and_default_src_do_not_block_framing(self):
        obj = fixture()
        replace_header(obj, "Content-Security-Policy")
        replace_header(obj, "Content-Security-Policy-Report-Only", "default-src 'none'; frame-ancestors 'none'")
        self.assertIn("csp.missing", codes(obj))
        self.assertIn("framing.missing", codes(obj))
        replace_header(obj, "Content-Security-Policy", "default-src 'none'")
        self.assertNotIn("csp.missing", codes(obj))
        self.assertIn("framing.missing", codes(obj))

    def test_frame_ancestors_meets_intent_without_xfo_and_overrides_it(self):
        obj = fixture()
        self.assertNotIn("framing.missing", codes(obj))
        replace_header(obj, "Content-Security-Policy", "default-src 'self'; frame-ancestors *")
        replace_header(obj, "X-Frame-Options", "DENY")
        self.assertIn("framing.mismatch", codes(obj))

    def test_xfo_fallback_and_intentional_framing(self):
        obj = fixture()
        replace_header(obj, "Content-Security-Policy", "default-src 'self'")
        replace_header(obj, "X-Frame-Options", "DENY")
        self.assertEqual(codes(obj), set())
        replace_header(obj, "X-Frame-Options", "ALLOW-FROM https://example.test")
        self.assertIn("framing.missing", codes(obj))
        replace_header(obj, "X-Frame-Options", "DENY", "SAMEORIGIN")
        self.assertIn("framing.missing", codes(obj))
        obj["context"]["framing"] = "allow"
        self.assertFalse(any(code.startswith("framing.") for code in codes(obj)))

    def test_csp_duplicate_directive_uses_first_and_multiple_policies_avoid_false_positive(self):
        obj = fixture()
        replace_header(obj, "Content-Security-Policy", "script-src 'self'; script-src 'unsafe-inline'; frame-ancestors 'none'")
        self.assertIn("csp.duplicate_directive", codes(obj))
        self.assertNotIn("csp.unsafe_inline", codes(obj))
        replace_header(obj, "Content-Security-Policy", "script-src 'unsafe-inline'", "script-src 'none'; frame-ancestors 'none'")
        self.assertNotIn("csp.unsafe_inline", codes(obj))
        self.assertTrue(any(item.check == "csp.scripts" and item.state == "indeterminate"
                            for item in evaluate(obj).observations))

    def test_nonce_hash_and_strict_dynamic_affect_unsafe_inline(self):
        obj = fixture()
        for suffix in ("'nonce-YWJjZA=='", "'sha256-YWJjZA=='", "'strict-dynamic'"):
            replace_header(obj, "Content-Security-Policy", f"script-src 'unsafe-inline' {suffix}; frame-ancestors 'none'")
            with self.subTest(suffix=suffix):
                self.assertNotIn("csp.unsafe_inline", codes(obj))
        replace_header(obj, "Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-'; frame-ancestors 'none'")
        self.assertIn("csp.unsafe_inline", codes(obj))

    def test_script_element_override_does_not_hide_unsafe_eval(self):
        obj = fixture()
        replace_header(obj, "Content-Security-Policy", "script-src 'unsafe-inline' 'unsafe-eval'; script-src-elem 'self'; frame-ancestors 'none'")
        self.assertNotIn("csp.unsafe_inline", codes(obj))
        self.assertIn("csp.unsafe_eval", codes(obj))

    def test_referrer_uses_last_recognized_token(self):
        obj = fixture()
        replace_header(obj, "Referrer-Policy", "unsafe-url, strict-origin", "future-value")
        self.assertNotIn("referrer.unsafe_url", codes(obj))
        replace_header(obj, "Referrer-Policy", "strict-origin, unsafe-url")
        self.assertIn("referrer.unsafe_url", codes(obj))
        replace_header(obj, "Referrer-Policy")
        info = next(item for item in evaluate(obj).findings if item.code == "referrer.unspecified")
        self.assertEqual(info.severity, "info")

    def test_hsts_only_evaluated_for_public_https_hostnames(self):
        for url, deployment in (("http://example.test", "public"), ("https://localhost", "public"),
                                ("https://127.0.0.1", "public"), ("https://[::1]", "public"),
                                ("https://example.test", "local")):
            obj = fixture("api_json")
            obj["url"], obj["context"]["deployment"] = url, deployment
            replace_header(obj, "Strict-Transport-Security", "invalid")
            with self.subTest(url=url, deployment=deployment):
                self.assertFalse(any(code.startswith("hsts.") for code in codes(obj)))

    def test_hsts_first_header_duplicate_directives_zero_and_long_age(self):
        obj = fixture("api_json")
        replace_header(obj, "Strict-Transport-Security", "max-age=0", "max-age=86400")
        self.assertEqual(codes(obj), {"hsts.multiple", "hsts.disabled"})
        for value in ("max-age=1; max-age=2", "includeSubDomains", "max-age=-1", "max-age=nope"):
            replace_header(obj, "Strict-Transport-Security", value)
            with self.subTest(value=value):
                self.assertIn("hsts.invalid", codes(obj))
        for value in ('max-age="123"; includeSubDomains', "max-age=" + "9" * 5000):
            replace_header(obj, "Strict-Transport-Security", value)
            self.assertEqual(codes(obj), set())


class CookieRulesTests(unittest.TestCase):
    def test_repeated_set_cookie_lines_are_independent(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "demo_session=one; Path=/; Secure; HttpOnly; SameSite=Lax",
                       "demo_session=two; Path=/area; Secure; HttpOnly; SameSite=Strict",
                       "demo_csrf=three; Secure; SameSite=Lax")
        self.assertEqual(codes(obj), set())
        self.assertEqual(evaluate(obj).scope["cookie_count"], 3)
        obj["headers"].append(["Set-Cookie", "demo_session=four; Path=/other; SameSite=Lax"])
        weak = [item for item in evaluate(obj).findings if item.code == "cookie.secure_missing"]
        self.assertEqual(len(weak), 1)
        self.assertIn("#4", weak[0].location)

    def test_httponly_depends_on_declared_role(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; Secure; SameSite=Lax")
        for role in ("javascript", "preference", "unknown"):
            obj["context"]["cookie_roles"] = {"demo_session": role}
            self.assertNotIn("cookie.httponly_missing", codes(obj))
        obj["context"]["cookie_roles"] = {"demo_session": "session"}
        self.assertIn("cookie.httponly_missing", codes(obj))

    def test_secure_and_httponly_are_presence_flags(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; Secure=false; HttpOnly=0; SameSite=Lax")
        self.assertNotIn("cookie.secure_missing", codes(obj))
        self.assertNotIn("cookie.httponly_missing", codes(obj))

    def test_samesite_none_requires_secure_without_guessing_missing_policy(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; HttpOnly; SameSite=None")
        self.assertIn("cookie.samesite_none_without_secure", codes(obj))
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; HttpOnly; Secure")
        self.assertIn("cookie.samesite_unspecified", codes(obj))
        self.assertNotIn("cookie.samesite_none_without_secure", codes(obj))

    def test_cookie_deletion_and_giant_max_age(self):
        obj = fixture()
        for value in ("demo_session=; Max-Age=0", "demo_session=; Max-Age=-1", "demo_session=; Max-Age=-" + "9" * 5000):
            replace_header(obj, "Set-Cookie", value)
            self.assertFalse(any(code.startswith("cookie.") for code in codes(obj)))
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; Max-Age=" + "9" * 5000)
        self.assertIn("cookie.secure_missing", codes(obj))

    def test_expires_comma_capture_time_and_max_age_precedence(self):
        obj = fixture()
        expired = "demo_session=; Expires=Wed, 21 Oct 2015 07:28:00 GMT"
        replace_header(obj, "Set-Cookie", expired)
        self.assertFalse(any(code.startswith("cookie.") for code in codes(obj)))
        replace_header(obj, "Set-Cookie", expired + "; Max-Age=3600")
        self.assertIn("cookie.secure_missing", codes(obj))
        replace_header(obj, "Set-Cookie", expired + "; Max-Age=invalid")
        self.assertNotIn("cookie.secure_missing", codes(obj))
        del obj["captured_at"]
        self.assertIn("cookie.secure_missing", codes(obj))

    def test_duplicate_attributes_are_not_treated_as_certain_deletion(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "demo_session=synthetic; Max-Age=3600; Max-Age=0")
        self.assertIn("cookie.duplicate_attributes", codes(obj))
        self.assertIn("cookie.secure_missing", codes(obj))

    def test_combined_or_malformed_cookie_is_reported_without_value(self):
        obj = fixture()
        for value in ("a=secret-one, b=secret-two", "broken", "a=<script>; bad attr=x"):
            replace_header(obj, "Set-Cookie", value)
            result = evaluate(obj)
            self.assertIn("cookie.malformed", {item.code for item in result.findings})
            self.assertNotIn("secret-one", str(result.to_dict()))

    def test_public_session_over_http_has_high_contextual_priority(self):
        result = evaluate(fixture("html_risky"))
        item = next(item for item in result.findings if item.code == "cookie.session_over_http")
        self.assertEqual(item.severity, "high")
        self.assertNotIn("hsts.missing", {item.code for item in result.findings})
