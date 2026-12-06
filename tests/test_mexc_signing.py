"""Tests for :mod:`mexc_signing`.

Run with ``python -m unittest discover -s tests -v`` (no third-party deps).
"""

import json
import unittest

import mexc_signing as mx


class GoldenVectorTests(unittest.TestCase):
    """Fixed inputs/outputs to catch any change in the signing scheme."""

    API_KEY = "test-key"
    TIMESTAMP = 1700000000000
    PARAMS = {"symbol": "BTC_USDT", "side": 1, "vol": 10}

    def test_known_body(self):
        signed = mx.sign(self.API_KEY, self.PARAMS, timestamp_ms=self.TIMESTAMP)
        self.assertEqual(
            signed.body,
            '{"symbol":"BTC_USDT","side":1,"vol":10,"ts":1700000000000}',
        )

    def test_known_signature(self):
        signed = mx.sign(self.API_KEY, self.PARAMS, timestamp_ms=self.TIMESTAMP)
        self.assertEqual(
            signed.headers["x-mxc-sign"],
            "74b7d224ccb637547294db049bdccf2c",
        )

    def test_known_nonce(self):
        signed = mx.sign(self.API_KEY, self.PARAMS, timestamp_ms=self.TIMESTAMP)
        self.assertEqual(signed.headers["x-mxc-nonce"], "1700000000000")

    def test_body_timestamp_matches_nonce(self):
        signed = mx.sign(self.API_KEY, self.PARAMS, timestamp_ms=self.TIMESTAMP)
        body = json.loads(signed.body)
        self.assertEqual(body["ts"], int(signed.headers["x-mxc-nonce"]))


class HeaderTests(unittest.TestCase):
    def test_all_headers_present(self):
        signed = mx.sign("key", {"a": 1}, timestamp_ms=1_700_000_000_000)
        self.assertEqual(
            set(signed.headers),
            {"authorization", "content-type", "user-agent", "x-mxc-nonce", "x-mxc-sign"},
        )

    def test_authorization_is_api_key(self):
        signed = mx.sign("secret-key", {}, timestamp_ms=1_700_000_000_000)
        self.assertEqual(signed.headers["authorization"], "secret-key")

    def test_user_agent_override(self):
        signed = mx.sign("key", {}, timestamp_ms=1_700_000_000_000, user_agent="my-bot/2.0")
        self.assertEqual(signed.headers["user-agent"], "my-bot/2.0")

    def test_default_user_agent_is_not_a_browser(self):
        signed = mx.sign("key", {}, timestamp_ms=1_700_000_000_000)
        self.assertNotIn("Mozilla", signed.headers["user-agent"])


class BehaviourTests(unittest.TestCase):
    def test_deterministic_for_fixed_timestamp(self):
        a = mx.sign("key", {"x": "y"}, timestamp_ms=1_700_000_000_000)
        b = mx.sign("key", {"x": "y"}, timestamp_ms=1_700_000_000_000)
        self.assertEqual(a, b)

    def test_params_are_not_mutated(self):
        params = {"x": "y"}
        mx.sign("key", params, timestamp_ms=1_700_000_000_000)
        self.assertEqual(params, {"x": "y"})

    def test_existing_ts_is_overwritten(self):
        signed = mx.sign("key", {"ts": 1}, timestamp_ms=1_700_000_000_000)
        self.assertEqual(json.loads(signed.body)["ts"], 1_700_000_000_000)

    def test_default_timestamp_is_current(self):
        before = int(__import__("time").time() * 1000)
        signed = mx.sign("key", {})
        after = int(__import__("time").time() * 1000)
        self.assertTrue(before <= signed.timestamp_ms <= after)

    def test_unicode_params_are_encoded(self):
        signed = mx.sign("key", {"name": "café"}, timestamp_ms=1_700_000_000_000)
        self.assertIn("caf\\u00e9", signed.body)

    def test_digest_offset_constant(self):
        self.assertEqual(mx.DIGEST_OFFSET, 7)


class ValidationTests(unittest.TestCase):
    def test_empty_api_key(self):
        with self.assertRaises(mx.SigningError):
            mx.sign("", {}, timestamp_ms=1)

    def test_non_string_api_key(self):
        with self.assertRaises(mx.SigningError):
            mx.sign(None, {}, timestamp_ms=1)  # type: ignore[arg-type]

    def test_non_mapping_params(self):
        with self.assertRaises(mx.SigningError):
            mx.sign("key", [1, 2], timestamp_ms=1)  # type: ignore[arg-type]

    def test_bool_timestamp_rejected(self):
        with self.assertRaises(mx.SigningError):
            mx.sign("key", {}, timestamp_ms=True)  # type: ignore[arg-type]

    def test_zero_timestamp_rejected(self):
        with self.assertRaises(mx.SigningError):
            mx.sign("key", {}, timestamp_ms=0)

    def test_non_json_params(self):
        with self.assertRaises(mx.SigningError):
            mx.sign("key", {"x": object()}, timestamp_ms=1)

    def test_build_signature_rejects_empty_body_type(self):
        with self.assertRaises(mx.SigningError):
            mx.build_signature("key", 1, b"bytes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
