from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "status-monitor.sh"
VALIDATOR = ROOT / "scripts" / "validate-probe.py"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _coordinate(value: str, size: int) -> str:
    return _b64u(int(value, 16).to_bytes(size, "big"))


_NIST_GENERATORS = {
    "P-256": (
        32,
        "ES256",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    ),
    "P-384": (
        48,
        "ES384",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a3"
        "85502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c"
        "00a60b1ce1d7e819d7a431d7c90ea0e5f",
    ),
    "P-521": (
        66,
        "ES512",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
        "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5"
        "bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e"
        "662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16"
        "650",
    ),
}


class StatusMonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        temp = Path(self.temp.name)
        self.log = temp / "curl.log"
        self.fake_curl = temp / "curl"
        self.fake_curl.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import base64
                import os
                import sys

                args = sys.argv[1:]
                with open(os.environ["FAKE_CURL_LOG"], "a", encoding="utf-8") as handle:
                    handle.write(" ".join(args) + "\\n")
                url = next((arg for arg in reversed(args) if arg.startswith("https://")), "")
                if "-X" in args and "PATCH" in args:
                    raise SystemExit(22 if os.environ.get("FAKE_PATCH_FAIL") == "1" else 0)
                if url.endswith("/health") and "api.verifiable-labs.com" in url:
                    sys.stdout.write(os.environ.get(
                        "FAKE_API_BODY",
                        '{"status":"ok","version":"0.1.0","environment":"prod"}'
                    ))
                    raise SystemExit(22 if os.environ.get("FAKE_API_FAIL") == "1" else 0)
                if "clerk.verifiable-labs.com" in url:
                    modulus = b"\\x80" + b"\\x00" * 254 + b"\\x01"
                    encoded_modulus = base64.urlsafe_b64encode(modulus).rstrip(b"=").decode()
                    sys.stdout.write(os.environ.get(
                        "FAKE_AUTH_BODY",
                        '{"keys":[{"kid":"test-key","kty":"RSA","use":"sig",'
                        '"n":"' + encoded_modulus + '","e":"AQAB"}]}'
                    ))
                    raise SystemExit(0)
                if url == "https://verifiable-labs.com/":
                    if os.environ.get("FAKE_WEB_FAIL") == "1":
                        raise SystemExit(28)
                    sys.stdout.write(os.environ.get(
                        "FAKE_WEB_BODY",
                        '<html data-vlabs-health="public-site-v1"><title>Verifiable Labs</title></html>'
                    ))
                    raise SystemExit(0)
                if url.startswith("https://verifiable-labs.com/dashboard"):
                    if os.environ.get("FAKE_DASHBOARD_FAIL") == "1":
                        raise SystemExit(28)
                    sys.stdout.write(os.environ.get(
                        "FAKE_DASHBOARD_BODY",
                        '<main data-vlabs-dashboard-entry="sign-in-v1"></main>'
                    ))
                    raise SystemExit(0)
                code = "200"
                if "db.example" in url:
                    code = os.environ.get("FAKE_DB_CODE", "200")
                    if code != "200" and any("f" in arg.lstrip("-") for arg in args if arg.startswith("-")):
                        raise SystemExit(22)
                    if "%{http_code}" not in args:
                        sys.stdout.write(os.environ.get(
                            "FAKE_DB_BODY",
                            '{"swagger":"2.0","info":{"title":"PostgREST API"},"paths":{}}'
                        ))
                        raise SystemExit(0)
                if "%{http_code}" in args:
                    sys.stdout.write(code)
                raise SystemExit(0)
                """
            ),
            encoding="utf-8",
        )
        self.fake_curl.chmod(0o755)

    def _env(self) -> dict[str, str]:
        return {
            **os.environ,
            "CURL_BIN": str(self.fake_curl),
            "FAKE_CURL_LOG": str(self.log),
            "SP_KEY": "redacted-test-value",
            "SP_PAGE": "page-test",
            "C_API": "component-api",
            "C_WEB": "component-web",
            "C_AUTH": "component-auth",
            "C_DB": "component-db",
            "DB_HEALTH_URL": "https://db.example/rest/v1/",
            "DB_ANON_KEY": "redacted-test-value",
        }

    def _run(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = self._env()
        env.update(overrides)
        return subprocess.run(
            ["bash", str(SCRIPT)],
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
        )

    def test_probes_database_independently_and_times_out_all_requests(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("https://db.example/rest/v1/", calls)
        self.assertIn("apikey: redacted-test-value", calls)
        for line in calls.splitlines():
            self.assertIn("--max-time", line)
            self.assertIn("--max-filesize 262144", line)

    def test_database_outage_updates_only_database_component(self) -> None:
        result = self._run(FAKE_DB_CODE="503")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("db=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        db_patch = next(line for line in calls.splitlines() if "component-db" in line)
        api_patch = next(line for line in calls.splitlines() if "component-api" in line)
        self.assertIn('"status":"major_outage"', db_patch)
        self.assertIn('"status":"operational"', api_patch)

    def test_any_statuspage_patch_failure_fails_the_job(self) -> None:
        result = self._run(FAKE_PATCH_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Statuspage update failed", result.stderr)

    def test_missing_database_probe_configuration_fails_before_updates(self) -> None:
        result = self._run(DB_HEALTH_URL="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DB_HEALTH_URL", result.stderr)
        self.assertFalse(self.log.exists())

    def test_auth_http_200_without_valid_signing_jwk_is_outage(self) -> None:
        result = self._run(FAKE_AUTH_BODY='{"keys":[{"kty":"oct","k":"secret"}]}')

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("auth=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        auth_patch = next(line for line in calls.splitlines() if "component-auth" in line)
        self.assertIn('"status":"major_outage"', auth_patch)

    def test_auth_rejects_tiny_malformed_and_unsupported_asymmetric_keys(self) -> None:
        invalid_bodies = [
            '{"keys":[{"kid":"tiny","kty":"RSA","n":"eA","e":"AQAB"}]}',
            '{"keys":[{"kid":"bad","kty":"RSA","n":"***","e":"AQAB"}]}',
            '{"keys":[{"kid":"curve","kty":"EC","crv":"secp256k1",'
            '"x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",'
            '"y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}',
        ]

        for body in invalid_bodies:
            with self.subTest(body=body):
                result = self._run(FAKE_AUTH_BODY=body)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("auth=major_outage", result.stdout)

    def test_api_http_200_without_health_schema_is_outage(self) -> None:
        result = self._run(FAKE_API_BODY='{"status":"ok"}')

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("api=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        api_patch = next(line for line in calls.splitlines() if "component-api" in line)
        self.assertIn('"status":"major_outage"', api_patch)

    def test_failed_download_is_outage_even_if_prefix_looks_valid(self) -> None:
        result = self._run(FAKE_API_FAIL="1")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("api=major_outage", result.stdout)

    def test_website_transport_failure_is_outage_even_if_http_code_is_200(self) -> None:
        result = self._run(FAKE_WEB_FAIL="1")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("web=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        web_patch = next(line for line in calls.splitlines() if "component-web" in line)
        self.assertIn('"status":"major_outage"', web_patch)

    def test_website_http_200_without_semantic_marker_is_outage(self) -> None:
        result = self._run(FAKE_WEB_BODY="<html><title>Generic upstream</title></html>")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("web=major_outage", result.stdout)

    def test_dashboard_auth_entry_is_part_of_the_web_probe(self) -> None:
        result = self._run(FAKE_DASHBOARD_BODY="<html>marketing page only</html>")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("web=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("https://verifiable-labs.com/dashboard", calls)

    def test_database_http_200_without_postgrest_semantics_is_outage(self) -> None:
        result = self._run(FAKE_DB_BODY='{"message":"generic upstream is alive"}')

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("db=major_outage", result.stdout)
        calls = self.log.read_text(encoding="utf-8")
        db_patch = next(line for line in calls.splitlines() if "component-db" in line)
        self.assertIn('"status":"major_outage"', db_patch)


class JwksMathValidationTests(unittest.TestCase):
    def _run_validator(self, key: dict[str, object]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VALIDATOR), "auth"],
            input=json.dumps({"keys": [key]}),
            text=True,
            capture_output=True,
            timeout=5,
        )

    def _valid(self, key: dict[str, object]) -> bool:
        return self._run_validator(key).returncode == 0

    def test_accepts_odd_2048_bit_rsa_and_nist_generator_points(self) -> None:
        rsa_modulus = b"\x80" + b"\x00" * 254 + b"\x01"
        valid_keys: list[dict[str, object]] = [
            {
                "kid": "rsa",
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "n": _b64u(rsa_modulus),
                "e": "AQAB",
            }
        ]
        for curve, (size, alg, x_hex, y_hex) in _NIST_GENERATORS.items():
            valid_keys.append(
                {
                    "kid": curve,
                    "kty": "EC",
                    "use": "sig",
                    "alg": alg,
                    "crv": curve,
                    "x": _coordinate(x_hex, size),
                    "y": _coordinate(y_hex, size),
                }
            )

        for key in valid_keys:
            with self.subTest(kid=key["kid"]):
                self.assertTrue(self._valid(key))

    def test_rejects_same_size_zero_even_and_padded_rsa_moduli(self) -> None:
        zero = bytes(256)
        even = b"\x80" + bytes(255)
        padded_short = bytes(255) + b"\x03"
        valid = _b64u(b"\x80" + bytes(254) + b"\x01")
        # Same decoded bytes as the canonical final character, but non-zero
        # discarded padding bits: strict base64url decoders must reject it.
        noncanonical = valid[:-1] + chr(ord(valid[-1]) + 1)
        invalid_keys = [
            {"kid": "zero", "kty": "RSA", "n": _b64u(zero), "e": "AQAB"},
            {"kid": "even", "kty": "RSA", "n": _b64u(even), "e": "AQAB"},
            {"kid": "padded", "kty": "RSA", "n": _b64u(padded_short), "e": "AQAB"},
            {"kid": "even-e", "kty": "RSA", "n": valid, "e": _b64u(b"\x04")},
            {"kid": "noncanonical", "kty": "RSA", "n": noncanonical, "e": "AQAB"},
        ]

        for key in invalid_keys:
            with self.subTest(kid=key["kid"]):
                self.assertFalse(self._valid(key))

    def test_rejects_same_size_zero_out_of_field_and_off_curve_ec_points(self) -> None:
        field_moduli = {
            "P-256": int(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
                16,
            ),
            "P-384": int(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
                "FFFFFFFF0000000000000000FFFFFFFF",
                16,
            ),
            "P-521": (1 << 521) - 1,
        }
        for curve, (size, alg, x_hex, y_hex) in _NIST_GENERATORS.items():
            y_off_curve = (int(y_hex, 16) + 1) % field_moduli[curve]
            invalid_keys = [
                {
                    "kid": f"{curve}-zero",
                    "kty": "EC",
                    "alg": alg,
                    "crv": curve,
                    "x": _b64u(bytes(size)),
                    "y": _b64u(bytes(size)),
                },
                {
                    "kid": f"{curve}-field-boundary",
                    "kty": "EC",
                    "alg": alg,
                    "crv": curve,
                    "x": _b64u(field_moduli[curve].to_bytes(size, "big")),
                    "y": _coordinate(y_hex, size),
                },
                {
                    "kid": f"{curve}-off-curve",
                    "kty": "EC",
                    "alg": alg,
                    "crv": curve,
                    "x": _coordinate(x_hex, size),
                    "y": _b64u(y_off_curve.to_bytes(size, "big")),
                },
            ]
            for key in invalid_keys:
                with self.subTest(kid=key["kid"]):
                    self.assertFalse(self._valid(key))

    def test_malformed_member_types_fail_cleanly_without_traceback(self) -> None:
        valid_modulus = _b64u(b"\x80" + bytes(254) + b"\x01")
        malformed_keys = [
            {"kid": "rsa-alg", "kty": "RSA", "n": valid_modulus, "e": "AQAB", "alg": []},
            {"kid": "ec-curve", "kty": "EC", "crv": [], "x": "AA", "y": "AA"},
            {"kid": "okp-curve", "kty": "OKP", "crv": {}, "x": "AA"},
        ]

        for key in malformed_keys:
            with self.subTest(kid=key["kid"]):
                result = self._run_validator(key)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("Traceback", result.stderr)

    def test_okp_is_rejected_without_full_point_and_subgroup_validation(self) -> None:
        unsupported_keys = [
            {
                "kid": "ed25519-arbitrary",
                "kty": "OKP",
                "crv": "Ed25519",
                "x": _b64u(b"\x80" + bytes(31)),
            },
            {
                "kid": "ed25519-noncanonical",
                "kty": "OKP",
                "crv": "Ed25519",
                "x": _b64u(bytes([0xFF]) * 32),
            },
            {
                "kid": "ed25519-identity",
                "kty": "OKP",
                "crv": "Ed25519",
                "x": _b64u(b"\x01" + bytes(31)),
            },
            {
                "kid": "ed448-arbitrary",
                "kty": "OKP",
                "crv": "Ed448",
                "x": _b64u(bytes([0xFF]) * 57),
            },
        ]

        for key in unsupported_keys:
            with self.subTest(kid=key["kid"]):
                self.assertFalse(self._valid(key))


if __name__ == "__main__":
    unittest.main()
