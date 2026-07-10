#!/usr/bin/env python3
"""Validate bounded status-probe bodies; a plain HTTP 200 is never enough."""
from __future__ import annotations

import base64
import json
import re
import sys
from urllib.parse import parse_qs, urlsplit

MAX_BYTES = 262_144
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")
_RSA_ALGORITHMS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

# SEC 2 / NIST short-Weierstrass parameters. Coordinates must be field elements
# and satisfy y^2 = x^3 + ax + b (mod p); byte length alone is not a public-key
# validity check.
_EC_CURVES = {
    "P-256": (
        32,
        "ES256",
        int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16),
        int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16),
        int("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16),
    ),
    "P-384": (
        48,
        "ES384",
        int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFF",
            16,
        ),
        int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFC",
            16,
        ),
        int(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
            "C656398D8A2ED19D2A85C8EDD3EC2AEF",
            16,
        ),
    ),
    "P-521": (
        66,
        "ES512",
        (1 << 521) - 1,
        (1 << 521) - 4,
        int(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
            "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503"
            "F00",
            16,
        ),
    ),
}


def _read_raw() -> bytes:
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("probe body exceeds limit")
    return raw


def _read_json() -> object:
    return json.loads(_read_raw())


def _decode_base64url(value: object) -> bytes | None:
    if not isinstance(value, str) or not _BASE64URL.fullmatch(value):
        return None
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
        canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
        return decoded if canonical == value else None
    except (ValueError, base64.binascii.Error):
        return None


def _valid_ec_point(x_bytes: bytes, y_bytes: bytes, curve: tuple[int, str, int, int, int]) -> bool:
    _, _, prime, coefficient_a, coefficient_b = curve
    x = int.from_bytes(x_bytes, "big")
    y = int.from_bytes(y_bytes, "big")
    return (
        x < prime
        and y < prime
        and pow(y, 2, prime)
        == (pow(x, 3, prime) + coefficient_a * x + coefficient_b) % prime
    )


def _valid_signing_jwk(key: object) -> bool:
    if not isinstance(key, dict):
        return False
    if not isinstance(key.get("kid"), str) or not key["kid"].strip():
        return False
    if key.get("use") not in (None, "sig"):
        return False
    if "key_ops" in key:
        operations = key["key_ops"]
        if (
            not isinstance(operations, list)
            or operations != ["verify"]
        ):
            return False
    kty = key.get("kty")
    if kty == "RSA":
        modulus = _decode_base64url(key.get("n"))
        exponent_bytes = _decode_base64url(key.get("e"))
        if (
            modulus is None
            or exponent_bytes is None
            or modulus[0] == 0
            or exponent_bytes[0] == 0
        ):
            return False
        modulus_integer = int.from_bytes(modulus, "big")
        exponent = int.from_bytes(exponent_bytes, "big")
        algorithm = key.get("alg")
        return (
            modulus_integer.bit_length() >= 2048
            and modulus_integer % 2 == 1
            and 3 <= exponent <= 0xFFFFFFFF
            and exponent % 2 == 1
            and exponent < modulus_integer
            and (
                algorithm is None
                or isinstance(algorithm, str)
                and algorithm in _RSA_ALGORITHMS
            )
        )
    if kty == "EC":
        curve_name = key.get("crv")
        curve = _EC_CURVES.get(curve_name) if isinstance(curve_name, str) else None
        x = _decode_base64url(key.get("x"))
        y = _decode_base64url(key.get("y"))
        return bool(
            curve
            and x is not None
            and y is not None
            and len(x) == curve[0]
            and len(y) == curve[0]
            and (key.get("alg") is None or key["alg"] == curve[1])
            and _valid_ec_point(x, y, curve)
        )
    if kty == "OKP":
        # Byte length cannot establish that an Edwards encoding is canonical,
        # on-curve, non-small-order, and in the prime-order subgroup. Clerk's
        # live JWKS is RSA, so fail closed until full OKP validation is present.
        return False
    return False


def validate_auth(body: object) -> bool:
    return (
        isinstance(body, dict)
        and isinstance(body.get("keys"), list)
        and any(_valid_signing_jwk(key) for key in body["keys"])
    )


def validate_api(body: object) -> bool:
    return (
        isinstance(body, dict)
        and body.get("status") == "ok"
        and isinstance(body.get("version"), str)
        and bool(body["version"])
        and body.get("environment") in {"dev", "staging", "prod", "self-host"}
    )


def validate_db(body: object, url: str) -> bool:
    if isinstance(body, dict):
        openapi_version = body.get("openapi") or body.get("swagger")
        if openapi_version in {"2.0", "3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0"} and isinstance(
            body.get("paths"), dict
        ):
            return True
        if body.get("status") == "ok" and body.get("service") in {
            "database",
            "postgrest",
        }:
            return True
    query = parse_qs(urlsplit(url).query)
    return isinstance(body, list) and "select" in query and query.get("limit") == ["1"]


def validate_web(body: str) -> bool:
    return (
        'data-vlabs-health="public-site-v1"' in body
        and "Verifiable Labs" in body
    )


def validate_dashboard(body: str) -> bool:
    return 'data-vlabs-dashboard-entry="sign-in-v1"' in body


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in {"api", "auth", "db", "web", "dashboard"}:
        return 2
    if (argv[1] == "db" and len(argv) != 3) or (argv[1] != "db" and len(argv) != 2):
        return 2
    try:
        if argv[1] in {"web", "dashboard"}:
            text = _read_raw().decode("utf-8")
            valid = validate_web(text) if argv[1] == "web" else validate_dashboard(text)
        else:
            body = _read_json()
            if argv[1] == "api":
                valid = validate_api(body)
            elif argv[1] == "auth":
                valid = validate_auth(body)
            else:
                valid = validate_db(body, argv[2])
    except (json.JSONDecodeError, UnicodeError, ValueError):
        valid = False
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
