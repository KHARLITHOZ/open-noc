"""Optional TOTP (RFC 6238) helpers.

The TOTP algorithm itself comes from `pyotp` (MIT). This module only wires it up
and never reimplements the primitives. If pyotp is not installed, MFA stays
disabled and the API answers with a clear 503 instead of silently degrading.
"""
import hashlib
import secrets
import time

try:  # optional dependency: requirements-mfa.txt
    import pyotp
except ImportError:  # pragma: no cover - exercised only without the extra
    pyotp = None

STEP = 30
DRIFT = 1
ISSUER = "OpenNOC"


def available():
    return pyotp is not None


def new_secret():
    if not available():
        raise RuntimeError("pyotp no está instalado")
    return pyotp.random_base32()


def provisioning_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def verify(secret, code, last_counter=0):
    """Return (ok, counter). Counter cannot be reused or go backwards."""
    if not available():
        return False, 0
    code = str(code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False, 0
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // STEP
    for counter in range(current - DRIFT, current + DRIFT + 1):
        if counter <= int(last_counter):
            continue
        if code == totp.at(counter * STEP):
            return True, counter
    return False, 0


def new_recovery_codes(count=10):
    return [secrets.token_hex(5) for _ in range(count)]


def hash_code(code):
    return hashlib.sha256(str(code).strip().lower().replace("-", "").encode("utf-8")).hexdigest()
