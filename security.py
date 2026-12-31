"""Core cryptographic, validation, CSRF, session, and TOTP 2FA helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import pyotp
import qrcode

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,30}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
TOTP_CODE_RE = re.compile(r"^\d{6}$")
BACKUP_CODE_RE = re.compile(r"^[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}$")

SQLI_PATTERN_RE = re.compile(
    r"('|\bOR\b\s+\d+\s*=\s*\d+|\bUNION\b\s+\bSELECT\b|--|/\*|\*/|;\s*DROP\b|;\s*DELETE\b)",
    re.IGNORECASE,
)


def get_bcrypt_rounds() -> int:
    try:
        rounds = int(os.environ.get("BCRYPT_ROUNDS", "12"))
        return max(4, min(rounds, 15))
    except ValueError:
        return 12


def hash_password(plain_password: str, rounds: int | None = None) -> str:
    """Hash a password using bcrypt with a unique per-password random salt."""
    cost = rounds if rounds is not None else get_bcrypt_rounds()
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Password cannot exceed 72 UTF-8 bytes for bcrypt.")
    salt = bcrypt.gensalt(rounds=cost)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


# Pre-computed dummy hash to equalize timing when a user does not exist on login
_DUMMY_HASH = hash_password("DummyTimingMitigation!2026", rounds=get_bcrypt_rounds())


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash safely."""
    try:
        password_bytes = plain_password.encode("utf-8")
        if len(password_bytes) > 72:
            return False
        return bcrypt.checkpw(password_bytes, stored_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def dummy_verify_password(plain_password: str) -> None:
    """Perform a constant-cost bcrypt check to prevent user enumeration via timing."""
    verify_password(plain_password, _DUMMY_HASH)


def validate_username(username: str) -> tuple[bool, str]:
    value = username.strip()
    if not value:
        return False, "Username is required."
    if not USERNAME_RE.match(value):
        return (
            False,
            "Username must be 3–30 characters using only letters, numbers, underscores, or hyphens.",
        )
    return True, value


def validate_email(email: str) -> tuple[bool, str]:
    value = email.strip().lower()
    if not value:
        return False, "Email address is required."
    if len(value) > 254 or not EMAIL_RE.match(value):
        return False, "Please enter a valid email address."
    return True, value


def validate_password(password: str) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if len(password) < 8:
        errors.append("at least 8 characters")
    if len(password.encode("utf-8")) > 72:
        errors.append("no more than 72 bytes")
    if not re.search(r"[A-Z]", password):
        errors.append("one uppercase letter")
    if not re.search(r"[a-z]", password):
        errors.append("one lowercase letter")
    if not re.search(r"\d", password):
        errors.append("one number")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("one special symbol (e.g. ! @ # $ %)")
    return (len(errors) == 0, errors)


def password_strength_score(password: str) -> dict[str, object]:
    """Compute human-friendly strength score for educational display."""
    checks = {
        "length": len(password) >= 8,
        "long": len(password) >= 12,
        "upper": bool(re.search(r"[A-Z]", password)),
        "lower": bool(re.search(r"[a-z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
    }
    score = sum(1 for v in checks.values() if v)
    if score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Moderate"
    elif score == 5:
        label = "Strong"
    else:
        label = "Very Strong"
    return {"score": score, "max_score": 6, "label": label, "checks": checks}


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def compute_expiry_iso(hours: int = 24) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def compute_lockout_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def is_account_locked(locked_until: str | None) -> tuple[bool, int]:
    expiry = parse_iso_utc(locked_until)
    if expiry is None:
        return False, 0
    remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        return False, 0
    return True, max(1, int((remaining + 59) // 60))


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf_token(expected: str | None, provided: str | None) -> bool:
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_uri(secret: str, username: str, issuer: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name=issuer
    )


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = code.strip().replace(" ", "")
    if not TOTP_CODE_RE.match(cleaned):
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(cleaned, valid_window=1))


def generate_qr_data_uri(provisioning_uri: str) -> str:
    img = qrcode.make(provisioning_uri)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def generate_backup_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate single-use recovery codes and their bcrypt hashes."""
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()
        formatted = f"{raw[:4]}-{raw[4:]}"
        plain_codes.append(formatted)
        # Cost 10 keeps generating 8 backup codes snappy while still bcrypt-hashed
        hashed_codes.append(hash_password(formatted, rounds=10))
    return plain_codes, hashed_codes


def normalize_backup_code(code: str) -> str | None:
    cleaned = code.strip().upper().replace(" ", "")
    if BACKUP_CODE_RE.match(cleaned):
        return cleaned
    if re.match(r"^[A-F0-9]{8}$", cleaned):
        return f"{cleaned[:4]}-{cleaned[4:]}"
    return None


def looks_like_sqli(text: str) -> bool:
    """Educational indicator for the Security Lab and audit logging only."""
    return bool(SQLI_PATTERN_RE.search(text or ""))
