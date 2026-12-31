"""Automated security & functional test suite for the Secure Login System."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import pyotp

import database as db
import security as sec
from app import create_app


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if not match:
        raise AssertionError("CSRF token input not found in page HTML")
    return match.group(1)


class SecureLoginSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_auth.db"
        self.app = create_app(
            {
                "TESTING": True,
                "DB_PATH": self.db_path,
                "SECRET_KEY": "test-secret-key-for-automated-suite-only",
                "MAX_FAILED_ATTEMPTS": 3,
                "LOCKOUT_MINUTES": 15,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _register_user(
        self,
        username: str = "alice_dev",
        email: str = "alice@example.com",
        password: str = "StrongPass!2027",
    ):
        page = self.client.get("/register")
        csrf = extract_csrf(page.get_data(as_text=True))
        return self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "username": username,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def _login(self, identifier: str, password: str, follow_redirects: bool = False):
        page = self.client.get("/login")
        csrf = extract_csrf(page.get_data(as_text=True))
        return self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "identifier": identifier,
                "password": password,
            },
            follow_redirects=follow_redirects,
        )

    def test_01_security_headers_and_health(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["status"], "ok")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

    def test_02_register_valid_user_stores_bcrypt_hash(self):
        resp = self._register_user()
        self.assertEqual(resp.status_code, 200)
        user = db.get_user_by_identifier("alice_dev", self.db_path)
        self.assertIsNotNone(user)
        self.assertTrue(user["password_hash"].startswith(("$2b$", "$2a$")))
        self.assertNotIn("StrongPass!2027", user["password_hash"])
        self.assertTrue(sec.verify_password("StrongPass!2027", user["password_hash"]))

    def test_03_bcrypt_uses_unique_salt(self):
        h1 = sec.hash_password("SamePassword!1", rounds=4)
        h2 = sec.hash_password("SamePassword!1", rounds=4)
        self.assertNotEqual(h1, h2)
        self.assertTrue(sec.verify_password("SamePassword!1", h1))
        self.assertTrue(sec.verify_password("SamePassword!1", h2))

    def test_04_input_validation_rejects_weak_and_invalid_inputs(self):
        page = self.client.get("/register")
        csrf = extract_csrf(page.get_data(as_text=True))
        resp = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "username": "a!",
                "email": "not-an-email",
                "password": "weak",
                "confirm_password": "other",
            },
        )
        self.assertEqual(resp.status_code, 400)
        body = resp.get_data(as_text=True)
        self.assertIn("Username must be", body)
        self.assertIn("valid email", body)
        self.assertIn("Password must include", body)
        self.assertIn("do not match", body)

    def test_05_csrf_protection_blocks_missing_token(self):
        resp = self.client.post(
            "/login",
            data={"identifier": "alice_dev", "password": "StrongPass!2027"},
        )
        self.assertEqual(resp.status_code, 403)

    def test_06_sql_injection_payloads_completely_blocked(self):
        self._register_user()
        payloads = [
            "' OR '1'='1' --",
            "alice_dev'--",
            "' UNION SELECT 1,2,3,4,5,6,7,8,9,10,11 --",
            "'; DROP TABLE users; --",
            "\" OR \"\"=\"",
        ]
        for payload in payloads:
            resp = self._login(payload, "WrongPass!999")
            self.assertEqual(resp.status_code, 401, f"SQLi payload bypassed login: {payload}")
        # Confirm users table is intact
        self.assertIsNotNone(db.get_user_by_identifier("alice_dev", self.db_path))

    def test_07_login_session_cookies_and_logout(self):
        self._register_user()
        resp = self._login("alice_dev", "StrongPass!2027")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers["Location"])
        set_cookie = resp.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)

        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn("Welcome, alice_dev", dash.get_data(as_text=True))

        # Verify DB stores only SHA-256 hash of session token, not raw token
        raw_cookie = self.client.get_cookie("sv_session").value
        user = db.get_user_by_identifier("alice_dev", self.db_path)
        sessions = db.list_user_sessions(user["id"], self.db_path)
        self.assertEqual(len(sessions), 1)
        self.assertNotEqual(sessions[0]["token_hash"], raw_cookie)
        self.assertEqual(sessions[0]["token_hash"], sec.hash_session_token(raw_cookie))

        # Logout destroys session server-side
        csrf = extract_csrf(dash.get_data(as_text=True))
        out = self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
        self.assertEqual(out.status_code, 302)
        self.assertEqual(len(db.list_user_sessions(user["id"], self.db_path)), 0)

        # Dashboard is now protected again
        after_out = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(after_out.status_code, 302)
        self.assertIn("/login", after_out.headers["Location"])

    def test_08_bruteforce_account_lockout(self):
        self._register_user()
        r1 = self._login("alice_dev", "WrongPass1!")
        r2 = self._login("alice_dev", "WrongPass2!")
        r3 = self._login("alice_dev", "WrongPass3!")
        self.assertEqual(r1.status_code, 401)
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r3.status_code, 429)
        # Even correct password is blocked during lockout
        r4 = self._login("alice_dev", "StrongPass!2027")
        self.assertEqual(r4.status_code, 429)

    def test_09_two_factor_auth_setup_verify_and_backup_code(self):
        self._register_user()
        self._login("alice_dev", "StrongPass!2027")

        setup_page = self.client.get("/setup-2fa")
        self.assertEqual(setup_page.status_code, 200)
        setup_html = setup_page.get_data(as_text=True)
        self.assertIn("data:image/png;base64,", setup_html)

        user = db.get_user_by_identifier("alice_dev", self.db_path)
        secret = user["pending_totp_secret"]
        self.assertIsNotNone(secret)

        valid_totp = pyotp.TOTP(secret).now()
        csrf = extract_csrf(setup_html)
        enable_resp = self.client.post(
            "/setup-2fa",
            data={"csrf_token": csrf, "code": valid_totp},
            follow_redirects=True,
        )
        self.assertEqual(enable_resp.status_code, 200)
        enable_html = enable_resp.get_data(as_text=True)
        self.assertIn("Save Your Backup Recovery Codes", enable_html)

        backup_codes = re.findall(r'<div class="backup-chip">([A-F0-9]{4}-[A-F0-9]{4})</div>', enable_html)
        self.assertEqual(len(backup_codes), 8)

        # Logout and test 2FA gate
        logout_csrf = extract_csrf(enable_html)
        self.client.post("/logout", data={"csrf_token": logout_csrf})

        pw_resp = self._login("alice_dev", "StrongPass!2027")
        self.assertEqual(pw_resp.status_code, 302)
        self.assertIn("/verify-2fa", pw_resp.headers["Location"])

        # Cannot bypass /verify-2fa to reach /dashboard directly
        bypass = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(bypass.status_code, 302)

        # Invalid 2FA code rejected
        v_page = self.client.get("/verify-2fa")
        v_csrf = extract_csrf(v_page.get_data(as_text=True))
        bad_2fa = self.client.post("/verify-2fa", data={"csrf_token": v_csrf, "code": "000000"})
        self.assertEqual(bad_2fa.status_code, 401)

        # Valid backup code succeeds ONCE
        v_csrf2 = extract_csrf(bad_2fa.get_data(as_text=True))
        ok_backup = self.client.post(
            "/verify-2fa",
            data={"csrf_token": v_csrf2, "code": backup_codes[0]},
            follow_redirects=True,
        )
        self.assertEqual(ok_backup.status_code, 200)
        self.assertIn("Welcome, alice_dev", ok_backup.get_data(as_text=True))
        self.assertEqual(db.count_unused_backup_codes(user["id"], self.db_path), 7)

        # Reusing the same backup code MUST fail
        self.client.post("/logout", data={"csrf_token": extract_csrf(ok_backup.get_data(as_text=True))})
        self._login("alice_dev", "StrongPass!2027")
        v_page3 = self.client.get("/verify-2fa")
        reuse = self.client.post(
            "/verify-2fa",
            data={"csrf_token": extract_csrf(v_page3.get_data(as_text=True)), "code": backup_codes[0]},
        )
        self.assertEqual(reuse.status_code, 401)

    def test_10_security_lab_endpoints(self):
        page = self.client.get("/security-lab")
        self.assertEqual(page.status_code, 200)
        csrf = extract_csrf(page.get_data(as_text=True))
        sqli_resp = self.client.post(
            "/security-lab",
            data={"csrf_token": csrf, "action": "sqli_test", "payload": "' OR '1'='1' --"},
        )
        self.assertEqual(sqli_resp.status_code, 200)
        self.assertIn("neutralized safely", sqli_resp.get_data(as_text=True))

        hash_resp = self.client.post(
            "/security-lab",
            data={"csrf_token": csrf, "action": "hash_test", "sample_password": "TestPassword!2027"},
        )
        self.assertEqual(hash_resp.status_code, 200)
        self.assertIn("Unique Salt!", hash_resp.get_data(as_text=True))

    def test_11_protected_route_blocks_anonymous_and_change_password_works(self):
        anon = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(anon.status_code, 302)
        self.assertIn("/login", anon.headers["Location"])

        self._register_user()
        self._login("alice_dev", "StrongPass!2027")
        dash = self.client.get("/dashboard")
        csrf = extract_csrf(dash.get_data(as_text=True))
        chg = self.client.post(
            "/change-password",
            data={
                "csrf_token": csrf,
                "current_password": "StrongPass!2027",
                "new_password": "NewerStrong!2028",
                "confirm_new_password": "NewerStrong!2028",
            },
            follow_redirects=True,
        )
        self.assertEqual(chg.status_code, 200)
        self.assertIn("Password updated securely", chg.get_data(as_text=True))
        self.client.post("/logout", data={"csrf_token": extract_csrf(chg.get_data(as_text=True))})

        self.assertEqual(self._login("alice_dev", "StrongPass!2027").status_code, 401)
        self.assertEqual(self._login("alice_dev", "NewerStrong!2028").status_code, 302)


if __name__ == "__main__":
    unittest.main(verbosity=2)
