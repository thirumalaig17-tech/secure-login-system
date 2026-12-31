# SecureVault Auth — Secure Login System

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/thirumalaig17-tech/secure-login-system)

A complete, production-structured **Secure Login System** web application built with **Python (Flask)**, **SQLite**, **bcrypt**, **PyOTP (TOTP 2FA)**, and **QR Code** generation.

Designed to fulfill all requirements of the **Secure Login System** assignment (Team Emogi / `emogi.in`):

- **User Registration & Login with Hashed Passwords (`bcrypt`)**
  - Adaptive cost factor (`BCRYPT_ROUNDS=12`, unique random salt per user)
  - Timing-attack mitigation on unknown accounts using a constant-cost dummy bcrypt verification
- **Input Validation & SQL Injection Protection**
  - Client- and server-side validation for usernames, email addresses, strong passwords (8–72 bytes, uppercase, lowercase, digit, symbol), and confirmation match
  - **100% parameterized SQLite queries (`?` placeholders)** across every database operation — zero string interpolation
  - Includes an **Interactive Security Lab** (`/security-lab`) demonstrating live SQLi payload neutralization and unique-salted bcrypt hashing
- **Session Management with Logout**
  - Cryptographically random 256-bit session tokens (`secrets.token_urlsafe(32)`)
  - Only **SHA-256 hashes** of session tokens are stored in SQLite (database leaks cannot hijack live sessions)
  - `HttpOnly`, `SameSite=Lax`, and HTTPS `Secure` cookie flags (`COOKIE_SECURE=1`)
  - Session regeneration on login to prevent session fixation
  - Single-device logout, individual session revocation, and **Logout All Devices**
- **Two-Factor Authentication (2FA) — Included!**
  - RFC 6238 **TOTP** compatible with Google Authenticator, Authy, and Microsoft Authenticator
  - Scannable in-memory **QR Code** + copyable Base32 manual setup key
  - **8 single-use backup recovery codes** stored bcrypt-hashed in SQLite
  - Password confirmation required to disable 2FA
- **Defense in Depth**
  - Per-session **CSRF tokens** validated with constant-time `hmac.compare_digest`
  - **Brute-force account lockout** (5 failed attempts → 15-minute lockout) & 2FA attempt cap
  - Strict **HTTP Security Headers** (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS on HTTPS)
  - **Security Audit Log** visible on the user dashboard

---

## Quick Start (Windows)

Double-click **`run.bat`** inside this folder, **or** run in PowerShell:

```powershell
cd C:\Users\thiru\.gemini\antigravity\scratch\secure-login-system
.\.venv\Scripts\python.exe app.py
```

Then open: **http://127.0.0.1:5000**

---

## Run Automated Security Tests

```powershell
.\.venv\Scripts\python.exe test_security.py
```

Tests verify:
1. Security headers & `/health` endpoint
2. Registration stores salted `bcrypt` hash (never plaintext)
3. Unique random salt per hash
4. Input validation rejects weak passwords, invalid emails, bad usernames, mismatched confirmations
5. CSRF protection blocks POST without token (HTTP 403)
6. SQL injection payloads (`' OR '1'='1' --`, `UNION SELECT`, `DROP TABLE`, etc.) are completely neutralized
7. Login issues `HttpOnly` + `SameSite=Lax` cookie, DB stores SHA-256 hash only, logout destroys session server-side
8. Brute-force lockout triggers HTTP 429
9. Full 2FA lifecycle (QR code generation, TOTP verify, 8 single-use backup codes, anti-bypass, replay rejection)
10. Interactive Security Lab endpoints
11. Protected routes block anonymous access + password change invalidates old password

---

## Deploy Online to Get a Public Direct Link (for `emogi.in` "Submit Work")

This project includes `requirements.txt`, `Procfile`, and `render.yaml` ready for **free one-click hosting**:

1. **Upload to GitHub**
   - Create a new public repository on https://github.com/new (name: `secure-login-system`).
   - Upload all project files (excluding `.venv/`, `data/`, `.secret_key`).
2. **Deploy Live URL on Render (Free)**
   - Go to https://dashboard.render.com/ → **New** → **Web Service** (or **Blueprint** using `render.yaml`).
   - Connect your `secure-login-system` GitHub repository.
   - Render automatically reads `render.yaml`:
     - Build Command: `pip install -r requirements.txt`
     - Start Command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4`
     - Environment Variables: `SECRET_KEY` (auto-generated), `COOKIE_SECURE=1`, `BCRYPT_ROUNDS=12`
   - Wait ~2 minutes → Render gives you a live HTTPS URL like `https://secure-login-system-xxxx.onrender.com`.
3. **Submit on `emogi.in`**
   - Click **Submit Work** on the task page.
   - Paste your **GitHub Repo Link** and/or **Live Render HTTPS Link**.

> **Note on SQLite persistence on free Render:** Free Render instances reset the local filesystem on redeploy/sleep, so registered test accounts may reset after restarts. That works great for assignment review demos (and keeps the project zero-cost with no external database setup needed).
