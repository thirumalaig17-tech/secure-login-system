"""Secure Login System — Flask application with bcrypt, SQLi protection, sessions & 2FA."""

from __future__ import annotations

import os
import secrets
from functools import wraps
from pathlib import Path
from typing import Callable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import database as db
import security as sec

SESSION_COOKIE_NAME = "sv_session"
BASE_DIR = Path(__file__).resolve().parent


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    secret_file = BASE_DIR / ".secret_key"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
        return max(minimum, min(value, maximum))
    except ValueError:
        return default


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_load_or_create_secret_key(),
        APP_NAME=os.environ.get("APP_NAME", "SecureVault Auth"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB request body cap
        SESSION_TTL_HOURS=_env_int("SESSION_TTL_HOURS", 24, 1, 168),
        MAX_FAILED_ATTEMPTS=_env_int("MAX_FAILED_ATTEMPTS", 5, 2, 20),
        LOCKOUT_MINUTES=_env_int("LOCKOUT_MINUTES", 15, 1, 120),
        DB_PATH=None,
    )
    if test_config:
        app.config.update(test_config)

    db_path = app.config.get("DB_PATH")
    db.init_db(db_path)

    def current_db() -> Path | None:
        return app.config.get("DB_PATH")

    def client_ip() -> str:
        # Respect X-Forwarded-For first entry behind hosting proxies (Render/Railway)
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if forwarded:
            return forwarded[:64]
        return (request.remote_addr or "unknown")[:64]

    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = sec.generate_csrf_token()
            session["_csrf_token"] = token
        return token

    def require_csrf() -> None:
        if not app.config.get("WTF_CSRF_ENABLED", True):
            return
        expected = session.get("_csrf_token")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not sec.verify_csrf_token(expected, provided):
            abort(403, description="Invalid or missing CSRF token. Please refresh and try again.")

    def issue_login_session(user_id: int) -> Response:
        """Regenerate session token (prevents session fixation) and set HttpOnly cookie."""
        old_raw = request.cookies.get(SESSION_COOKIE_NAME)
        if old_raw:
            db.delete_session_by_token_hash(sec.hash_session_token(old_raw), current_db())

        raw_token = sec.generate_session_token()
        token_hash = sec.hash_session_token(raw_token)
        ttl_hours = app.config["SESSION_TTL_HOURS"]
        expires_at = sec.compute_expiry_iso(ttl_hours)

        db.create_session(
            token_hash=token_hash,
            user_id=user_id,
            ip_address=client_ip(),
            user_agent=request.headers.get("User-Agent", "Unknown"),
            expires_at=expires_at,
            db_path=current_db(),
        )

        # Rotate Flask CSRF cookie state after authentication boundary change
        session.pop("pending_2fa_user_id", None)
        session.pop("pending_2fa_expires", None)
        session.pop("pending_2fa_attempts", None)
        session["_csrf_token"] = sec.generate_csrf_token()

        resp = redirect(url_for("dashboard"))
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            raw_token,
            max_age=ttl_hours * 3600,
            httponly=True,
            samesite="Lax",
            secure=bool(app.config["SESSION_COOKIE_SECURE"]),
            path="/",
        )
        return resp

    def clear_session_cookie(resp: Response) -> Response:
        resp.delete_cookie(
            SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="Lax",
            secure=bool(app.config["SESSION_COOKIE_SECURE"]),
        )
        return resp

    def login_required(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.current_user is None:
                flash("Please sign in to access that page.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    @app.before_request
    def load_current_user() -> None:
        g.current_user = None
        g.current_session_token_hash = None
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        if not raw_token:
            return
        token_hash = sec.hash_session_token(raw_token)
        active = db.get_active_session(token_hash, current_db())
        if active is not None:
            g.current_user = active
            g.current_session_token_hash = token_hash

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.context_processor
    def inject_globals() -> dict:
        return {
            "app_name": app.config["APP_NAME"],
            "csrf_token": get_csrf_token,
            "current_user": g.get("current_user"),
        }

    # ---------- Error Handlers ----------
    @app.errorhandler(403)
    def handle_403(err):
        return (
            render_template(
                "error.html",
                code=403,
                title="Request Blocked (403)",
                message=getattr(err, "description", "Security check failed."),
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_404(_err):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found (404)",
                message="The page you requested does not exist.",
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_500(_err):
        return (
            render_template(
                "error.html",
                code=500,
                title="Server Error (500)",
                message="An unexpected error occurred. No internal details were exposed.",
            ),
            500,
        )

    # ---------- Public Routes ----------
    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "stats": db.get_stats(current_db())})

    @app.route("/")
    def index():
        stats = db.get_stats(current_db())
        return render_template("index.html", stats=stats)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.current_user is not None:
            return redirect(url_for("dashboard"))

        form_data = {"username": "", "email": ""}
        if request.method == "POST":
            require_csrf()
            raw_username = request.form.get("username", "")
            raw_email = request.form.get("email", "")
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            form_data["username"] = raw_username.strip()
            form_data["email"] = raw_email.strip()

            errors: list[str] = []
            u_ok, u_val = sec.validate_username(raw_username)
            if not u_ok:
                errors.append(u_val)

            e_ok, e_val = sec.validate_email(raw_email)
            if not e_ok:
                errors.append(e_val)

            p_ok, p_missing = sec.validate_password(password)
            if not p_ok:
                errors.append("Password must include: " + ", ".join(p_missing) + ".")

            if password != confirm_password:
                errors.append("Password and confirmation do not match.")

            if not errors:
                u_exists, e_exists = db.username_or_email_exists(u_val, e_val, current_db())
                if u_exists:
                    errors.append("That username is already registered.")
                if e_exists:
                    errors.append("That email address is already registered.")

            if errors:
                for msg in errors:
                    flash(msg, "error")
                return render_template("register.html", form_data=form_data), 400

            password_hash = sec.hash_password(password)
            user_id = db.create_user(u_val, e_val, password_hash, current_db())
            db.log_audit_event(
                event_type="REGISTER",
                ip_address=client_ip(),
                user_id=user_id,
                username_attempted=u_val,
                details="Account created with bcrypt password hash",
                db_path=current_db(),
            )
            flash("Account created securely with bcrypt! Please sign in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form_data=form_data)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.current_user is not None:
            return redirect(url_for("dashboard"))

        identifier_val = ""
        if request.method == "POST":
            require_csrf()
            identifier = request.form.get("identifier", "").strip()
            password = request.form.get("password", "")
            identifier_val = identifier

            if not identifier or not password:
                flash("Please enter both your username/email and password.", "error")
                return render_template("login.html", identifier=identifier_val), 400

            if len(identifier) > 254 or len(password.encode("utf-8")) > 72:
                flash("Invalid credentials.", "error")
                return render_template("login.html", identifier=identifier_val), 400

            sqli_flagged = sec.looks_like_sqli(identifier)
            user = db.get_user_by_identifier(identifier, current_db())

            if user is None:
                # Timing attack mitigation: still run bcrypt comparison
                sec.dummy_verify_password(password)
                db.log_audit_event(
                    event_type="LOGIN_BLOCKED_SQLI" if sqli_flagged else "LOGIN_FAILED",
                    ip_address=client_ip(),
                    username_attempted=identifier,
                    details=(
                        "SQL injection pattern safely neutralized by parameterized query"
                        if sqli_flagged
                        else "Unknown username/email"
                    ),
                    db_path=current_db(),
                )
                flash(
                    "Invalid username/email or password."
                    + (
                        " (SQL injection attempt was safely neutralized as plain text.)"
                        if sqli_flagged
                        else ""
                    ),
                    "error",
                )
                return render_template("login.html", identifier=identifier_val), 401

            # Check brute-force lockout
            locked, minutes_left = sec.is_account_locked(user["locked_until"])
            if locked:
                db.log_audit_event(
                    event_type="LOGIN_LOCKED",
                    ip_address=client_ip(),
                    user_id=user["id"],
                    username_attempted=user["username"],
                    details=f"Attempt blocked during lockout ({minutes_left}m remaining)",
                    db_path=current_db(),
                )
                flash(
                    f"Account temporarily locked after repeated failed attempts. Try again in {minutes_left} minute(s).",
                    "error",
                )
                return render_template("login.html", identifier=identifier_val), 429

            if not sec.verify_password(password, user["password_hash"]):
                new_attempts = int(user["failed_attempts"]) + 1
                max_attempts = app.config["MAX_FAILED_ATTEMPTS"]
                locked_until = None
                if new_attempts >= max_attempts:
                    locked_until = sec.compute_lockout_iso(app.config["LOCKOUT_MINUTES"])
                db.record_failed_login(user["id"], new_attempts, locked_until, current_db())
                db.log_audit_event(
                    event_type="LOGIN_FAILED",
                    ip_address=client_ip(),
                    user_id=user["id"],
                    username_attempted=user["username"],
                    details=f"Wrong password ({new_attempts}/{max_attempts})",
                    db_path=current_db(),
                )
                if locked_until:
                    flash(
                        f"Too many failed attempts. Account locked for {app.config['LOCKOUT_MINUTES']} minutes.",
                        "error",
                    )
                    return render_template("login.html", identifier=identifier_val), 429
                remaining = max_attempts - new_attempts
                flash(
                    f"Invalid username/email or password. {remaining} attempt(s) left before temporary lockout.",
                    "error",
                )
                return render_template("login.html", identifier=identifier_val), 401

            # Password verified!
            db.record_successful_login(user["id"], current_db())

            # If 2FA is enabled, transition to short-lived pending 2FA challenge
            if user["two_fa_enabled"] and user["totp_secret"]:
                session["pending_2fa_user_id"] = int(user["id"])
                session["pending_2fa_expires"] = sec.compute_expiry_iso(hours=1)
                session["pending_2fa_attempts"] = 0
                db.log_audit_event(
                    event_type="2FA_CHALLENGE",
                    ip_address=client_ip(),
                    user_id=user["id"],
                    username_attempted=user["username"],
                    details="Password verified; awaiting TOTP or backup code",
                    db_path=current_db(),
                )
                return redirect(url_for("verify_2fa"))

            db.log_audit_event(
                event_type="LOGIN_SUCCESS",
                ip_address=client_ip(),
                user_id=user["id"],
                username_attempted=user["username"],
                details="Authenticated via bcrypt; session regenerated",
                db_path=current_db(),
            )
            flash(f"Welcome back, {user['username']}!", "success")
            return issue_login_session(int(user["id"]))

        return render_template("login.html", identifier=identifier_val)

    @app.route("/verify-2fa", methods=["GET", "POST"])
    def verify_2fa():
        pending_user_id = session.get("pending_2fa_user_id")
        pending_expires = sec.parse_iso_utc(session.get("pending_2fa_expires"))
        from datetime import datetime, timezone

        if (
            not pending_user_id
            or not pending_expires
            or datetime.now(timezone.utc) >= pending_expires
        ):
            session.pop("pending_2fa_user_id", None)
            session.pop("pending_2fa_expires", None)
            session.pop("pending_2fa_attempts", None)
            flash("Please sign in with your password first.", "warning")
            return redirect(url_for("login"))

        user = db.get_user_by_id(int(pending_user_id), current_db())
        if user is None or not user["two_fa_enabled"] or not user["totp_secret"]:
            session.pop("pending_2fa_user_id", None)
            return redirect(url_for("login"))

        if request.method == "POST":
            require_csrf()
            raw_code = request.form.get("code", "").strip()
            attempts = int(session.get("pending_2fa_attempts", 0))

            # 1) Try standard 6-digit TOTP code
            if sec.verify_totp_code(user["totp_secret"], raw_code):
                db.log_audit_event(
                    event_type="LOGIN_SUCCESS_2FA",
                    ip_address=client_ip(),
                    user_id=user["id"],
                    username_attempted=user["username"],
                    details="Authenticated with bcrypt + TOTP 2FA",
                    db_path=current_db(),
                )
                flash(f"Two-factor verification passed! Welcome, {user['username']}.", "success")
                return issue_login_session(int(user["id"]))

            # 2) Try single-use backup recovery code
            norm_backup = sec.normalize_backup_code(raw_code)
            if norm_backup:
                for row in db.get_unused_backup_codes(user["id"], current_db()):
                    if sec.verify_password(norm_backup, row["code_hash"]):
                        db.mark_backup_code_used(row["id"], current_db())
                        db.log_audit_event(
                            event_type="LOGIN_SUCCESS_BACKUP_CODE",
                            ip_address=client_ip(),
                            user_id=user["id"],
                            username_attempted=user["username"],
                            details="Authenticated with single-use backup recovery code",
                            db_path=current_db(),
                        )
                        flash(
                            "Signed in using a backup recovery code. That code is now invalidated.",
                            "warning",
                        )
                        return issue_login_session(int(user["id"]))

            attempts += 1
            session["pending_2fa_attempts"] = attempts
            db.log_audit_event(
                event_type="2FA_FAILED",
                ip_address=client_ip(),
                user_id=user["id"],
                username_attempted=user["username"],
                details=f"Invalid 2FA code (attempt {attempts}/5)",
                db_path=current_db(),
            )
            if attempts >= 5:
                session.pop("pending_2fa_user_id", None)
                session.pop("pending_2fa_expires", None)
                session.pop("pending_2fa_attempts", None)
                flash("Too many invalid 2FA attempts. Please sign in again.", "error")
                return redirect(url_for("login"))

            flash(f"Invalid 6-digit code or backup code. {5 - attempts} attempt(s) remaining.", "error")
            return render_template("verify_2fa.html", username=user["username"]), 401

        return render_template("verify_2fa.html", username=user["username"])

    @app.route("/logout", methods=["POST"])
    def logout():
        require_csrf()
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        if raw_token:
            token_hash = sec.hash_session_token(raw_token)
            if g.current_user is not None:
                db.log_audit_event(
                    event_type="LOGOUT",
                    ip_address=client_ip(),
                    user_id=g.current_user["user_id"],
                    username_attempted=g.current_user["username"],
                    details="Current session destroyed server-side",
                    db_path=current_db(),
                )
            db.delete_session_by_token_hash(token_hash, current_db())
        session.clear()
        flash("You have been logged out securely and your session was destroyed.", "success")
        return clear_session_cookie(redirect(url_for("login")))

    # ---------- Protected Dashboard Routes ----------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        user_id = int(g.current_user["user_id"])
        sessions_rows = db.list_user_sessions(user_id, current_db())
        audit_logs = db.get_recent_audit_logs(user_id, limit=12, db_path=current_db())
        backup_remaining = db.count_unused_backup_codes(user_id, current_db())
        fresh_backup_codes = session.pop("new_backup_codes", None)
        return render_template(
            "dashboard.html",
            sessions=sessions_rows,
            current_token_hash=g.current_session_token_hash,
            audit_logs=audit_logs,
            backup_remaining=backup_remaining,
            fresh_backup_codes=fresh_backup_codes,
        )

    @app.route("/sessions/<int:session_id>/revoke", methods=["POST"])
    @login_required
    def revoke_session(session_id: int):
        require_csrf()
        user_id = int(g.current_user["user_id"])
        deleted = db.delete_session_by_id_for_user(session_id, user_id, current_db())
        if deleted:
            db.log_audit_event(
                event_type="SESSION_REVOKED",
                ip_address=client_ip(),
                user_id=user_id,
                username_attempted=g.current_user["username"],
                details=f"Revoked session #{session_id}",
                db_path=current_db(),
            )
            flash("Selected session has been revoked.", "success")
        else:
            flash("Session not found or already expired.", "warning")
        # If the user revoked their own active session, send them to login
        if request.cookies.get(SESSION_COOKIE_NAME):
            still_active = db.get_active_session(g.current_session_token_hash, current_db())
            if still_active is None:
                return clear_session_cookie(redirect(url_for("login")))
        return redirect(url_for("dashboard"))

    @app.route("/logout-all", methods=["POST"])
    @login_required
    def logout_all():
        require_csrf()
        user_id = int(g.current_user["user_id"])
        removed = db.delete_all_user_sessions(user_id, db_path=current_db())
        db.log_audit_event(
            event_type="LOGOUT_ALL",
            ip_address=client_ip(),
            user_id=user_id,
            username_attempted=g.current_user["username"],
            details=f"Terminated all {removed} active session(s)",
            db_path=current_db(),
        )
        session.clear()
        flash(f"Logged out of all {removed} device session(s).", "success")
        return clear_session_cookie(redirect(url_for("login")))

    @app.route("/change-password", methods=["POST"])
    @login_required
    def change_password():
        require_csrf()
        user_id = int(g.current_user["user_id"])
        user = db.get_user_by_id(user_id, current_db())
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_new_password", "")

        if not user or not sec.verify_password(current_pw, user["password_hash"]):
            flash("Your current password is incorrect.", "error")
            return redirect(url_for("dashboard"))

        p_ok, p_missing = sec.validate_password(new_pw)
        if not p_ok:
            flash("New password must include: " + ", ".join(p_missing) + ".", "error")
            return redirect(url_for("dashboard"))

        if new_pw != confirm_pw:
            flash("New password and confirmation do not match.", "error")
            return redirect(url_for("dashboard"))

        if sec.verify_password(new_pw, user["password_hash"]):
            flash("New password must be different from your current password.", "error")
            return redirect(url_for("dashboard"))

        new_hash = sec.hash_password(new_pw)
        db.update_password(user_id, new_hash, current_db())
        revoked_others = db.delete_all_user_sessions(
            user_id, keep_token_hash=g.current_session_token_hash, db_path=current_db()
        )
        db.log_audit_event(
            event_type="PASSWORD_CHANGED",
            ip_address=client_ip(),
            user_id=user_id,
            username_attempted=user["username"],
            details=f"Password re-hashed with bcrypt; revoked {revoked_others} other session(s)",
            db_path=current_db(),
        )
        flash(
            f"Password updated securely! {revoked_others} other session(s) signed out.",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.route("/setup-2fa", methods=["GET", "POST"])
    @login_required
    def setup_2fa():
        user_id = int(g.current_user["user_id"])
        user = db.get_user_by_id(user_id, current_db())
        if user is None:
            return redirect(url_for("login"))

        if user["two_fa_enabled"]:
            flash("Two-Factor Authentication is already enabled on your account.", "info")
            return redirect(url_for("dashboard"))

        pending_secret = user["pending_totp_secret"]
        if not pending_secret:
            pending_secret = sec.generate_totp_secret()
            db.set_pending_totp_secret(user_id, pending_secret, current_db())

        if request.method == "POST":
            require_csrf()
            code = request.form.get("code", "").strip()
            if not sec.verify_totp_code(pending_secret, code):
                flash(
                    "Invalid 6-digit code. Check your authenticator app time sync and try again.",
                    "error",
                )
            else:
                plain_codes, hashed_codes = sec.generate_backup_codes(8)
                db.enable_two_fa(user_id, pending_secret, hashed_codes, current_db())
                session["new_backup_codes"] = plain_codes
                db.log_audit_event(
                    event_type="2FA_ENABLED",
                    ip_address=client_ip(),
                    user_id=user_id,
                    username_attempted=user["username"],
                    details="TOTP 2FA activated with 8 hashed backup recovery codes",
                    db_path=current_db(),
                )
                flash(
                    "Two-Factor Authentication enabled! Save your backup recovery codes below.",
                    "success",
                )
                return redirect(url_for("dashboard"))

        uri = sec.build_totp_uri(pending_secret, user["username"], app.config["APP_NAME"])
        qr_data_uri = sec.generate_qr_data_uri(uri)
        return render_template(
            "setup_2fa.html",
            secret_key=pending_secret,
            qr_data_uri=qr_data_uri,
            provisioning_uri=uri,
        )

    @app.route("/disable-2fa", methods=["POST"])
    @login_required
    def disable_2fa():
        require_csrf()
        user_id = int(g.current_user["user_id"])
        user = db.get_user_by_id(user_id, current_db())
        confirm_password = request.form.get("password", "")

        if not user or not sec.verify_password(confirm_password, user["password_hash"]):
            flash("Incorrect password. Two-Factor Authentication remains enabled.", "error")
            return redirect(url_for("dashboard"))

        db.disable_two_fa(user_id, current_db())
        db.log_audit_event(
            event_type="2FA_DISABLED",
            ip_address=client_ip(),
            user_id=user_id,
            username_attempted=user["username"],
            details="2FA disabled after password re-verification",
            db_path=current_db(),
        )
        flash("Two-Factor Authentication has been disabled.", "warning")
        return redirect(url_for("dashboard"))

    # ---------- Interactive Educational Security Lab ----------
    @app.route("/security-lab", methods=["GET", "POST"])
    def security_lab():
        sqli_result = None
        hash_demo = None

        if request.method == "POST":
            require_csrf()
            action = request.form.get("action", "")

            if action == "sqli_test":
                payload = request.form.get("payload", "")[:120]
                matched = db.get_user_by_identifier(payload, current_db())
                sqli_result = {
                    "payload": payload,
                    "flagged_pattern": sec.looks_like_sqli(payload),
                    "unsafe_sql_preview": (
                        f"SELECT * FROM users WHERE username = '{payload}' OR email = '{payload}'"
                    ),
                    "safe_sql_preview": (
                        "SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1"
                    ),
                    "bound_params": (payload.strip(), payload.strip().lower()),
                    "rows_returned": 1 if matched is not None else 0,
                    "matched_username": matched["username"] if matched else None,
                }
            elif action == "hash_test":
                sample_pw = request.form.get("sample_password", "")
                if not sample_pw:
                    flash("Enter a sample password to inspect its bcrypt hash.", "warning")
                elif len(sample_pw.encode("utf-8")) > 72:
                    flash("Sample password must be 72 UTF-8 bytes or shorter.", "error")
                else:
                    h1 = sec.hash_password(sample_pw, rounds=10)
                    h2 = sec.hash_password(sample_pw, rounds=10)
                    hash_demo = {
                        "strength": sec.password_strength_score(sample_pw),
                        "hash_1": h1,
                        "hash_2": h2,
                        "same_hash": h1 == h2,
                        "verify_1": sec.verify_password(sample_pw, h1),
                        "verify_2": sec.verify_password(sample_pw, h2),
                    }

        return render_template(
            "security_lab.html",
            sqli_result=sqli_result,
            hash_demo=hash_demo,
            cookie_secure=bool(app.config["SESSION_COOKIE_SECURE"]),
        )

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
