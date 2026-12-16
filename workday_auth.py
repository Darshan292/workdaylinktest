"""Minimal Workday Authorization Code Grant authentication for a Dash app.

This is a local functional-test harness, not a production authentication
platform. It validates OAuth state, exchanges the authorization code, then
creates a short-lived Flask session. The access token is intentionally not
stored or used for RaaS/API calls in this test app.
"""

import base64
import hashlib
import logging
import os
import secrets
import time
from datetime import timedelta
from urllib.parse import urlencode

import requests
from flask import (
    current_app,
    redirect,
    request,
    session,
    url_for,
)
from requests.auth import HTTPBasicAuth


logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _safe_next_path(value: str | None) -> str:
    """Allow only an app-relative path to prevent open redirects."""
    if value and value.startswith("/") and not value.startswith("//"):
        return value
    return "/"


def _make_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def register_workday_auth(server) -> None:
    """Register OAuth routes and protect all non-public application routes."""

    client_id = os.getenv("WORKDAY_CLIENT_ID", "").strip()
    client_secret = os.getenv("WORKDAY_CLIENT_SECRET", "")
    authorization_url = os.getenv("WORKDAY_AUTHORIZATION_URL", "").strip()
    token_url = os.getenv("WORKDAY_TOKEN_URL", "").strip()
    redirect_uri = os.getenv("WORKDAY_REDIRECT_URI", "").strip()
    flask_secret = os.getenv("FLASK_SECRET_KEY", "")

    token_auth_method = os.getenv(
        "WORKDAY_TOKEN_AUTH_METHOD", "basic"
    ).strip().lower()
    use_pkce = _env_bool("WORKDAY_USE_PKCE", False)
    session_minutes = int(os.getenv("DASHBOARD_SESSION_MINUTES", "30"))
    ca_bundle = os.getenv("WORKDAY_CA_BUNDLE", "").strip()

    required = {
        "WORKDAY_CLIENT_ID": client_id,
        "WORKDAY_CLIENT_SECRET": client_secret,
        "WORKDAY_AUTHORIZATION_URL": authorization_url,
        "WORKDAY_TOKEN_URL": token_url,
        "WORKDAY_REDIRECT_URI": redirect_uri,
        "FLASK_SECRET_KEY": flask_secret,
    }
    missing = [key for key, value in required.items() if not value]
    if missing:
        raise RuntimeError("Missing environment variables: " + ", ".join(missing))

    for name, value in {
        "WORKDAY_AUTHORIZATION_URL": authorization_url,
        "WORKDAY_TOKEN_URL": token_url,
        "WORKDAY_REDIRECT_URI": redirect_uri,
    }.items():
        if not value.lower().startswith("https://"):
            raise RuntimeError(f"{name} must start with https://")

    if len(flask_secret) < 32:
        raise RuntimeError("FLASK_SECRET_KEY must contain at least 32 characters.")
    if token_auth_method not in {"basic", "body"}:
        raise RuntimeError("WORKDAY_TOKEN_AUTH_METHOD must be 'basic' or 'body'.")
    if session_minutes < 1:
        raise RuntimeError("DASHBOARD_SESSION_MINUTES must be at least 1.")
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise RuntimeError("WORKDAY_CA_BUNDLE points to a file that does not exist.")

    # Cookie settings are for browser -> local Flask app.
    server.secret_key = flask_secret
    server.config.update(
        SESSION_COOKIE_NAME="workday_oauth_test_session",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=session_minutes),
        SESSION_REFRESH_EACH_REQUEST=False,
    )

    @server.get("/login")
    def workday_login():
        if session.get("workday_authenticated"):
            return redirect("/")

        state = secrets.token_urlsafe(32)
        session["oauth_state"] = state
        session["oauth_next"] = _safe_next_path(request.args.get("next", "/"))

        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
        }

        if use_pkce:
            verifier, challenge = _make_pkce_pair()
            session["oauth_code_verifier"] = verifier
            params["code_challenge"] = challenge
            params["code_challenge_method"] = "S256"

        separator = "&" if "?" in authorization_url else "?"
        target = authorization_url + separator + urlencode(params)
        current_app.logger.info("Starting Workday OAuth authorization redirect.")
        return redirect(target)

    @server.get("/auth/callback")
    def workday_oauth_callback():
        returned_state = request.args.get("state", "")
        expected_state = session.pop("oauth_state", None)

        if (
            not expected_state
            or not returned_state
            or not secrets.compare_digest(expected_state, returned_state)
        ):
            session.clear()
            current_app.logger.warning("OAuth callback rejected: state mismatch or missing session.")
            return "Invalid OAuth state. Start again from the dashboard URL.", 403

        oauth_error = request.args.get("error")
        if oauth_error:
            # Do not display arbitrary provider error_description text to the user.
            session.clear()
            current_app.logger.warning("Workday authorization returned error: %s", oauth_error)
            return "Workday authorization was denied or could not be completed.", 403

        authorization_code = request.args.get("code", "")
        if not authorization_code:
            session.clear()
            return "Workday did not return an authorization code.", 400

        next_path = _safe_next_path(session.pop("oauth_next", "/"))
        code_verifier = session.pop("oauth_code_verifier", None)

        if use_pkce and not code_verifier:
            session.clear()
            return "PKCE verifier is missing. Restart the sign-in process.", 403

        token_payload = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": redirect_uri,
        }
        if use_pkce:
            token_payload["code_verifier"] = code_verifier

        token_auth = None
        if token_auth_method == "basic":
            token_auth = HTTPBasicAuth(client_id, client_secret)
        else:
            token_payload["client_id"] = client_id
            token_payload["client_secret"] = client_secret

        # TLS verification is ON by default. For a managed CA environment,
        # WORKDAY_CA_BUNDLE can point to an approved PEM CA bundle.
        tls_verify = ca_bundle if ca_bundle else True

        try:
            response = requests.post(
                token_url,
                data=token_payload,
                headers={"Accept": "application/json"},
                auth=token_auth,
                timeout=(10, 30),
                verify=tls_verify,
            )
            response.raise_for_status()
            token_data = response.json()

        except requests.exceptions.SSLError:
            current_app.logger.exception(
                "TLS verification failed while connecting to the Workday token endpoint."
            )
            session.clear()
            return (
                "TLS certificate verification failed when connecting to Workday. "
                "Check the machine's trusted CA certificates or WORKDAY_CA_BUNDLE.",
                502,
            )

        except requests.exceptions.HTTPError as exc:
            failed_response = exc.response
            status = failed_response.status_code if failed_response is not None else "unknown"
            body = failed_response.text[:1200] if failed_response is not None else "No response body"
            current_app.logger.error(
                "Workday token endpoint returned HTTP %s. Response: %s", status, body
            )
            session.clear()
            return (
                f"Workday rejected the token exchange (HTTP {status}). "
                "Check the application terminal for the provider error.",
                502,
            )

        except requests.exceptions.RequestException:
            current_app.logger.exception("Network error calling the Workday token endpoint.")
            session.clear()
            return "Could not reach the Workday token endpoint. Check network/proxy settings.", 502

        except ValueError:
            current_app.logger.exception("Workday token endpoint returned invalid JSON.")
            session.clear()
            return "Workday returned an unreadable token response.", 502

        if not isinstance(token_data, dict) or not token_data.get("access_token"):
            current_app.logger.error("Workday token response did not contain access_token.")
            session.clear()
            return "Workday did not issue an access token.", 502

        # This test app intentionally discards the token. It tests only that
        # Workday issued one; it does not call RaaS or store tokens in cookies.
        token_type = str(token_data.get("token_type", "Bearer"))
        if token_type.lower() != "bearer":
            current_app.logger.warning("Unexpected token_type returned by Workday: %s", token_type)

        session.clear()
        session.permanent = True
        session["workday_authenticated"] = True
        session["workday_authenticated_at"] = int(time.time())
        session["workday_auth_expires_at"] = int(time.time() + session_minutes * 60)

        current_app.logger.info("Workday token exchange succeeded; dashboard test session created.")
        return redirect(next_path)

    @server.post("/logout")
    def workday_logout():
        session.clear()
        return redirect(url_for("logged_out"))

    @server.before_request
    def require_workday_authentication():
        public_endpoints = {
            "workday_login",
            "workday_oauth_callback",
            "workday_logout",
            "health",
            "logged_out",
        }

        # Let Flask return a normal 404 for unknown routes.
        if request.endpoint is None or request.endpoint in public_endpoints:
            return None

        authenticated = session.get("workday_authenticated") is True
        expires_at = session.get("workday_auth_expires_at", 0)

        if authenticated and isinstance(expires_at, int) and time.time() < expires_at:
            return None

        session.clear()

        # Dash front-end data requests expect JSON. Return 401 instead of
        # redirecting those requests to an HTML Workday login page.
        if request.path.startswith("/_dash-") or request.path.startswith("/assets/"):
            return "Workday authentication required.", 401

        return redirect(url_for("workday_login", next=request.full_path.rstrip("?")))
