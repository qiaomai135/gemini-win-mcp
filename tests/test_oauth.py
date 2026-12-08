"""End-to-end tests for OAuth 2.1 (PKCE S256), Bearer middleware, and Streamable HTTP MCP."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from gemini_win_mcp import server as server_mod
from gemini_win_mcp.audit import AuditLogger
from gemini_win_mcp.config import AppConfig, AuditConfig, OAuthConfig, SecurityConfig, ServerConfig
from gemini_win_mcp.oauth import OAuthManager, compute_s256_challenge
from gemini_win_mcp.server import AdminPrivilegeError, build_app

_PUBLIC_ORIGIN = "https://mcp.example.com"
_REDIRECT_URI = "https://client.example.com/oauth/callback"


def _make_config(tmp_path: Path) -> AppConfig:
    vault = tmp_path / "vault"
    vault.mkdir(exist_ok=True)
    (vault / "readme.md").write_text("# Vault\n", encoding="utf-8")
    return AppConfig(
        server=ServerConfig(
            host="127.0.0.1",
            port=8765,
            public_url=_PUBLIC_ORIGIN,
            mcp_path="/mcp",
            disallow_admin=True,
        ),
        security=SecurityConfig(allowed_roots=[str(vault)]),
        oauth=OAuthConfig(
            access_token_ttl_hours=24,
            refresh_token_ttl_days=30,
            state_dir=str(tmp_path / "state"),
        ),
        audit=AuditConfig(enabled=True, log_path=str(tmp_path / "logs" / "audit.log")),
    )


def _extract_hidden_field(html_text: str, name: str) -> str:
    match = re.search(rf'name="{re.escape(name)}"\s+value="([^"]+)"', html_text)
    assert match is not None, f"Hidden field {name!r} not found in HTML"
    return match.group(1)


def _register_and_authorize(
    client: TestClient,
    password: str,
) -> tuple[str, str, str]:
    """Run DCR + GET/POST /oauth/authorize and return (client_id, code_verifier, auth_code)."""
    reg = client.post(
        "/oauth/register",
        json={"client_name": "Gemini Web Test", "redirect_uris": [_REDIRECT_URI]},
    )
    assert reg.status_code == 201
    client_id = reg.json()["client_id"]

    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)
    state = "opaque-state-123"

    consent = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": _REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "scope": "mcp:tools",
        },
    )
    assert consent.status_code == 200
    assert 'id="approve-form"' in consent.text
    assert 'id="deny-form"' in consent.text

    req_id = _extract_hidden_field(consent.text, "request_id")
    csrf = _extract_hidden_field(consent.text, "csrf_token")

    approved = client.post(
        "/oauth/authorize",
        data={
            "request_id": req_id,
            "csrf_token": csrf,
            "decision": "approve",
            "password": password,
        },
        follow_redirects=False,
    )
    assert approved.status_code == 302
    loc = urlparse(approved.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == [state]
    return client_id, verifier, qs["code"][0]


def test_metadata_healthz_and_unauthenticated_401(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, _ = build_app(cfg, enforce_non_admin=False)

    with TestClient(app) as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["issuer"] == _PUBLIC_ORIGIN

        prm = client.get("/.well-known/oauth-protected-resource")
        assert prm.status_code == 200
        assert prm.json()["resource"] == f"{_PUBLIC_ORIGIN}/mcp"

        prm_scoped = client.get("/.well-known/oauth-protected-resource/mcp")
        assert prm_scoped.status_code == 200
        assert prm_scoped.json()["authorization_servers"] == [_PUBLIC_ORIGIN]

        asm = client.get("/.well-known/oauth-authorization-server")
        assert asm.status_code == 200
        assert asm.json()["code_challenge_methods_supported"] == ["S256"]

        # Unauthenticated MCP call must return 401 with RFC 9728 WWW-Authenticate header.
        unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert unauth.status_code == 401
        assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")


def test_dcr_rejects_insecure_redirect_uri(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, _ = build_app(cfg, enforce_non_admin=False)

    with TestClient(app) as client:
        bad = client.post(
            "/oauth/register",
            json={"client_name": "Bad", "redirect_uris": ["http://evil.example.com/cb"]},
        )
        assert bad.status_code == 400
        assert bad.json()["error"] == "invalid_redirect_uri"


def test_deny_and_wrong_password_flows(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)

    with TestClient(app) as client:
        reg = client.post(
            "/oauth/register",
            json={"client_name": "Client", "redirect_uris": [_REDIRECT_URI]},
        )
        client_id = reg.json()["client_id"]
        challenge = compute_s256_challenge(secrets.token_urlsafe(48))

        consent = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st1",
            },
        )
        req_id = _extract_hidden_field(consent.text, "request_id")
        csrf = _extract_hidden_field(consent.text, "csrf_token")

        # Wrong password keeps session alive and returns 401 HTML.
        wrong = client.post(
            "/oauth/authorize",
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "decision": "approve",
                "password": "definitely-wrong-password",
            },
            follow_redirects=False,
        )
        assert wrong.status_code == 401
        assert "Invalid authorization password" in wrong.text

        # Explicit deny redirects with access_denied.
        denied = client.post(
            "/oauth/authorize",
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "decision": "deny",
            },
            follow_redirects=False,
        )
        assert denied.status_code == 302
        qs = parse_qs(urlparse(denied.headers["location"]).query)
        assert qs["error"] == ["access_denied"]
        assert qs["state"] == ["st1"]
        assert runtime.oauth.verify_password("definitely-wrong-password") is False


def test_full_pkce_mcp_tools_refresh_and_revoke(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    password = runtime.oauth.get_authorization_password()

    with TestClient(app) as client:
        client_id, _verifier, code = _register_and_authorize(client, password)

        # Wrong PKCE verifier fails and consumes the one-time code.
        bad_token = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT_URI,
                "code": code,
                "code_verifier": "wrong-verifier-value",
            },
        )
        assert bad_token.status_code == 400

        # Obtain a fresh code and exchange with valid PKCE verifier.
        client_id2, verifier2, code2 = _register_and_authorize(client, password)
        tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id2,
                "redirect_uri": _REDIRECT_URI,
                "code": code2,
                "code_verifier": verifier2,
            },
        )
        assert tok.status_code == 200
        tok_data = tok.json()
        access_token = tok_data["access_token"]
        refresh_token = tok_data["refresh_token"]
        assert tok_data["token_type"] == "Bearer"

        # Replay of authorization code must be rejected.
        replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id2,
                "redirect_uri": _REDIRECT_URI,
                "code": code2,
                "code_verifier": verifier2,
            },
        )
        assert replay.status_code == 400

        # Call Streamable HTTP /mcp with valid Bearer token: tools/list & tools/call.
        mcp_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        list_resp = client.post(
            "/mcp",
            headers=mcp_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert list_resp.status_code == 200
        tools = list_resp.json()["result"]["tools"]
        assert len(tools) == 12

        call_resp = client.post(
            "/mcp",
            headers=mcp_headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "list_roots", "arguments": {}},
            },
        )
        assert call_resp.status_code == 200
        call_payload = call_resp.json()["result"]
        assert call_payload.get("isError") is not True

        # Refresh token rotation works and invalidates previous refresh token.
        refreshed = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id2,
                "refresh_token": refresh_token,
            },
        )
        assert refreshed.status_code == 200
        new_access = refreshed.json()["access_token"]
        assert new_access != access_token

        old_refresh_retry = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id2,
                "refresh_token": refresh_token,
            },
        )
        assert old_refresh_retry.status_code == 400

        # Revoking access token blocks subsequent MCP access immediately.
        rev = client.post("/oauth/revoke", data={"token": access_token})
        assert rev.status_code == 200
        blocked = client.post(
            "/mcp",
            headers=mcp_headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        )
        assert blocked.status_code == 401


def test_admin_privilege_guard_blocks_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    monkeypatch.setattr(server_mod, "is_running_as_admin", lambda: True)
    with pytest.raises(AdminPrivilegeError):
        build_app(cfg, enforce_non_admin=True)


def test_password_stored_protected_and_legacy_plaintext_migrated(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    audit = AuditLogger(tmp_path / "audit.log", enabled=False)
    mgr = OAuthManager(
        public_url=_PUBLIC_ORIGIN,
        mcp_path="/mcp",
        state_dir=state_dir,
        allowed_roots=[],
        audit=audit,
    )
    pwd = mgr.get_authorization_password()
    raw_state_text = mgr.state_file.read_text(encoding="utf-8")
    state_data = json.loads(raw_state_text)

    assert "authorization_password" not in state_data
    assert "authorization_password_protected" in state_data
    assert pwd not in raw_state_text
    if os.name == "nt":
        assert state_data["authorization_password_protected"].startswith("dpapi:")
    else:
        assert state_data["authorization_password_protected"].startswith("b64:")
    assert mgr.verify_password(pwd) is True

    # Legacy v1 plaintext state file is migrated automatically on load.
    legacy_dir = tmp_path / "legacy_state"
    legacy_dir.mkdir()
    legacy_salt = secrets.token_hex(16)
    legacy_pwd = "LegacySecretPass123"
    legacy_hash = hashlib.pbkdf2_hmac(
        "sha256", legacy_pwd.encode("utf-8"), bytes.fromhex(legacy_salt), 200_000
    ).hex()
    legacy_file = legacy_dir / "oauth_state.json"
    legacy_file.write_text(
        json.dumps(
            {
                "version": 1,
                "signing_secret": secrets.token_hex(32),
                "password_salt": legacy_salt,
                "password_hash": legacy_hash,
                "authorization_password": legacy_pwd,
                "clients": {},
                "refresh_tokens": {},
                "revoked_jtis": {},
            }
        ),
        encoding="utf-8",
    )

    migrated = OAuthManager(
        public_url=_PUBLIC_ORIGIN,
        mcp_path="/mcp",
        state_dir=legacy_dir,
        allowed_roots=[],
        audit=audit,
    )
    assert migrated.get_authorization_password() == legacy_pwd
    migrated_raw = legacy_file.read_text(encoding="utf-8")
    migrated_json = json.loads(migrated_raw)
    assert "authorization_password" not in migrated_json
    assert "authorization_password_protected" in migrated_json
    assert legacy_pwd not in migrated_raw


def test_dcr_rate_limit_max_clients_and_redirect_uri_cap(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    runtime.oauth.dcr_rate_limit_max = 3
    runtime.oauth.max_registered_clients = 4

    with TestClient(app) as client:
        # Exceeding redirect_uris per-client limit (>20) is rejected with 400.
        too_many_uris = client.post(
            "/oauth/register",
            json={
                "client_name": "TooManyURIs",
                "redirect_uris": [f"https://c{i}.example.com/cb" for i in range(21)],
            },
        )
        assert too_many_uris.status_code == 400
        assert too_many_uris.json()["error"] == "invalid_redirect_uri"

        # Rate limit triggers 429 on 4th registration inside window.
        for i in range(3):
            ok = client.post(
                "/oauth/register",
                json={"client_name": f"C{i}", "redirect_uris": [_REDIRECT_URI]},
            )
            assert ok.status_code == 201
        rate_limited = client.post(
            "/oauth/register",
            json={"client_name": "C_rate", "redirect_uris": [_REDIRECT_URI]},
        )
        assert rate_limited.status_code == 429
        assert rate_limited.json()["error"] == "too_many_requests"

        # Clearing rate-limit timestamps allows reaching max_registered_clients cap -> 429.
        runtime.oauth._dcr_timestamps.clear()
        fourth = client.post(
            "/oauth/register",
            json={"client_name": "C4", "redirect_uris": [_REDIRECT_URI]},
        )
        assert fourth.status_code == 201
        runtime.oauth._dcr_timestamps.clear()
        capped = client.post(
            "/oauth/register",
            json={"client_name": "C5", "redirect_uris": [_REDIRECT_URI]},
        )
        assert capped.status_code == 429
        assert capped.json()["error"] == "too_many_clients"


def test_rfc8707_resource_and_jwt_aud_validation(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    password = runtime.oauth.get_authorization_password()

    with TestClient(app) as client:
        reg = client.post(
            "/oauth/register",
            json={"client_name": "RFC8707", "redirect_uris": [_REDIRECT_URI]},
        )
        client_id = reg.json()["client_id"]
        verifier = secrets.token_urlsafe(48)
        challenge = compute_s256_challenge(verifier)

        # Mismatched `resource` in /oauth/authorize redirects with invalid_target.
        bad_auth = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s1",
                "resource": "https://other-server.example.com/mcp",
            },
            follow_redirects=False,
        )
        assert bad_auth.status_code == 302
        qs = parse_qs(urlparse(bad_auth.headers["location"]).query)
        assert qs["error"] == ["invalid_target"]

        # Mismatched `resource` in /oauth/token returns 400 invalid_target.
        client_id2, verifier2, code2 = _register_and_authorize(client, password)
        bad_tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id2,
                "redirect_uri": _REDIRECT_URI,
                "code": code2,
                "code_verifier": verifier2,
                "resource": "https://evil.example.com/mcp",
            },
        )
        assert bad_tok.status_code == 400
        assert bad_tok.json()["error"] == "invalid_target"

        # Validly signed JWT with wrong `aud` claim is rejected by verify_access_token and /mcp.
        def _b64u(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        now = int(time.time())
        header = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        payload = _b64u(
            json.dumps(
                {
                    "iss": _PUBLIC_ORIGIN,
                    "sub": "local-owner",
                    "aud": "https://wrong-audience.example.com/mcp",
                    "client_id": client_id2,
                    "scope": "mcp:tools",
                    "jti": secrets.token_urlsafe(12),
                    "iat": now,
                    "exp": now + 3600,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = hmac.new(
            bytes.fromhex(runtime.oauth._state["signing_secret"]),
            signing_input,
            hashlib.sha256,
        ).digest()
        wrong_aud_jwt = f"{header}.{payload}.{_b64u(sig)}"

        assert runtime.oauth.verify_access_token(wrong_aud_jwt) is None
        mcp_resp = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {wrong_aud_jwt}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert mcp_resp.status_code == 401


def test_refresh_token_requires_client_id_and_preserves_token_on_mismatch(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    password = runtime.oauth.get_authorization_password()

    with TestClient(app) as client:
        client_id, verifier, code = _register_and_authorize(client, password)
        tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT_URI,
                "code": code,
                "code_verifier": verifier,
            },
        )
        assert tok.status_code == 200
        refresh_token = tok.json()["refresh_token"]

        # Omitting client_id must be rejected.
        missing = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        )
        assert missing.status_code == 400
        assert missing.json()["error"] == "invalid_request"

        # Wrong client_id must be rejected WITHOUT destroying the owner's refresh token.
        wrong_client = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": "mcp_wrong_client",
                "refresh_token": refresh_token,
            },
        )
        assert wrong_client.status_code == 400
        assert wrong_client.json()["error"] == "invalid_grant"

        # Legitimate owner can still refresh with the original token.
        good_refresh = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
            },
        )
        assert good_refresh.status_code == 200
        assert "access_token" in good_refresh.json()


def test_revoke_all_sessions_and_options_preflight(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    password = runtime.oauth.get_authorization_password()

    with TestClient(app) as client:
        # Unauthenticated OPTIONS preflight must not be rejected with 401 by BearerAuthMiddleware.
        opt = client.options("/mcp")
        assert opt.status_code != 401

        client_id, verifier, code = _register_and_authorize(client, password)
        tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": _REDIRECT_URI,
                "code": code,
                "code_verifier": verifier,
            },
        ).json()
        access_token = tok["access_token"]
        refresh_token = tok["refresh_token"]

        # rotate_authorization_password(revoke_sessions=True) invalidates access & refresh tokens.
        runtime.oauth.rotate_authorization_password("BrandNewPass123", revoke_sessions=True)
        assert runtime.oauth.verify_access_token(access_token) is None
        blocked = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert blocked.status_code == 401
        ref_blocked = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
            },
        )
        assert ref_blocked.status_code == 400


def test_gemini_web_dcr_six_redirect_uris_client_secret_and_relay_redirect(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, runtime = build_app(cfg, enforce_non_admin=False)
    password = runtime.oauth.get_authorization_password()

    google_redirects = [
        "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-demo",
        "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-demo",
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-demo",
        "https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-demo",
        "https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp-demo",
        "https://oauth-redirect.googleusercontent.com/a/user_bound_custom-mcp-demo",
    ]

    with TestClient(app) as client:
        # Discovery aliases work and advertise confidential + public auth methods.
        asm = client.get("/.well-known/oauth-authorization-server/mcp")
        assert asm.status_code == 200
        assert "client_secret_post" in asm.json()["token_endpoint_auth_methods_supported"]
        assert "client_secret_basic" in asm.json()["token_endpoint_auth_methods_supported"]
        assert client.get("/.well-known/openid-configuration").status_code == 200

        # Gemini Web sends 6 redirect URIs and requests client_secret_post.
        reg = client.post(
            "/oauth/register",
            json={
                "client_name": "Google",
                "redirect_uris": google_redirects,
                "token_endpoint_auth_method": "client_secret_post",
            },
        )
        assert reg.status_code == 201
        reg_json = reg.json()
        client_id = reg_json["client_id"]
        client_secret = reg_json["client_secret"]
        assert reg_json["token_endpoint_auth_method"] == "client_secret_post"
        assert reg_json["client_secret_expires_at"] == 0
        # Secret must be hashed at rest, never stored in plaintext in oauth_state.json.
        assert client_secret not in runtime.oauth.state_file.read_text(encoding="utf-8")

        verifier = secrets.token_urlsafe(48)
        challenge = compute_s256_challenge(verifier)
        chosen_redirect = google_redirects[2]

        consent = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": chosen_redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "gstate-1",
            },
        )
        assert consent.status_code == 200
        req_id = _extract_hidden_field(consent.text, "request_id")
        csrf = _extract_hidden_field(consent.text, "csrf_token")

        approved = client.post(
            "/oauth/authorize",
            data={
                "request_id": req_id,
                "csrf_token": csrf,
                "decision": "approve",
                "password": password,
            },
            follow_redirects=False,
        )
        # Google relay redirect uses meta-refresh HTML 200 to survive cross-origin second hop.
        assert approved.status_code == 200
        assert "http-equiv=\"refresh\"" in approved.text
        m_url = re.search(r'url=([^"]+)"', approved.text)
        assert m_url is not None
        import html as _html

        target_url = _html.unescape(m_url.group(1))
        qs = parse_qs(urlparse(target_url).query)
        assert qs["state"] == ["gstate-1"]
        code = qs["code"][0]

        # Wrong client_secret is rejected with 401 invalid_client.
        bad_sec = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": "wrong-secret",
                "redirect_uri": chosen_redirect,
                "code": code,
                "code_verifier": verifier,
            },
        )
        assert bad_sec.status_code == 401
        assert bad_sec.json()["error"] == "invalid_client"

        # Valid Basic Auth header also works for token exchange.
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode("ascii")
        ok_tok = client.post(
            "/oauth/token",
            headers={"Authorization": f"Basic {basic}"},
            data={
                "grant_type": "authorization_code",
                "redirect_uri": chosen_redirect,
                "code": code,
                "code_verifier": verifier,
            },
        )
        assert ok_tok.status_code == 200
        assert "access_token" in ok_tok.json()
