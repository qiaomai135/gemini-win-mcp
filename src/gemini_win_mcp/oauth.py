"""OAuth 2.1 (PKCE S256), RFC 9728/8414/8707 metadata, DCR, and local password consent flow."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import html
import json
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus, urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from gemini_win_mcp.audit import AuditLogger
from gemini_win_mcp.config import AppConfig

_PBKDF2_ITERATIONS = 200_000
_AUTH_REQUEST_TTL_SECONDS = 300
_AUTH_CODE_TTL_SECONDS = 120
_MAX_FAILED_PASSWORDS = 5
_LOCKOUT_SECONDS = 60

_DEFAULT_MAX_REGISTERED_CLIENTS = 50
_MAX_REDIRECT_URIS_PER_CLIENT = 20
_MAX_REDIRECT_URI_LENGTH = 512
_ALLOWED_TOKEN_AUTH_METHODS = frozenset({"none", "client_secret_post", "client_secret_basic"})
_GOOGLE_OAUTH_RELAY_HOSTS = frozenset(
    {
        "oauth-redirect.googleusercontent.com",
        "oauth-redirect-sandbox.googleusercontent.com",
        "oauth-redirect-test.googleusercontent.com",
    }
)
_DEFAULT_DCR_RATE_LIMIT_MAX = 10
_DEFAULT_DCR_RATE_LIMIT_WINDOW_SECONDS = 60.0
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def compute_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 PKCE code challenge."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url_encode(digest)


def _hash_password(password: str, salt_hex: str) -> str:
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        _PBKDF2_ITERATIONS,
    )
    return derived.hex()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_valid_redirect_uri(uri: str) -> bool:
    if len(uri) > _MAX_REDIRECT_URI_LENGTH:
        return False
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(raw: bytes) -> bytes:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DataBlob(len(raw), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "gemini-win-mcp-auth-password",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError(ctypes.get_last_error(), "Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(blob: bytes) -> bytes:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = _DataBlob(len(blob), buf)
    out_blob = _DataBlob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError(ctypes.get_last_error(), "Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _protect_password_for_storage(password: str) -> str:
    raw = password.encode("utf-8")
    if os.name == "nt":
        encrypted = _dpapi_protect(raw)
        return "dpapi:" + base64.b64encode(encrypted).decode("ascii")
    return "b64:" + base64.b64encode(raw).decode("ascii")


def _unprotect_password_from_storage(stored: str) -> str:
    if stored.startswith("dpapi:"):
        if os.name != "nt":
            raise RuntimeError("DPAPI-protected password can only be decrypted on Windows.")
        blob = base64.b64decode(stored[6:])
        return _dpapi_unprotect(blob).decode("utf-8")
    if stored.startswith("b64:"):
        return base64.b64decode(stored[4:]).decode("utf-8")
    return stored


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".oauth_state_",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


@dataclass(frozen=True)
class _PendingAuthRequest:
    request_id: str
    csrf_token: str
    client_id: str
    client_name: str
    redirect_uri: str
    code_challenge: str
    scope: str
    state: str
    resource: str
    expires_at: float


@dataclass(frozen=True)
class _AuthCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    resource: str
    expires_at: float


class OAuthManager:
    """Self-contained OAuth 2.1 (PKCE S256) server tailored for Web MCP connectors."""

    def __init__(
        self,
        *,
        public_url: str,
        mcp_path: str,
        state_dir: Path,
        allowed_roots: list[Path],
        audit: AuditLogger,
        access_token_ttl_hours: int = 24,
        refresh_token_ttl_days: int = 30,
        max_registered_clients: int = _DEFAULT_MAX_REGISTERED_CLIENTS,
        dcr_rate_limit_max: int = _DEFAULT_DCR_RATE_LIMIT_MAX,
        dcr_rate_limit_window_seconds: float = _DEFAULT_DCR_RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self.mcp_path = mcp_path if mcp_path.startswith("/") else f"/{mcp_path}"
        self.state_dir = state_dir
        self.state_file = state_dir / "oauth_state.json"
        self.allowed_roots = allowed_roots
        self.audit = audit
        self.access_token_ttl = access_token_ttl_hours * 3600
        self.refresh_token_ttl = refresh_token_ttl_days * 86400
        self.max_registered_clients = max_registered_clients
        self.dcr_rate_limit_max = dcr_rate_limit_max
        self.dcr_rate_limit_window_seconds = dcr_rate_limit_window_seconds

        self._lock = threading.Lock()
        self._pending_requests: dict[str, _PendingAuthRequest] = {}
        self._auth_codes: dict[str, _AuthCodeRecord] = {}
        self._dcr_timestamps: list[float] = []
        self._failed_attempts: int = 0
        self._lockout_until: float = 0.0

        self._state = self._load_or_init_state()

    @classmethod
    def from_config(cls, config: AppConfig, audit: AuditLogger) -> OAuthManager:
        public_url = config.server.public_url or f"http://{config.server.host}:{config.server.port}"
        return cls(
            public_url=public_url,
            mcp_path=config.server.mcp_path,
            state_dir=config.resolved_state_dir(),
            allowed_roots=config.resolved_allowed_roots(),
            audit=audit,
            access_token_ttl_hours=config.oauth.access_token_ttl_hours,
            refresh_token_ttl_days=config.oauth.refresh_token_ttl_days,
        )

    @property
    def resource_url(self) -> str:
        return f"{self.public_url}{self.mcp_path}"

    def _is_allowed_resource(self, resource: str) -> bool:
        cleaned = resource.strip().rstrip("/")
        if not cleaned:
            return True
        return cleaned in {self.resource_url.rstrip("/"), self.public_url.rstrip("/")}

    def _load_or_init_state(self) -> dict[str, Any]:
        if self.state_file.is_file():
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            data.setdefault("clients", {})
            data.setdefault("refresh_tokens", {})
            data.setdefault("revoked_jtis", {})
            # Migrate legacy plaintext password storage to protected format automatically.
            if "authorization_password" in data and "authorization_password_protected" not in data:
                legacy_pwd = str(data.pop("authorization_password"))
                data["authorization_password_protected"] = _protect_password_for_storage(legacy_pwd)
                _atomic_write_json(self.state_file, data)
            return data

        password = secrets.token_urlsafe(18)
        salt = secrets.token_hex(16)
        state: dict[str, Any] = {
            "version": 2,
            "signing_secret": secrets.token_hex(32),
            "password_salt": salt,
            "password_hash": _hash_password(password, salt),
            "authorization_password_protected": _protect_password_for_storage(password),
            "clients": {},
            "refresh_tokens": {},
            "revoked_jtis": {},
        }
        _atomic_write_json(self.state_file, state)
        return state

    def _save_state_locked(self) -> None:
        _atomic_write_json(self.state_file, self._state)

    def get_authorization_password(self) -> str:
        """Return the current local authorization password for display in local CLI."""
        with self._lock:
            protected = self._state.get("authorization_password_protected")
            if isinstance(protected, str) and protected:
                return _unprotect_password_from_storage(protected)
            legacy = self._state.get("authorization_password")
            if isinstance(legacy, str) and legacy:
                return legacy
            raise RuntimeError("Authorization password is not available in OAuth state.")

    def revoke_all_sessions(self) -> dict[str, int]:
        """Invalidate all issued access tokens, refresh tokens, and pending auth codes."""
        with self._lock:
            refresh_count = len(self._state.get("refresh_tokens", {}))
            code_count = len(self._auth_codes)
            self._state["signing_secret"] = secrets.token_hex(32)
            self._state["refresh_tokens"] = {}
            self._state["revoked_jtis"] = {}
            self._pending_requests.clear()
            self._auth_codes.clear()
            self._save_state_locked()

        self.audit.record(
            "oauth_revoke_all",
            "ok",
            details={
                "refresh_tokens_revoked": refresh_count,
                "auth_codes_revoked": code_count,
            },
        )
        return {
            "refresh_tokens_revoked": refresh_count,
            "auth_codes_revoked": code_count,
        }

    def rotate_authorization_password(
        self,
        new_password: str | None = None,
        *,
        revoke_sessions: bool = True,
    ) -> str:
        """Rotate the local authorization password and (by default) revoke active sessions."""
        pwd = new_password.strip() if new_password else secrets.token_urlsafe(18)
        if len(pwd) < 8:
            raise ValueError("Authorization password must be at least 8 characters.")
        salt = secrets.token_hex(16)
        with self._lock:
            self._state["password_salt"] = salt
            self._state["password_hash"] = _hash_password(pwd, salt)
            self._state["authorization_password_protected"] = _protect_password_for_storage(pwd)
            self._state.pop("authorization_password", None)
            if revoke_sessions:
                self._state["signing_secret"] = secrets.token_hex(32)
                self._state["refresh_tokens"] = {}
                self._state["revoked_jtis"] = {}
                self._pending_requests.clear()
                self._auth_codes.clear()
            self._save_state_locked()

        self.audit.record(
            "oauth_reset_password",
            "ok",
            details={"revoke_sessions": revoke_sessions},
        )
        return pwd

    def verify_password(self, candidate: str) -> bool:
        with self._lock:
            salt = str(self._state["password_salt"])
            expected = str(self._state["password_hash"])
        actual = _hash_password(candidate, salt)
        return hmac.compare_digest(actual, expected)

    def _issue_access_token_locked(
        self,
        *,
        client_id: str,
        scope: str,
        now: int,
    ) -> tuple[str, int]:
        jti = secrets.token_urlsafe(18)
        exp = now + self.access_token_ttl
        header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
        payload = _b64url_encode(
            json.dumps(
                {
                    "iss": self.public_url,
                    "sub": "local-owner",
                    "aud": self.resource_url,
                    "client_id": client_id,
                    "scope": scope,
                    "jti": jti,
                    "iat": now,
                    "exp": exp,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = hmac.new(
            bytes.fromhex(self._state["signing_secret"]),
            signing_input,
            hashlib.sha256,
        ).digest()
        return f"{header}.{payload}.{_b64url_encode(sig)}", self.access_token_ttl

    def verify_access_token(self, token: str) -> dict[str, Any] | None:
        """Verify signature, issuer, audience (RFC 8707), expiration, and revocation."""
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        with self._lock:
            secret_bytes = bytes.fromhex(self._state["signing_secret"])
            revoked = dict(self._state.get("revoked_jtis", {}))

        expected_sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            return None

        if header.get("alg") != "HS256":
            return None
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None

        now = int(time.time())
        if payload.get("iss") != self.public_url:
            return None
        if payload.get("aud") != self.resource_url:
            return None
        if not isinstance(payload.get("exp"), int) or payload["exp"] <= now:
            return None
        jti = payload.get("jti")
        if not isinstance(jti, str) or jti in revoked:
            return None
        return payload

    def _purge_expired_locked(self, now_mono: float, now_epoch: int) -> None:
        for rid in [k for k, v in self._pending_requests.items() if now_mono > v.expires_at]:
            del self._pending_requests[rid]
        for code in [k for k, v in self._auth_codes.items() if now_mono > v.expires_at]:
            del self._auth_codes[code]
        refresh_map = self._state.get("refresh_tokens", {})
        for thash in [k for k, v in refresh_map.items() if v.get("exp", 0) <= now_epoch]:
            del refresh_map[thash]
        revoked_map = self._state.get("revoked_jtis", {})
        for jti in [k for k, exp in revoked_map.items() if exp <= now_epoch]:
            del revoked_map[jti]

    # --- HTTP Endpoints ---

    async def protected_resource_metadata(self, _request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": self.resource_url,
                "authorization_servers": [self.public_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def authorization_server_metadata(self, _request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": self.public_url,
                "authorization_endpoint": f"{self.public_url}/oauth/authorize",
                "token_endpoint": f"{self.public_url}/oauth/token",
                "registration_endpoint": f"{self.public_url}/oauth/register",
                "revocation_endpoint": f"{self.public_url}/oauth/revoke",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                    "none",
                ],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    async def register_client(self, request: Request) -> JSONResponse:
        now_mono = time.monotonic()
        with self._lock:
            cutoff = now_mono - self.dcr_rate_limit_window_seconds
            self._dcr_timestamps = [ts for ts in self._dcr_timestamps if ts >= cutoff]
            if len(self._dcr_timestamps) >= self.dcr_rate_limit_max:
                self.audit.record(
                    "oauth_register",
                    "rejected",
                    details={"reason": "rate_limit_exceeded"},
                )
                return JSONResponse(
                    {
                        "error": "too_many_requests",
                        "error_description": "Dynamic client registration rate limit exceeded.",
                    },
                    status_code=429,
                )
            if len(self._state["clients"]) >= self.max_registered_clients:
                self.audit.record(
                    "oauth_register",
                    "rejected",
                    details={"reason": "max_registered_clients_reached"},
                )
                return JSONResponse(
                    {
                        "error": "too_many_clients",
                        "error_description": "Maximum registered client limit reached.",
                    },
                    status_code=429,
                )

        try:
            body = await request.json()
        except (ValueError, json.JSONDecodeError):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        redirect_uris = body.get("redirect_uris")
        if (
            not isinstance(redirect_uris, list)
            or not redirect_uris
            or len(redirect_uris) > _MAX_REDIRECT_URIS_PER_CLIENT
            or not all(isinstance(u, str) and _is_valid_redirect_uri(u) for u in redirect_uris)
        ):
            self.audit.record(
                "oauth_register",
                "rejected",
                details={
                    "reason": "invalid_redirect_uri",
                    "redirect_uri_count": len(redirect_uris) if isinstance(redirect_uris, list) else 0,
                },
            )
            return JSONResponse(
                {
                    "error": "invalid_redirect_uri",
                    "error_description": (
                        f"redirect_uris must contain 1..{_MAX_REDIRECT_URIS_PER_CLIENT} "
                        "valid HTTPS or localhost URIs."
                    ),
                },
                status_code=400,
            )

        raw_auth_method = body.get("token_endpoint_auth_method")
        auth_method = str(raw_auth_method).strip() if raw_auth_method else "none"
        if auth_method not in _ALLOWED_TOKEN_AUTH_METHODS:
            self.audit.record(
                "oauth_register",
                "rejected",
                details={"reason": "unsupported_auth_method", "auth_method": auth_method},
            )
            return JSONResponse(
                {
                    "error": "invalid_client_metadata",
                    "error_description": (
                        "Unsupported token_endpoint_auth_method; expected one of "
                        "none, client_secret_post, client_secret_basic."
                    ),
                },
                status_code=400,
            )

        client_name = str(body.get("client_name") or "MCP Web Client")[:120]
        client_id = f"mcp_{secrets.token_urlsafe(18)}"
        now_epoch = int(time.time())
        stored_record: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_id_issued_at": now_epoch,
        }
        response_record = dict(stored_record)
        if auth_method != "none":
            client_secret = secrets.token_urlsafe(24)
            stored_record["client_secret_hash"] = _hash_token(client_secret)
            stored_record["client_secret_expires_at"] = 0
            response_record["client_secret"] = client_secret
            response_record["client_secret_expires_at"] = 0

        with self._lock:
            cutoff = now_mono - self.dcr_rate_limit_window_seconds
            self._dcr_timestamps = [ts for ts in self._dcr_timestamps if ts >= cutoff]
            if len(self._dcr_timestamps) >= self.dcr_rate_limit_max:
                return JSONResponse({"error": "too_many_requests"}, status_code=429)
            if len(self._state["clients"]) >= self.max_registered_clients:
                return JSONResponse({"error": "too_many_clients"}, status_code=429)
            self._dcr_timestamps.append(now_mono)
            self._state["clients"][client_id] = stored_record
            self._save_state_locked()

        self.audit.record(
            "oauth_register",
            "ok",
            target=client_id,
            details={
                "client_name": client_name,
                "auth_method": auth_method,
                "redirect_uris": redirect_uris,
            },
        )
        return JSONResponse(response_record, status_code=201)

    def _render_consent_html(
        self,
        pending: _PendingAuthRequest,
        *,
        error_message: str = "",
    ) -> str:
        roots_html = "".join(
            f"<li><code>{html.escape(str(root))}</code></li>" for root in self.allowed_roots
        ) or "<li><em>No workspace roots configured</em></li>"
        err_block = (
            f'<p class="error" role="alert">{html.escape(error_message)}</p>'
            if error_message
            else ""
        )
        req_id_esc = html.escape(pending.request_id)
        csrf_esc = html.escape(pending.csrf_token)
        client_esc = html.escape(pending.client_name)
        redirect_esc = html.escape(pending.redirect_uri)
        scope_esc = html.escape(pending.scope or "mcp:tools")

        # Approve and Deny MUST use independent <form> elements so pressing Enter
        # inside the password input submits Approve rather than accidentally denying.
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize gemini-win-mcp</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #f6f8fa; color: #1f2328; margin: 0; padding: 2rem; }}
    .card {{ max-width: 520px; margin: 2rem auto; background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 1.5rem 2rem; box-shadow: 0 4px 14px rgba(0,0,0,0.06); }}
    h1 {{ font-size: 1.3rem; margin-top: 0; }}
    .meta {{ background: #f6f8fa; padding: 0.75rem 1rem; border-radius: 6px; font-size: 0.9rem; margin: 1rem 0; word-break: break-all; }}
    ul {{ padding-left: 1.25rem; margin: 0.5rem 0 1rem; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 0.6rem 0.75rem; font-size: 1rem; border: 1px solid #d0d7de; border-radius: 6px; margin: 0.5rem 0 1rem; }}
    .btn-approve {{ width: 100%; padding: 0.65rem; font-size: 1rem; font-weight: 600; background: #1f883d; color: #fff; border: none; border-radius: 6px; cursor: pointer; }}
    .btn-deny {{ width: 100%; margin-top: 0.75rem; padding: 0.55rem; font-size: 0.95rem; background: #fff; color: #cf222e; border: 1px solid #cf222e; border-radius: 6px; cursor: pointer; }}
    .error {{ color: #cf222e; background: #ffebe9; border: 1px solid #ff8182; padding: 0.6rem 0.8rem; border-radius: 6px; font-size: 0.9rem; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Local Windows Workspace Access</h1>
    <div class="meta">
      <div><strong>Client:</strong> {client_esc}</div>
      <div><strong>Scope:</strong> <code>{scope_esc}</code></div>
      <div><strong>Redirect:</strong> <code>{redirect_esc}</code></div>
    </div>
    <div><strong>Allowed Roots (Default-Deny):</strong></div>
    <ul>{roots_html}</ul>
    {err_block}
    <form id="approve-form" method="post" action="/oauth/authorize">
      <input type="hidden" name="request_id" value="{req_id_esc}" />
      <input type="hidden" name="csrf_token" value="{csrf_esc}" />
      <input type="hidden" name="decision" value="approve" />
      <label for="auth-password"><strong>Local Authorization Password</strong></label>
      <input id="auth-password" name="password" type="password" autocomplete="current-password" required autofocus />
      <button type="submit" class="btn-approve">Approve Access</button>
    </form>
    <form id="deny-form" method="post" action="/oauth/authorize">
      <input type="hidden" name="request_id" value="{req_id_esc}" />
      <input type="hidden" name="csrf_token" value="{csrf_esc}" />
      <input type="hidden" name="decision" value="deny" />
      <button type="submit" class="btn-deny">Deny</button>
    </form>
  </div>
</body>
</html>"""

    async def authorize_get(self, request: Request) -> Response:
        params = request.query_params
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        state = params.get("state", "")
        scope = params.get("scope", "mcp:tools")
        resource = params.get("resource", "")

        with self._lock:
            client = self._state["clients"].get(client_id)

        if not client or redirect_uri not in client.get("redirect_uris", []):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Unknown client_id or redirect_uri."},
                status_code=400,
            )

        if response_type != "code":
            return self._error_redirect(redirect_uri, "unsupported_response_type", state)

        client_auth_method = str(client.get("token_endpoint_auth_method") or "none")
        require_pkce = client_auth_method == "none"
        if (code_challenge or require_pkce) and (
            code_challenge_method != "S256" or len(code_challenge) < 43
        ):
            self.audit.record(
                "oauth_authorize",
                "rejected",
                target=client_id,
                details={"reason": "pkce_required_or_invalid"},
            )
            return self._error_redirect(
                redirect_uri, "invalid_request", state, "PKCE S256 code_challenge is required."
            )
        if not self._is_allowed_resource(resource):
            self.audit.record(
                "oauth_authorize",
                "rejected",
                target=client_id,
                details={"reason": "invalid_resource", "resource": resource},
            )
            return self._error_redirect(
                redirect_uri, "invalid_target", state, "Requested resource does not match this server."
            )

        now_mono = time.monotonic()
        pending = _PendingAuthRequest(
            request_id=secrets.token_urlsafe(24),
            csrf_token=secrets.token_urlsafe(24),
            client_id=client_id,
            client_name=str(client.get("client_name") or client_id),
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=scope,
            state=state,
            resource=self.resource_url,
            expires_at=now_mono + _AUTH_REQUEST_TTL_SECONDS,
        )
        with self._lock:
            self._purge_expired_locked(now_mono, int(time.time()))
            self._pending_requests[pending.request_id] = pending

        return HTMLResponse(
            self._render_consent_html(pending),
            headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
        )

    async def authorize_post(self, request: Request) -> Response:
        form = await request.form()
        request_id = str(form.get("request_id") or "")
        csrf_token = str(form.get("csrf_token") or "")
        decision = str(form.get("decision") or "").strip().lower()
        password = str(form.get("password") or "")

        now_mono = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now_mono, int(time.time()))
            pending = self._pending_requests.get(request_id)

        if pending is None or not hmac.compare_digest(pending.csrf_token, csrf_token):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Authorization session expired or invalid."},
                status_code=400,
            )

        if decision == "deny":
            with self._lock:
                self._pending_requests.pop(request_id, None)
            self.audit.record(
                "oauth_authorize",
                "rejected",
                target=pending.client_id,
                details={"reason": "user_denied"},
            )
            return self._error_redirect(pending.redirect_uri, "access_denied", pending.state)

        if decision != "approve":
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        with self._lock:
            if now_mono < self._lockout_until:
                wait_sec = int(self._lockout_until - now_mono) + 1
                return HTMLResponse(
                    self._render_consent_html(
                        pending,
                        error_message=f"Too many failed attempts. Try again in {wait_sec}s.",
                    ),
                    status_code=429,
                    headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
                )

        if not self.verify_password(password):
            with self._lock:
                self._failed_attempts += 1
                if self._failed_attempts >= _MAX_FAILED_PASSWORDS:
                    self._lockout_until = now_mono + _LOCKOUT_SECONDS
                    self._failed_attempts = 0
            self.audit.record(
                "oauth_authorize",
                "rejected",
                target=pending.client_id,
                details={"reason": "invalid_password"},
            )
            return HTMLResponse(
                self._render_consent_html(pending, error_message="Invalid authorization password."),
                status_code=401,
                headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
            )

        code = secrets.token_urlsafe(32)
        code_record = _AuthCodeRecord(
            code=code,
            client_id=pending.client_id,
            redirect_uri=pending.redirect_uri,
            code_challenge=pending.code_challenge,
            scope=pending.scope,
            resource=pending.resource,
            expires_at=now_mono + _AUTH_CODE_TTL_SECONDS,
        )
        with self._lock:
            self._pending_requests.pop(request_id, None)
            self._failed_attempts = 0
            self._auth_codes[code] = code_record

        self.audit.record(
            "oauth_authorize",
            "ok",
            target=pending.client_id,
            details={"scope": pending.scope},
        )
        query: dict[str, str] = {"code": code}
        if pending.state:
            query["state"] = pending.state
        separator = "&" if "?" in pending.redirect_uri else "?"
        return self._redirect_to_client(f"{pending.redirect_uri}{separator}{urlencode(query)}")

    async def token_endpoint(self, request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "").lower()
        if "application/json" in content_type:
            try:
                parsed_body = await request.json()
                form_data: dict[str, Any] = parsed_body if isinstance(parsed_body, dict) else {}
            except (ValueError, json.JSONDecodeError):
                return JSONResponse({"error": "invalid_request"}, status_code=400)
        else:
            raw_form = await request.form()
            form_data = {str(k): str(v) for k, v in raw_form.items()}

        grant_type = str(form_data.get("grant_type") or "")
        client_id = str(form_data.get("client_id") or "")
        client_secret = str(form_data.get("client_secret") or "")

        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                raw_cid, raw_csec = decoded.split(":", 1)
                client_id = unquote_plus(raw_cid)
                client_secret = unquote_plus(raw_csec)
            except (ValueError, UnicodeDecodeError):
                return JSONResponse({"error": "invalid_client"}, status_code=401)

        if client_id:
            with self._lock:
                client = self._state["clients"].get(client_id)
            if client is not None and client.get("token_endpoint_auth_method", "none") != "none":
                expected_hash = str(client.get("client_secret_hash") or "")
                if not expected_hash or not client_secret or not hmac.compare_digest(
                    _hash_token(client_secret), expected_hash
                ):
                    self.audit.record(
                        "oauth_token",
                        "rejected",
                        target=client_id,
                        details={"reason": "invalid_client_secret"},
                    )
                    return JSONResponse({"error": "invalid_client"}, status_code=401)

        now_mono = time.monotonic()
        now_epoch = int(time.time())

        if grant_type == "authorization_code":
            code = str(form_data.get("code") or "")
            redirect_uri = str(form_data.get("redirect_uri") or "")
            code_verifier = str(form_data.get("code_verifier") or "")
            resource = str(form_data.get("resource") or "")

            if not self._is_allowed_resource(resource):
                self.audit.record(
                    "oauth_token",
                    "rejected",
                    target=client_id,
                    details={"reason": "invalid_resource"},
                )
                return JSONResponse({"error": "invalid_target"}, status_code=400)

            with self._lock:
                self._purge_expired_locked(now_mono, now_epoch)
                record = self._auth_codes.pop(code, None)

            if record is None or now_mono > record.expires_at:
                self.audit.record(
                    "oauth_token", "rejected", target=client_id, details={"reason": "invalid_code"}
                )
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            if record.client_id != client_id or record.redirect_uri != redirect_uri:
                self.audit.record(
                    "oauth_token", "rejected", target=client_id, details={"reason": "client_mismatch"}
                )
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            if record.code_challenge and (
                not code_verifier
                or not hmac.compare_digest(
                    compute_s256_challenge(code_verifier), record.code_challenge
                )
            ):
                self.audit.record(
                    "oauth_token",
                    "rejected",
                    target=client_id,
                    details={"reason": "pkce_mismatch"},
                )
                return JSONResponse({"error": "invalid_grant"}, status_code=400)

            refresh_token = secrets.token_urlsafe(36)
            refresh_hash = _hash_token(refresh_token)
            with self._lock:
                access_token, expires_in = self._issue_access_token_locked(
                    client_id=record.client_id,
                    scope=record.scope,
                    now=now_epoch,
                )
                self._state["refresh_tokens"][refresh_hash] = {
                    "client_id": record.client_id,
                    "scope": record.scope,
                    "resource": self.resource_url,
                    "exp": now_epoch + self.refresh_token_ttl,
                }
                self._save_state_locked()

            self.audit.record(
                "oauth_token",
                "ok",
                target=record.client_id,
                details={"grant_type": "authorization_code", "expires_in": expires_in},
            )
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": expires_in,
                    "refresh_token": refresh_token,
                    "scope": record.scope,
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        if grant_type == "refresh_token":
            provided_refresh = str(form_data.get("refresh_token") or "")
            if not client_id:
                self.audit.record(
                    "oauth_token",
                    "rejected",
                    details={"reason": "missing_client_id"},
                )
                return JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": "client_id is required for refresh_token grant.",
                    },
                    status_code=400,
                )

            old_hash = _hash_token(provided_refresh)
            with self._lock:
                self._purge_expired_locked(now_mono, now_epoch)
                rt_record = self._state["refresh_tokens"].get(old_hash)
                if rt_record is None or rt_record.get("exp", 0) <= now_epoch:
                    if rt_record is not None:
                        self._state["refresh_tokens"].pop(old_hash, None)
                        self._save_state_locked()
                    self.audit.record(
                        "oauth_token",
                        "rejected",
                        target=client_id,
                        details={"reason": "invalid_refresh_token"},
                    )
                    return JSONResponse({"error": "invalid_grant"}, status_code=400)

                if not hmac.compare_digest(str(rt_record["client_id"]), client_id):
                    # Reject mismatched client_id WITHOUT destroying the legitimate owner's token.
                    self.audit.record(
                        "oauth_token",
                        "rejected",
                        target=client_id,
                        details={"reason": "refresh_client_mismatch"},
                    )
                    return JSONResponse({"error": "invalid_grant"}, status_code=400)

                self._state["refresh_tokens"].pop(old_hash, None)
                new_refresh = secrets.token_urlsafe(36)
                new_hash = _hash_token(new_refresh)
                access_token, expires_in = self._issue_access_token_locked(
                    client_id=rt_record["client_id"],
                    scope=rt_record["scope"],
                    now=now_epoch,
                )
                self._state["refresh_tokens"][new_hash] = {
                    "client_id": rt_record["client_id"],
                    "scope": rt_record["scope"],
                    "resource": self.resource_url,
                    "exp": now_epoch + self.refresh_token_ttl,
                }
                self._save_state_locked()

            self.audit.record(
                "oauth_token",
                "ok",
                target=rt_record["client_id"],
                details={"grant_type": "refresh_token", "expires_in": expires_in},
            )
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": expires_in,
                    "refresh_token": new_refresh,
                    "scope": rt_record["scope"],
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def revoke_endpoint(self, request: Request) -> JSONResponse:
        form = await request.form()
        token = str(form.get("token") or "")
        if token:
            token_hash = _hash_token(token)
            payload = self.verify_access_token(token)
            with self._lock:
                changed = False
                if token_hash in self._state["refresh_tokens"]:
                    del self._state["refresh_tokens"][token_hash]
                    changed = True
                if payload and isinstance(payload.get("jti"), str):
                    self._state["revoked_jtis"][payload["jti"]] = int(payload["exp"])
                    changed = True
                if changed:
                    self._save_state_locked()
            self.audit.record("oauth_revoke", "ok")
        return JSONResponse({"revoked": True}, status_code=200)

    @staticmethod
    def _redirect_to_client(location: str) -> Response:
        parsed = urlparse(location)
        if parsed.scheme == "https" and parsed.hostname in _GOOGLE_OAUTH_RELAY_HOSTS:
            # Google's OAuth relay performs a second cross-origin redirect; meta-refresh
            # navigation avoids browser form-action blocking on that second hop.
            escaped = html.escape(location, quote=True)
            body = (
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                f"<meta http-equiv=\"refresh\" content=\"0;url={escaped}\">"
                "<title>Completing authorization</title></head>"
                "<body><p>Returning to client to finish authorization...</p>"
                f"<p><a href=\"{escaped}\">Click here if not redirected automatically</a></p>"
                "</body></html>"
            )
            return HTMLResponse(body, status_code=200, headers={"Cache-Control": "no-store"})
        return RedirectResponse(location, status_code=302, headers={"Cache-Control": "no-store"})

    @classmethod
    def _error_redirect(
        cls,
        redirect_uri: str,
        error: str,
        state: str,
        description: str = "",
    ) -> Response:
        params: dict[str, str] = {"error": error}
        if description:
            params["error_description"] = description
        if state:
            params["state"] = state
        separator = "&" if "?" in redirect_uri else "?"
        return cls._redirect_to_client(f"{redirect_uri}{separator}{urlencode(params)}")

    def routes(self) -> list[Route]:
        mcp_suffix = self.mcp_path.lstrip("/")
        return [
            Route(
                "/.well-known/oauth-protected-resource",
                self.protected_resource_metadata,
                methods=["GET"],
            ),
            Route(
                f"/.well-known/oauth-protected-resource/{mcp_suffix}",
                self.protected_resource_metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/oauth-authorization-server",
                self.authorization_server_metadata,
                methods=["GET"],
            ),
            Route(
                f"/.well-known/oauth-authorization-server/{mcp_suffix}",
                self.authorization_server_metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/openid-configuration",
                self.authorization_server_metadata,
                methods=["GET"],
            ),
            Route("/oauth/register", self.register_client, methods=["POST"]),
            Route("/oauth/authorize", self.authorize_get, methods=["GET"]),
            Route("/oauth/authorize", self.authorize_post, methods=["POST"]),
            Route("/oauth/token", self.token_endpoint, methods=["POST"]),
            Route("/oauth/revoke", self.revoke_endpoint, methods=["POST"]),
        ]


class BearerAuthMiddleware:
    """ASGI middleware enforcing OAuth Bearer tokens on the MCP endpoint."""

    def __init__(self, app: ASGIApp, *, oauth: OAuthManager, protected_prefix: str) -> None:
        self.app = app
        self.oauth = oauth
        self.protected_prefix = protected_prefix.rstrip("/") or "/mcp"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Allow CORS preflight OPTIONS requests through without Bearer auth.
        if scope.get("method", "").upper() == "OPTIONS":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_protected = path == self.protected_prefix or path.startswith(
            f"{self.protected_prefix}/"
        )
        if not is_protected:
            await self.app(scope, receive, send)
            return

        auth_header = ""
        for key, value in scope.get("headers", []):
            if key.lower() == b"authorization":
                auth_header = value.decode("latin-1")
                break

        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

        claims = self.oauth.verify_access_token(token) if token else None
        if claims is None:
            self.oauth.audit.record(
                "mcp_auth",
                "rejected",
                target=path,
                details={"reason": "unauthorized_or_invalid_bearer"},
            )
            metadata_url = f"{self.oauth.public_url}/.well-known/oauth-protected-resource"
            resp = JSONResponse(
                {
                    "error": "unauthorized",
                    "error_description": "Valid OAuth 2.1 Bearer token required.",
                },
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{metadata_url}"',
                },
            )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)
