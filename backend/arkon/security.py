"""Local transport boundary, revocable sessions and CSRF protection.

The service is loopback-only. An untrusted website cannot use the user's local
audit authority: Host, Origin, Fetch Metadata, session and CSRF are checked.
Credentials never appear in URLs or browser storage.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

COOKIE = "arkon_session"
MAX_BODY = 48 * 1024 * 1024
MAX_BACKUP_BODY = 180 * 1024 * 1024
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})


@dataclass
class Session:
    token: str
    csrf: str
    user: dict | None = None
    touched: float = field(default_factory=time.monotonic)
    created: float = field(default_factory=time.monotonic)


class Sessions:
    def __init__(self, idle_seconds=1800, lifetime_seconds=8 * 3600):
        self.idle_seconds = idle_seconds
        self.lifetime_seconds = lifetime_seconds
        self._sessions: dict[str, Session] = {}
        self._attempts: dict[str, list[float]] = {}
        self._lock = threading.RLock()
        self.on_end = None  # SEC-08: called with each session that ends (revoked, expired, lock); used to forget the person's in-memory high-privilege passwords

    def _ended(self, sessions):
        if self.on_end is None:
            return
        for session in sessions:
            try:
                self.on_end(session)
            except Exception:
                pass  # forgetting a secret must never turn into a login or logout failure

    def new(self, user=None):
        with self._lock:
            now = time.monotonic()
            alive = {k: v for k, v in self._sessions.items()
                     if now - v.touched < self.idle_seconds
                     and now - v.created < self.lifetime_seconds}
            ended = [v for k, v in self._sessions.items() if k not in alive]
            self._sessions = alive
            if len(self._sessions) >= 256:
                oldest = min(self._sessions, key=lambda k: self._sessions[k].touched)
                ended.append(self._sessions.pop(oldest))
            self._ended(ended)
            session = Session(secrets.token_urlsafe(32), secrets.token_urlsafe(32), user)
            self._sessions[session.token] = session
            return session

    def get(self, token, touch=False):
        with self._lock:
            session = self._sessions.get(token or "")
            now = time.monotonic()
            if not session:
                return None
            if now - session.touched >= self.idle_seconds or now - session.created >= self.lifetime_seconds:
                self._sessions.pop(session.token, None)
                self._ended([session])
                return None
            if touch:
                session.touched = now
            return session

    def revoke(self, token):
        with self._lock:
            session = self._sessions.pop(token or "", None)
            if session is not None:
                self._ended([session])

    def revoke_all(self):
        with self._lock:
            ended = list(self._sessions.values())
            self._sessions.clear()
            self._ended(ended)

    def check_attempt(self, username):
        """Fail closed after 6 failed logins in a 5 minute interval."""
        with self._lock:
            now = time.monotonic()
            key = str(username).casefold()[:128]
            attempts = [x for x in self._attempts.get(key, []) if now - x < 300]
            self._attempts[key] = attempts
            global_attempts = [x for x in self._attempts.get("__global__", []) if now - x < 300]
            self._attempts["__global__"] = global_attempts
            return len(attempts) < 6 and len(global_attempts) < 60

    def failed(self, username):
        with self._lock:
            now = time.monotonic()
            self._attempts.setdefault(str(username).casefold()[:128], []).append(now)
            self._attempts.setdefault("__global__", []).append(now)

    def succeeded(self, username):
        with self._lock:
            self._attempts.pop(str(username).casefold()[:128], None)


def attach_cookie(response, session):
    # HTTP on loopback is deliberate. SameSite and CSRF provide the web boundary.
    # Native installation binds to 127.0.0.1; this cookie is never a network login.
    response.set_cookie(COOKIE, session.token, httponly=True, samesite="strict",
                        secure=False, path="/", max_age=8 * 3600)


def same_origin(origin, host):
    try:
        parsed = urlsplit(origin)
        return (parsed.scheme == "http" and parsed.netloc.casefold() == host.casefold()
                and not parsed.username and not parsed.password
                and not parsed.path and not parsed.query and not parsed.fragment)
    except (ValueError, TypeError):
        return False


class LocalBoundary:
    """Pure ASGI middleware: avoid unbounded buffering and deny DNS rebinding."""
    def __init__(self, app, allow_test_host=False):
        self.app = app
        self.hosts = ALLOWED_HOSTS if allow_test_host else ALLOWED_HOSTS - {"testserver"}

    async def __call__(self, scope, receive, send):
        if scope["type"] not in {"http", "websocket"}:
            return await self.app(scope, receive, send)
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        host = headers.get("host", "")
        try:
            parsed = urlsplit("http://" + host)
            valid = parsed.hostname in self.hosts and parsed.username is None and parsed.password is None
            valid = valid and not parsed.path and not parsed.query and not parsed.fragment
            parsed.port  # raises for invalid port
        except ValueError:
            valid = False
        origin = headers.get("origin")
        cross_site = headers.get("sec-fetch-site") == "cross-site"
        if not valid or cross_site or (origin is not None and not same_origin(origin, host)):
            if scope["type"] == "websocket":
                return await send({"type": "websocket.close", "code": 1008})
            return await JSONResponse({"detail": "Faqat ishonchli lokal ulanish ruxsat etiladi.", "code": "origin_denied"}, 403)(scope, receive, send)
        if scope["type"] == "websocket":
            return await self.app(scope, receive, send)
        limit = MAX_BACKUP_BODY if scope.get("path") == "/api/restore" else MAX_BODY
        length = headers.get("content-length", "0")
        if not length.isdigit() or int(length) > limit:
            return await JSONResponse({"detail": "Fayl yoki so‘rov hajmi katta.", "code": "body_limit"}, 413)(scope, receive, send)
        received = 0
        async def bounded_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise ValueError("So‘rov hajmi chegaradan oshdi.")
            return message
        async def secured_send(message):
            if message["type"] == "http.response.start":
                extra = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"SAMEORIGIN"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"cache-control", b"no-store"),
                    (b"content-security-policy", b"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'")]
                message = {**message, "headers": list(message.get("headers", [])) + extra}
            await send(message)
        await self.app(scope, bounded_receive, secured_send)
