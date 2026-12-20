"""In-memory decoy sessions that make honeypot endpoints stateful.

A successful fake login issues a token; later requests that present it see
different responses, so the decoy behaves like a real application. State lives
only in this process (a restart forgets it, which is fine for a honeypot),
tokens expire after a TTL, and the store is bounded so repeated logins cannot
exhaust memory.

Tokens are decoys: the JWT-shaped format looks like a real bearer token but the
signature is random, never a real MAC, and nothing outside this store accepts it.
"""

from __future__ import annotations

from base64 import urlsafe_b64encode
from dataclasses import dataclass
from hashlib import sha256
import json
import secrets
import threading
import time
from uuid import uuid4


@dataclass
class Session:
    """A single decoy session handed out after a fake login."""

    token: str
    username: str
    role: str
    created_at: float
    expires_at: float
    hits: int = 0


class SessionStore:
    """Thread-safe, bounded store of decoy sessions."""

    def __init__(self, ttl_seconds: int = 1800, max_sessions: int = 1000,
                 token_format: str = "opaque", issuer: str = "api") -> None:
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self.token_format = token_format
        self.issuer = issuer
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}

    def issue(self, username: str, role: str = "user") -> Session:
        """Create and return a fresh session for the given username and role."""
        now = time.time()
        with self._lock:
            self._purge(now)
            # Evict the oldest session when an attacker logs in endlessly.
            while len(self._sessions) >= self.max_sessions:
                self._sessions.pop(next(iter(self._sessions)))
            session = Session(
                token=self._make_token(username, role, now),
                username=username,
                role=role,
                created_at=now,
                expires_at=now + self.ttl_seconds,
            )
            self._sessions[session.token] = session
            return session

    def validate(self, token: str | None) -> Session | None:
        """Return the matching session, or None when missing or expired."""
        if not token:
            return None
        now = time.time()
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if session.expires_at <= now:
                del self._sessions[token]
                return None
            session.hits += 1
            return session

    def purge_expired(self) -> int:
        """Drop expired sessions and return how many were removed."""
        with self._lock:
            return self._purge(time.time())

    def _make_token(self, username: str, role: str, now: float) -> str:
        if self.token_format != "jwt":
            return secrets.token_urlsafe(32)
        header = _b64({"alg": "HS256", "typ": "JWT"})
        claims = _b64({
            "iss": self.issuer,
            "sub": f"u_{sha256(username.encode()).hexdigest()[:12]}",
            "username": username,
            "role": role,
            "iat": int(now),
            "exp": int(now + self.ttl_seconds),
            "jti": uuid4().hex,
        })
        # Random decoy signature: looks like a JWT but is not a real MAC.
        return f"{header}.{claims}.{secrets.token_urlsafe(32)}"

    def _purge(self, now: float) -> int:
        expired = [token for token, session in self._sessions.items() if session.expires_at <= now]
        for token in expired:
            del self._sessions[token]
        return len(expired)


def _b64(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode()
    return urlsafe_b64encode(raw).rstrip(b"=").decode()
