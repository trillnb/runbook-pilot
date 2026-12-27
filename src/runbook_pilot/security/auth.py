"""Optional Bearer / OAuth 2.1 ASGI authentication middleware for production HTTP /mcp."""

from __future__ import annotations

import hmac
import json
from collections.abc import Callable, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class TokenClaims:
    """Verified bearer token identity and granted scopes."""

    subject: str
    scopes: frozenset[str]


TokenVerifier = Callable[[str], TokenClaims | None]


class BearerAuthMiddleware:
    """Production ASGI Bearer/OAuth 2.1 guard for HTTP MCP endpoints.

    When neither ``static_token`` nor ``verifier`` is provided, auth stays disabled
    (zero-key local demo mode). When configured, uses constant-time ``hmac.compare_digest``,
    validates required scopes, emits RFC 6750 ``WWW-Authenticate`` headers on 401/403,
    and never logs or echoes raw bearer tokens.
    """

    def __init__(
        self,
        app: Any,
        *,
        static_token: str | None = None,
        verifier: TokenVerifier | None = None,
        default_scopes: Sequence[str] = ("mcp:read",),
        required_scopes: Sequence[str] = ("mcp:read",),
        realm: str = "runbookpilot-mcp",
        protected_paths: Sequence[str] = ("/mcp",),
    ) -> None:
        self.app = app
        self._static_token = static_token.strip() if static_token and static_token.strip() else None
        self._verifier = verifier
        self._default_scopes = frozenset(default_scopes)
        self._required_scopes = frozenset(required_scopes)
        self._realm = realm
        self._protected_paths = tuple(p.rstrip("/") or "/" for p in protected_paths)

    @property
    def enabled(self) -> bool:
        return self._static_token is not None or self._verifier is not None

    def _path_is_protected(self, path: str) -> bool:
        normalized = path.rstrip("/") or "/"
        for prefix in self._protected_paths:
            if prefix == "/":
                return True
            if normalized == prefix or normalized.startswith(f"{prefix}/"):
                return True
        return False

    def _authenticate(self, token: str) -> TokenClaims | None:
        if self._verifier is not None:
            return self._verifier(token)
        if self._static_token is not None and hmac.compare_digest(
            token.encode("utf-8"),
            self._static_token.encode("utf-8"),
        ):
            return TokenClaims(subject="static-bearer", scopes=self._default_scopes)
        return None

    @staticmethod
    async def _send_json_error(
        send: Any,
        *,
        status: int,
        error: str,
        message: str,
        www_authenticate: str,
    ) -> None:
        body = json.dumps({"error": error, "message": message}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", www_authenticate.encode("latin-1")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        if not self.enabled or scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        if not self._path_is_protected(str(scope.get("path", "/"))):
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", ()))
        auth_values = [
            val.decode("latin-1").strip()
            for key, val in headers
            if key.lower() == b"authorization"
        ]
        if len(auth_values) != 1:
            await self._send_json_error(
                send,
                status=401,
                error="invalid_token",
                message="Missing or duplicate Authorization Bearer header",
                www_authenticate=f'Bearer realm="{self._realm}"',
            )
            return

        parts = auth_values[0].split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            await self._send_json_error(
                send,
                status=401,
                error="invalid_token",
                message="Authorization header must use Bearer scheme",
                www_authenticate=f'Bearer realm="{self._realm}", error="invalid_request"',
            )
            return

        claims = self._authenticate(parts[1].strip())
        if claims is None:
            await self._send_json_error(
                send,
                status=401,
                error="invalid_token",
                message="Bearer token rejected",
                www_authenticate=f'Bearer realm="{self._realm}", error="invalid_token"',
            )
            return

        if not self._required_scopes.issubset(claims.scopes):
            scope_str = " ".join(sorted(self._required_scopes))
            await self._send_json_error(
                send,
                status=403,
                error="insufficient_scope",
                message="Bearer token lacks required scope",
                www_authenticate=(
                    f'Bearer realm="{self._realm}", error="insufficient_scope", '
                    f'scope="{scope_str}"'
                ),
            )
            return

        scope["auth_claims"] = claims
        await self.app(scope, receive, send)
