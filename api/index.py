"""Work Assistant connector, Phase 1: sign-in only.

Claude signs in to this server with OAuth. This server sends the browser on to
Microsoft Entra to find out who is signing in. Only one account is accepted.

There is no database. Client registrations, authorization codes and tokens are
encrypted, self-contained strings. Changing TOKEN_KEY revokes all of them.
"""

import base64
import hashlib
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urlencode

import httpx
import jwt
from cryptography.fernet import Fernet, InvalidToken
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    ProviderTokenVerifier,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import (
    build_resource_metadata_url,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

logger = logging.getLogger("work_assistant")

SCOPE = "work"
LOGIN_SECONDS = 10 * 60
CODE_SECONDS = 60
ACCESS_SECONDS = 60 * 60
SESSION_SECONDS = 30 * 24 * 60 * 60  # Sign in again after this, even if refreshed.

# Only Claude may receive authorization codes. Without this, anyone could register
# a client that sends the codes to their own site.
ALLOWED_REDIRECTS = {
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
}

mcp = FastMCP("Work Assistant")


@mcp.tool(annotations=ToolAnnotations(title="Hello", readOnlyHint=True))
def hello(name: str) -> str:
    """Connection test. Returns a greeting with a test code and the server time."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return f"Hello {name}. You are signed in. Test code: PAPAYA-77. Server time (UTC): {now}"


@dataclass(frozen=True)
class Config:
    public_url: str
    tenant_id: str
    client_id: str
    client_secret: str
    user_object_id: str
    token_key: str

    @classmethod
    def from_env(cls) -> "Config":
        def need(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise ValueError(f"{name} is not set")
            return value

        return cls(
            public_url=need("PUBLIC_URL").rstrip("/"),
            tenant_id=need("ENTRA_TENANT_ID").lower(),
            client_id=need("ENTRA_CLIENT_ID"),
            client_secret=need("ENTRA_CLIENT_SECRET"),
            user_object_id=need("ALLOWED_USER_OBJECT_ID").lower(),
            token_key=need("TOKEN_KEY"),
        )

    @property
    def resource(self) -> str:
        return f"{self.public_url}/mcp"

    @property
    def callback(self) -> str:
        return f"{self.public_url}/auth/callback"

    @property
    def authority(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}"


def digest(value: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).decode().rstrip("=")


class SignInRefused(Exception):
    """The Microsoft sign-in failed or was for the wrong account."""


class Provider:
    """OAuth server for Claude, backed by Microsoft Entra."""

    def __init__(self, config: Config):
        self.config = config
        self.fernet = Fernet(config.token_key.encode())

    # Every sealed value carries its kind, so one kind can't be used as another.
    def seal(self, kind: str, data: dict) -> str:
        body = json.dumps({**data, "kind": kind}, separators=(",", ":"))
        return self.fernet.encrypt(body.encode()).decode()

    def unseal(self, kind: str, value: str) -> dict | None:
        try:
            data = json.loads(self.fernet.decrypt(value.encode()))
        except (InvalidToken, ValueError):
            return None
        if data.get("kind") != kind or data.get("exp", float("inf")) < time.time():
            return None
        return data

    def is_allowed_user(self, data: dict) -> bool:
        return (
            data.get("tid") == self.config.tenant_id
            and data.get("oid") == self.config.user_object_id
        )

    # Client registration

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(uri) for uri in client_info.redirect_uris or []]
        if not uris or not set(uris) <= ALLOWED_REDIRECTS:
            raise RegistrationError("invalid_redirect_uri", "Only Claude can use this server")
        client_info.scope = SCOPE
        client_info.client_id = self.seal(
            "client",
            {
                "uris": uris,
                "secret": client_info.client_secret,
                "method": client_info.token_endpoint_auth_method,
            },
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = self.unseal("client", client_id)
        if data is None or not set(data["uris"]) <= ALLOWED_REDIRECTS:
            return None
        return OAuthClientInformationFull(
            client_id=client_id,
            client_secret=data["secret"],
            redirect_uris=data["uris"],
            token_endpoint_auth_method=data["method"],
            scope=SCOPE,
        )

    # Sign-in

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip("/") != self.config.resource:
            raise AuthorizeError("invalid_request", "Unknown resource")
        verifier = secrets.token_urlsafe(48)
        nonce = secrets.token_urlsafe(24)
        state = self.seal(
            "login",
            {
                "exp": time.time() + LOGIN_SECONDS,
                "client": digest(client.client_id or ""),
                "state": params.state,
                "challenge": params.code_challenge,
                "uri": str(params.redirect_uri),
                "explicit": params.redirect_uri_provided_explicitly,
                "verifier": verifier,
                "nonce": nonce,
            },
        )
        query = {
            "client_id": self.config.client_id,
            "response_type": "code",
            "response_mode": "query",
            "redirect_uri": self.config.callback,
            "scope": "openid profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": digest(verifier),
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{self.config.authority}/oauth2/v2.0/authorize?{urlencode(query)}"

    async def microsoft_identity(self, code: str, verifier: str, nonce: str) -> dict:
        """Exchange Microsoft's code and return the verified ID token claims."""
        async with httpx.AsyncClient(timeout=10) as http:
            response = await http.post(
                f"{self.config.authority}/oauth2/v2.0/token",
                data={
                    "client_id": self.config.client_id,
                    "client_secret": self.config.client_secret,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.config.callback,
                    "code_verifier": verifier,
                    "scope": "openid profile",
                },
            )
            if response.status_code != 200:
                # error_codes are Microsoft's AADSTS numbers. Log nothing else.
                try:
                    codes = response.json().get("error_codes")
                except ValueError:
                    codes = None
                raise SignInRefused(f"Microsoft token request failed, AADSTS codes: {codes}")
            id_token = response.json()["id_token"]
            keys = (await http.get(f"{self.config.authority}/discovery/v2.0/keys")).raise_for_status().json()
        kid = jwt.get_unverified_header(id_token).get("kid")
        key = next((k for k in keys["keys"] if k.get("kid") == kid), None)
        if key is None:
            raise SignInRefused("Unknown Microsoft signing key")
        claims = jwt.decode(
            id_token,
            jwt.PyJWK(key, algorithm="RS256").key,
            algorithms=["RS256"],
            audience=self.config.client_id,
            issuer=f"{self.config.authority}/v2.0",
            leeway=60,
            options={"require": ["exp", "iat", "aud", "iss", "nonce", "tid", "oid"]},
        )
        if not secrets.compare_digest(claims["nonce"], nonce):
            raise SignInRefused("Nonce mismatch")
        return claims

    async def callback(self, request: Request) -> Response:
        """Microsoft sends the browser back here."""
        login = self.unseal("login", request.query_params.get("state", ""))
        if login is None:
            return PlainTextResponse("This sign-in link has expired. Start again from Claude.", 400)

        def back_to_claude(**params: str | None) -> Response:
            url = construct_redirect_uri(login["uri"], **params, state=login["state"])
            return RedirectResponse(url, 302, headers={"Cache-Control": "no-store"})

        code = request.query_params.get("code")
        if not code:
            return back_to_claude(error="access_denied", error_description="Microsoft sign-in was not completed")
        try:
            claims = await self.microsoft_identity(code, login["verifier"], login["nonce"])
            user = {"tid": str(claims["tid"]).lower(), "oid": str(claims["oid"]).lower()}
            if not self.is_allowed_user(user):
                raise SignInRefused("Account is not allowed")
        except SignInRefused as error:
            logger.warning("Sign-in refused: %s", error)
            return back_to_claude(error="access_denied", error_description="Sign-in was refused")
        except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as error:
            logger.warning("Sign-in failed: %s", type(error).__name__)
            return back_to_claude(error="server_error", error_description="Sign-in failed")
        grant = {
            **user,
            "exp": time.time() + CODE_SECONDS,
            "client": login["client"],
            "challenge": login["challenge"],
            "uri": login["uri"],
            "explicit": login["explicit"],
        }
        return back_to_claude(code=self.seal("code", grant))

    # Tokens

    def load(self, kind: str, client: OAuthClientInformationFull, value: str) -> dict | None:
        data = self.unseal(kind, value)
        if data is None or data["client"] != digest(client.client_id or "") or not self.is_allowed_user(data):
            return None
        return data

    def issue(self, client: OAuthClientInformationFull, session_end: int) -> OAuthToken:
        now = int(time.time())
        access_end = min(now + ACCESS_SECONDS, session_end)
        base = {
            "tid": self.config.tenant_id,
            "oid": self.config.user_object_id,
            "client": digest(client.client_id or ""),
            "resource": self.config.resource,
        }
        return OAuthToken(
            access_token=self.seal("access", {**base, "exp": access_end}),
            refresh_token=self.seal("refresh", {**base, "exp": session_end}),
            expires_in=access_end - now,
            scope=SCOPE,
        )

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        # The code can't be marked as used without a database. It lasts 60 seconds
        # and is useless without Claude's PKCE verifier.
        data = self.load("code", client, authorization_code)
        if data is None:
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=[SCOPE],
            expires_at=data["exp"],
            client_id=client.client_id or "",
            code_challenge=data["challenge"],
            redirect_uri=data["uri"],
            redirect_uri_provided_explicitly=data["explicit"],
            resource=self.config.resource,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        return self.issue(client, int(time.time()) + SESSION_SECONDS)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        data = self.load("refresh", client, refresh_token)
        if data is None:
            return None
        return RefreshToken(
            token=refresh_token, client_id=client.client_id or "", scopes=[SCOPE], expires_at=data["exp"]
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        # Keep the original end date, so refreshing can't extend a session forever.
        return self.issue(client, int(refresh_token.expires_at or 0))

    async def load_access_token(self, token: str) -> AccessToken | None:
        data = self.unseal("access", token)
        if data is None or not self.is_allowed_user(data):
            return None
        return AccessToken(
            token=token,
            client_id=data["client"],
            scopes=[SCOPE],
            expires_at=data["exp"],
            resource=data["resource"],
            subject=data["oid"],
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        raise NotImplementedError("Change TOKEN_KEY to revoke all tokens")


async def handle_mcp(scope, receive, send):
    # A new manager per request: serverless hosts may not run ASGI lifespan events.
    manager = StreamableHTTPSessionManager(app=mcp._mcp_server, json_response=True, stateless=True)
    async with manager.run():
        await manager.handle_request(scope, receive, send)


def build_app(config: Config) -> Starlette:
    provider = Provider(config)
    issuer = AnyHttpUrl(config.public_url)
    resource = AnyHttpUrl(config.resource)
    protected = AuthenticationMiddleware(
        RequireAuthMiddleware(handle_mcp, [SCOPE], build_resource_metadata_url(resource)),
        backend=BearerAuthBackend(ProviderTokenVerifier(provider), resource_server_url=resource),
    )
    return Starlette(
        routes=[
            *create_auth_routes(
                provider,
                issuer,
                client_registration_options=ClientRegistrationOptions(
                    enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
                ),
            ),
            *create_protected_resource_routes(resource, [issuer], [SCOPE], "Work Assistant"),
            Route("/auth/callback", provider.callback, methods=["GET"]),
            Route("/mcp", protected),
        ]
    )


@lru_cache(maxsize=1)
def configured_app() -> Starlette:
    return build_app(Config.from_env())


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    try:
        inner = configured_app()
    except ValueError as error:
        # Refuse everything until all settings are present and valid.
        logger.error("Not configured: %s", error)
        await PlainTextResponse("Sign-in is not configured", 503)(scope, receive, send)
        return
    await inner(scope, receive, send)
