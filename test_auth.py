"""Local sign-in tests with a fake Microsoft. Run: python -m unittest test_auth"""

import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa

from api import index

BASE = "https://connector.example"
CLAUDE = "https://claude.ai/api/mcp/auth_callback"
TENANT, USER = "11111111-aaaa-4aaa-8aaa-111111111111", "22222222-bbbb-4bbb-8bbb-222222222222"
CONFIG = index.Config(BASE, TENANT, "entra-app", "entra-secret", USER, Fernet.generate_key().decode())
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RealClient = httpx.AsyncClient
VERIFIER = "v" * 64
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
CALL = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hello", "arguments": {"name": "Sam"}}}


def query(url):
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


class SignInTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.app = index.build_app(CONFIG)
        self.http = RealClient(transport=httpx.ASGITransport(app=self.app), base_url=BASE)
        self.addAsyncCleanup(self.http.aclose)

    async def register(self, uri=CLAUDE, method="client_secret_post"):
        return await self.http.post(
            "/register", json={"redirect_uris": [uri], "token_endpoint_auth_method": method}
        )

    async def start(self, client, **extra):
        params = {
            "client_id": client["client_id"], "response_type": "code", "redirect_uri": CLAUDE,
            "code_challenge": index.digest(VERIFIER), "code_challenge_method": "S256",
            "state": "claude-state", "scope": "work", "resource": f"{BASE}/mcp", **extra,
        }
        return await self.http.get("/authorize", params=params)

    async def finish(self, microsoft_url, key=KEY, **claims):
        sent = query(microsoft_url)

        def microsoft(request):
            if request.url.path.endswith("/keys"):
                jwk = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
                return httpx.Response(200, json={"keys": [{**jwk, "kid": "k1"}]})
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.assertEqual(index.digest(form["code_verifier"]), sent["code_challenge"])
            now = int(time.time())
            body = {
                "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0", "aud": "entra-app",
                "iat": now, "exp": now + 600, "nonce": sent["nonce"], "tid": TENANT, "oid": USER, **claims,
            }
            token = jwt.encode(body, key, algorithm="RS256", headers={"kid": "k1"})
            return httpx.Response(200, json={"id_token": token})

        fake = lambda **kw: RealClient(transport=httpx.MockTransport(microsoft))
        with patch.object(index.httpx, "AsyncClient", fake):
            response = await self.http.get("/auth/callback", params={"code": "ms-code", "state": sent["state"]})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["location"].startswith(CLAUDE + "?"))
        return query(response.headers["location"])

    async def token(self, client, **form):
        data = {"client_id": client["client_id"], **form}
        if client.get("client_secret"):
            data["client_secret"] = client["client_secret"]
        return await self.http.post("/token", data=data)

    async def redeem(self, client, code, verifier=VERIFIER):
        return await self.token(
            client, grant_type="authorization_code", code=code, redirect_uri=CLAUDE, code_verifier=verifier
        )

    async def sign_in(self, method="client_secret_post"):
        client = (await self.register(method=method)).json()
        back = await self.finish((await self.start(client)).headers["location"])
        self.assertEqual(back["state"], "claude-state")
        return client, back["code"]

    async def mcp(self, token=None, body=LIST):
        headers = {"Accept": "application/json, text/event-stream"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return await self.http.post("/mcp", json=body, headers=headers)

    async def test_full_sign_in_and_refresh(self):
        for method in ("client_secret_post", "none"):
            with self.subTest(method):
                client, code = await self.sign_in(method)
                tokens = (await self.redeem(client, code)).json()
                self.assertIn("PAPAYA-77", (await self.mcp(tokens["access_token"], CALL)).text)
                again = await self.token(client, grant_type="refresh_token", refresh_token=tokens["refresh_token"])
                self.assertEqual((await self.mcp(again.json()["access_token"])).status_code, 200)

    async def test_mcp_rejects_missing_and_wrong_tokens(self):
        response = await self.mcp()
        self.assertEqual(response.status_code, 401)
        metadata_url = f"{BASE}/.well-known/oauth-protected-resource/mcp"
        self.assertIn(metadata_url, response.headers["www-authenticate"])
        self.assertEqual((await self.http.get(metadata_url)).json()["resource"], f"{BASE}/mcp")
        client, code = await self.sign_in()
        refresh = (await self.redeem(client, code)).json()["refresh_token"]
        provider = index.Provider(CONFIG)
        good = {"tid": TENANT, "oid": USER, "client": "c", "resource": f"{BASE}/mcp", "exp": int(time.time()) + 60}
        self.assertEqual((await self.mcp(provider.seal("access", good))).status_code, 200)
        bad = {
            "garbage": "garbage", "refresh token": refresh, "code": code, "client id": client["client_id"],
            "expired": provider.seal("access", {**good, "exp": int(time.time()) - 5}),
            "other user": provider.seal("access", {**good, "oid": "x"}),
            "other tenant": provider.seal("access", {**good, "tid": "x"}),
            "other resource": provider.seal("access", {**good, "resource": "https://x.example/mcp"}),
            "other key": Fernet(Fernet.generate_key()).encrypt(b"{}").decode(),
        }
        for name, value in bad.items():
            with self.subTest(name):
                self.assertEqual((await self.mcp(value)).status_code, 401)

    async def test_only_the_allowed_account(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cases = {
            "other user": {"oid": "33333333-cccc-4ccc-8ccc-333333333333"},
            "other tenant": {"tid": "33333333-cccc-4ccc-8ccc-333333333333"},
            "wrong issuer": {"iss": "https://evil.example"}, "wrong audience": {"aud": "other-app"},
            "wrong nonce": {"nonce": "x"}, "expired": {"exp": int(time.time()) - 600}, "forged": {"key": other},
        }
        client = (await self.register()).json()
        for name, claims in cases.items():
            with self.subTest(name):
                back = await self.finish((await self.start(client)).headers["location"], **claims)
                self.assertIn("error", back)
                self.assertNotIn("code", back)

    async def test_only_claude_can_register(self):
        for uri in ("https://evil.example/cb", "https://claude.ai.evil.example/api/mcp/auth_callback",
                    "https://claude.ai/other", "http://localhost:1234/cb"):
            with self.subTest(uri):
                self.assertEqual((await self.register(uri)).status_code, 400)

    async def test_code_is_bound(self):
        client, code = await self.sign_in()
        self.assertEqual((await self.redeem(client, code, "w" * 64)).status_code, 400)
        other = (await self.register()).json()
        self.assertEqual((await self.redeem(other, code)).status_code, 400)
        self.assertEqual((await self.redeem({**client, "client_secret": "x"}, code)).status_code, 401)
        self.assertEqual((await self.redeem(client, code)).status_code, 200)

    async def test_refresh_does_not_extend_session(self):
        provider = index.Provider(CONFIG)
        client = await provider.get_client((await self.register()).json()["client_id"])
        end = int(time.time()) + 100
        refresh = await provider.load_refresh_token(client, provider.issue(client, end).refresh_token)
        renewed = await provider.exchange_refresh_token(client, refresh, ["work"])
        self.assertEqual(provider.unseal("refresh", renewed.refresh_token)["exp"], end)
        self.assertLessEqual(renewed.expires_in, 100)

    async def test_bad_requests(self):
        client = (await self.register()).json()
        response = await self.start(client, resource="https://x.example/mcp")
        self.assertIn("error=invalid_request", response.headers["location"])
        self.assertEqual((await self.start(client, redirect_uri="https://evil.example")).status_code, 400)
        self.assertEqual((await self.http.get("/auth/callback?code=x&state=y")).status_code, 400)

    async def test_unconfigured_server_refuses_everything(self):
        index.configured_app.cache_clear()
        self.addCleanup(index.configured_app.cache_clear)
        with patch.dict(index.os.environ, {}, clear=True):
            async with RealClient(transport=httpx.ASGITransport(app=index.app), base_url=BASE) as http:
                for path in ("/mcp", "/authorize", "/token", "/.well-known/oauth-authorization-server"):
                    self.assertEqual((await http.post(path)).status_code, 503)


if __name__ == "__main__":
    unittest.main()
