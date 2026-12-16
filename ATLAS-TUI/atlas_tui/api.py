"""HTTP client for ATLAS CORE. Tokens live in memory only (never written to disk or logged)."""
from __future__ import annotations

import asyncio
from typing import Any, Callable

import httpx

from . import __version__


class ApiError(Exception):
    def __init__(self, message: str, *, status: int = 0, code: str = "unknown", details: Any = None, retry_after: str | None = None):
        super().__init__(message)
        self.message, self.status, self.code, self.details, self.retry_after = message, status, code, details, retry_after


class ApiClient:
    PAGE = 200

    def __init__(self, base_url: str, *, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self._http = httpx.AsyncClient(base_url=self.base_url, transport=transport, timeout=timeout,
                                       headers={"Accept": "application/json", "User-Agent": f"atlas-tui/{__version__}"})
        self._access: str | None = None
        self._refresh: str | None = None
        self._refreshing: asyncio.Task | None = None
        self.on_auth_lost: Callable[[], None] | None = None

    def __repr__(self) -> str:  # never include tokens
        return f"<ApiClient {self.base_url} session={'yes' if self.has_session else 'no'}>"

    @property
    def has_session(self) -> bool:
        return bool(self._access)

    def set_tokens(self, access: str, refresh: str) -> None:
        self._access, self._refresh = access, refresh

    def clear(self) -> None:
        self._access = self._refresh = None

    async def aclose(self) -> None:
        await self._http.aclose()

    # ---- transport
    async def _send(self, method: str, path: str, token: str | None, json: Any = None, params: dict | None = None, raw: bool = False, timeout: float | None = None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            res = await self._http.request(method, path, json=json, params=params, headers=headers, **({} if timeout is None else {"timeout": timeout}))
        except httpx.TimeoutException:
            raise ApiError("The server did not answer in time.", code="timeout")
        except httpx.HTTPError:
            raise ApiError(f"Could not reach the API at {self.base_url}.", code="network")
        if res.status_code == 204:
            return None
        if res.is_success:
            return res.text if raw else res.json()
        err: dict = {}
        try:
            err = (res.json() or {}).get("error") or {}
        except ValueError:
            pass
        raise ApiError(err.get("message") or f"The server returned {res.status_code}.", status=res.status_code,
                       code=err.get("code") or "http_error", details=err.get("details"), retry_after=res.headers.get("retry-after"))

    async def _do_refresh(self) -> str:
        try:
            res = await self._send("POST", "/auth/refresh", None, json={"refresh_token": self._refresh})
            d = res["data"]
            self.set_tokens(d["access_token"], d["refresh_token"])
            return d["access_token"]
        except ApiError as e:
            if e.status == 401:
                self.clear()
                if self.on_auth_lost:
                    self.on_auth_lost()
                raise ApiError("Your session has expired. Please sign in again.", status=401, code="session_expired")
            raise
        finally:
            self._refreshing = None

    async def request(self, method: str, path: str, *, json: Any = None, params: dict | None = None, auth: bool = True, raw: bool = False, timeout: float | None = None):
        params = {k: v for k, v in (params or {}).items() if v not in (None, "")} or None
        try:
            return await self._send(method, path, self._access if auth else None, json, params, raw, timeout)
        except ApiError as e:
            if not (auth and e.status == 401 and e.code == "unauthorized" and self._refresh):
                raise
        # one refresh at a time (refresh tokens rotate; a second concurrent refresh would revoke the session)
        if self._refreshing is None:
            self._refreshing = asyncio.ensure_future(self._do_refresh())
        fresh = await asyncio.shield(self._refreshing)
        return await self._send(method, path, fresh, json, params, raw, timeout)

    # ---- conveniences (unwrap the {data, meta} envelope)
    async def get(self, path: str, **params):
        return (await self.request("GET", path, params=params))["data"]

    async def post(self, path: str, body: Any = None, *, timeout: float | None = None):
        """timeout: seconds, for operations that are slow by design (experiments are rate-limited; collection waits on third parties)."""
        res = await self.request("POST", path, json=body if body is not None else {}, timeout=timeout)
        return res["data"] if res else None

    async def put(self, path: str, body: Any):
        return (await self.request("PUT", path, json=body))["data"]

    async def patch(self, path: str, body: Any):
        return (await self.request("PATCH", path, json=body))["data"]

    async def delete(self, path: str) -> None:
        await self.request("DELETE", path)

    async def list_all(self, path: str, **params) -> list[dict]:
        out: list[dict] = []
        page = 1
        while True:
            res = await self.request("GET", path, params={**params, "page": page, "page_size": self.PAGE})
            out += res["data"]
            if len(res["data"]) < self.PAGE or len(out) >= (res.get("meta") or {}).get("total", len(out)):
                return out
            page += 1

    # ---- auth
    async def login(self, username: str, password: str, totp: str | None = None, recovery: str | None = None) -> dict:
        body = {"username": username, "password": password, **({"totp_code": totp} if totp else {}), **({"recovery_code": recovery} if recovery and not totp else {})}
        d = (await self.request("POST", "/auth/login", json=body, auth=False))["data"]
        self.set_tokens(d["access_token"], d["refresh_token"])
        return d["user"]

    async def logout(self) -> None:
        try:
            if self.has_session:
                await self.request("POST", "/auth/logout")
        except ApiError:
            pass
        finally:
            self.clear()
