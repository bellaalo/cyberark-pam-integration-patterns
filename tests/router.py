"""In-memory HTTP routes for tests. No sockets."""

from __future__ import annotations

import httpx


class Router:
    def __init__(self) -> None:
        self.calls: list[httpx.Request] = []
        self._routes: dict[tuple[str, str], tuple[int, object, str | None]] = {}

    def add(
        self,
        method: str,
        path: str,
        *,
        status: int = 200,
        json: object = None,
        text: str | None = None,
    ) -> None:
        self._routes[(method.upper(), path)] = (status, json, text)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        raw = request.url.raw_path.decode().split("?", 1)[0]
        key = (request.method, raw)
        if key not in self._routes:
            return httpx.Response(
                404,
                json={
                    "ErrorCode": "TEST404",
                    "ErrorMessage": f"no route for {request.method} {raw}",
                },
            )
        status, payload, text = self._routes[key]
        if text is not None:
            return httpx.Response(status, text=text)
        return httpx.Response(status, json=payload)

    def by_method(self, method: str) -> list[httpx.Request]:
        return [call for call in self.calls if call.method == method]
