"""FastAPI application factory with security headers, payload caps, and sanitized errors."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, MutableMapping
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import __version__
from app.api.v1 import (
    auth,
    findings,
    health,
    integrations,
    organizations,
    remediations,
    repositories,
    rules,
    scans,
)
from app.core.config import Settings, get_settings
from app.db.session import create_db_engine, init_db, make_session_factory

logger = logging.getLogger("privward.api")


class SecurityHeadersMiddleware:
    """Attach hardened HTTP response headers to every API response."""

    def __init__(self, app: ASGIApp, *, enable_docs: bool) -> None:
        self._app = app
        self._enable_docs = enable_docs

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        is_docs = self._enable_docs and path in {"/docs", "/redoc", "/openapi.json"}

        async def _send_with_headers(message: Message) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                raw_headers.extend(
                    [
                        (b"x-content-type-options", b"nosniff"),
                        (b"x-frame-options", b"DENY"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    ]
                )
                if path.startswith("/api/"):
                    raw_headers.append((b"cache-control", b"no-store"))
                if not is_docs:
                    raw_headers.append(
                        (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")
                    )
                updated: MutableMapping[str, Any] = {**message, "headers": raw_headers}
                await send(updated)
                return
            await send(message)

        await self._app(scope, receive, _send_with_headers)


class RequestBodyLimitMiddleware:
    """Reject oversized bodies on configured POST routes before JSON parsing."""

    def __init__(self, app: ASGIApp, *, route_limits: dict[str, int]) -> None:
        self._app = app
        self._route_limits = route_limits

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self._app(scope, receive, send)
            return

        max_bytes = self._route_limits.get(str(scope.get("path", "")))
        if max_bytes is None:
            await self._app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                response = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
                await response(scope, receive, send)
                return
            if content_length > max_bytes:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request payload exceeds configured size limit."},
                )
                await response(scope, receive, send)
                return

        chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            event = await receive()
            if event.get("type") == "http.disconnect":
                return
            chunk = bytes(event.get("body", b""))
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request payload exceeds configured size limit."},
                )
                await response(scope, receive, send)
                return
            chunks.append(chunk)
            more_body = bool(event.get("more_body", False))

        full_body = b"".join(chunks)
        sent = False

        async def _replay_receive() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self._app(scope, _replay_receive, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the PrivWard SaaS FastAPI application."""
    cfg = settings or get_settings()
    engine = create_db_engine(cfg.database_url)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if cfg.auto_init_db:
            init_db(engine)
        try:
            yield
        finally:
            engine.dispose()

    docs_url = "/docs" if cfg.enable_docs else None
    redoc_url = "/redoc" if cfg.enable_docs else None
    openapi_url = "/openapi.json" if cfg.enable_docs else None

    app = FastAPI(
        title="PrivWard SaaS API",
        version=__version__,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_credentials=cfg.cors_allow_credentials,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    app.add_middleware(
        RequestBodyLimitMiddleware,
        route_limits={
            "/api/v1/scans": cfg.max_scan_payload_bytes,
            "/api/v1/integrations/github/webhook": cfg.max_webhook_payload_bytes,
        },
    )
    app.add_middleware(SecurityHeadersMiddleware, enable_docs=cfg.enable_docs)

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Strip raw ``input`` so malformed sensitive payloads are never echoed back.
        sanitized = [
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid value.")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": sanitized},
        )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled API exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(organizations.router)
    app.include_router(repositories.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(remediations.router)
    app.include_router(integrations.router)
    app.include_router(rules.router)

    return app


app = create_app()
