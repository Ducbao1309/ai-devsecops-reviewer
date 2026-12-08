"""FastAPI entrypoint for AI DevSecOps & PR Reviewer SaaS (Project 02)."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.api.v1.auth import router as auth_router
from app.api.v1.ci_logs import router as ci_logs_router
from app.api.v1.repositories import router as repositories_router
from app.api.v1.scans import router as scans_router
from app.api.webhooks.github import router as webhooks_router
from app.core.config import get_settings
from app.core.logging import configure_structured_logging
from app.db.session import init_db, reset_engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Configure JSON logging, initialize DB tables, and clean up on shutdown."""
    configure_structured_logging()
    await init_db()
    try:
        yield
    finally:
        await reset_engine()


def create_app() -> FastAPI:
    """Build configured FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Automated PR Security Scanning (Semgrep, Trivy, Hadolint) + AI Code Review",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth_router)
    app.include_router(repositories_router)
    app.include_router(webhooks_router)
    app.include_router(scans_router)
    app.include_router(ci_logs_router)

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/docs")

    @app.get("/health", tags=["System"])
    async def health() -> dict:
        return {"status": "ok", "service": "devsecops-reviewer-api", "env": settings.app_env}

    @app.get("/metrics", tags=["System"])
    async def metrics() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app


app = create_app()
