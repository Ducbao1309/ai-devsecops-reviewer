"""GitHub OAuth and Dev Demo multi-tenant authentication endpoints."""

from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import (
    AuthenticatedUser,
    create_session_token,
    get_optional_user,
    require_authenticated_user,
)
from app.core.config import get_settings
from app.core.quota import get_tenant_quota_status
from app.db.models import TenantUser
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


class DemoLoginInput(BaseModel):
    """Instant demo login payload for local testing without GitHub OAuth app setup."""

    username: str = Field(default="Ducbao1309", min_length=2, max_length=80)
    display_name: str | None = Field(default=None, max_length=120)


@router.get("/github/status")
async def github_oauth_status() -> dict:
    """Indicate whether GitHub OAuth Client credentials are configured."""
    settings = get_settings()
    return {
        "oauth_configured": bool(settings.github_client_id and settings.github_client_secret),
        "demo_login_enabled": True,
    }


@router.get("/github/login")
async def github_oauth_login() -> RedirectResponse:
    """Redirect browser to GitHub OAuth authorization page."""
    settings = get_settings()
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(
            status_code=400,
            detail="GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET not configured. Use Demo Login.",
        )
    params = urlencode(
        {
            "client_id": settings.github_client_id,
            "redirect_uri": settings.github_oauth_redirect_uri,
            "scope": "read:user user:email",
        }
    )
    return RedirectResponse(url=f"https://github.com/login/oauth/authorize?{params}")


@router.get("/github/callback")
async def github_oauth_callback(
    code: str = Query(..., min_length=1),
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    """Exchange GitHub OAuth code for user profile, upsert tenant, and issue token."""
    settings = get_settings()
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=400, detail="GitHub OAuth is not configured")

    async with httpx.AsyncClient(timeout=15.0) as client:
        token_resp = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                "redirect_uri": settings.github_oauth_redirect_uri,
            },
        )
        token_resp.raise_for_status()
        access_token = token_resp.json().get("access_token")
        if not access_token:
            raise HTTPException(status_code=401, detail="Failed to obtain GitHub access token")

        user_resp = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        user_resp.raise_for_status()
        gh_user = user_resp.json()

    github_id = str(gh_user["id"])
    username = str(gh_user["login"])
    display_name = str(gh_user.get("name") or username)
    avatar_url = str(gh_user.get("avatar_url") or "")

    user = (
        await db.execute(select(TenantUser).where(TenantUser.username == username))
    ).scalar_one_or_none()
    if user is None:
        user = TenantUser(
            github_id=github_id,
            username=username,
            display_name=display_name,
            avatar_url=avatar_url,
            email=gh_user.get("email"),
            auth_mode="github_oauth",
        )
        db.add(user)
    else:
        user.github_id = github_id
        user.display_name = display_name
        user.avatar_url = avatar_url
        user.auth_mode = "github_oauth"
    await db.commit()
    await db.refresh(user)

    session_token = create_session_token(
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        avatar_url=user.avatar_url,
        auth_mode="github_oauth",
    )
    redirect_url = f"{settings.frontend_url.rstrip('/')}/auth/callback?token={session_token}"
    return RedirectResponse(url=redirect_url)


@router.post("/demo")
async def demo_login(
    body: DemoLoginInput,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Create or resume a multi-tenant demo session for local development."""
    clean_username = body.username.strip()
    display = (body.display_name or clean_username).strip()

    user = (
        await db.execute(select(TenantUser).where(TenantUser.username == clean_username))
    ).scalar_one_or_none()
    if user is None:
        user = TenantUser(
            username=clean_username,
            display_name=display,
            avatar_url=f"https://github.com/{clean_username}.png",
            auth_mode="demo",
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)

    token = create_session_token(
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        avatar_url=user.avatar_url,
        auth_mode=user.auth_mode,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "avatar_url": user.avatar_url,
            "auth_mode": user.auth_mode,
            "plan": getattr(user, "plan", "free"),
        },
    }


@router.get("/me")
async def get_current_user(
    user: AuthenticatedUser = Depends(require_authenticated_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return currently authenticated tenant user profile."""
    quota = await get_tenant_quota_status(db, user.username)
    return {
        "id": user.user_id,
        "username": user.username,
        "display_name": user.display_name,
        "avatar_url": user.avatar_url,
        "auth_mode": user.auth_mode,
        "plan": quota["plan"],
    }


@router.get("/quota")
async def get_quota_status(
    user: AuthenticatedUser | None = Depends(get_optional_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return Free/Pro SaaS plan usage counters and upgrade banner signal."""
    owner = user.username if user else "Ducbao1309"
    return await get_tenant_quota_status(db, owner)
