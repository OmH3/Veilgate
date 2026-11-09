from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from veilgate.approval_auth import DecisionSigner
from veilgate.dashboard.api import get_db, router
from veilgate.dashboard.auth import DashboardAuth
from veilgate.repositories.db import DatabaseManager

DASHBOARD_DIR: Path = Path(__file__).parent
TEMPLATES_DIR: Path = DASHBOARD_DIR / "templates"
STATIC_DIR: Path = DASHBOARD_DIR / "static"
# Only these Host headers are served, so a web page cannot reach the dashboard by rebinding its own domain to 127.0.0.1
LOCAL_HOSTS: list[str] = ["127.0.0.1", "localhost", "[::1]"]


class ExchangeRequest(BaseModel):
    """One-time launch code from `veilgate dashboard`."""

    code: str


class ExchangeResponse(BaseModel):
    """Session token for the Authorization header."""

    token: str


def create_dashboard_app(
    db_manager: DatabaseManager,
    signer: DecisionSigner | None = None,
    auth: DashboardAuth | None = None,
) -> FastAPI:
    """Instantiate and configure FastAPI dashboard application.

    The API needs the session token (see dashboard/auth.py). Decisions are signed with the install's approval key, loaded here unless given.
    """
    app = FastAPI(
        title="Veilgate Privacy Firewall Dashboard",
        version="0.1.0",
        description="Local-first observability and human-in-the-loop review dashboard for Veilgate.",
    )

    # No CORS: the page is served by this app and calls it from the same origin, so no other site may read or call it
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)
    app.state.auth = auth or DashboardAuth()
    app.state.signer = signer or DecisionSigner.load()

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def get_index() -> str:
        index_file = TEMPLATES_DIR / "index.html"
        if index_file.exists():
            return index_file.read_text(encoding="utf-8")
        return "<h1>Veilgate Dashboard</h1><p>Static templates not found.</p>"

    @app.post("/auth/exchange", response_model=ExchangeResponse)
    async def exchange_launch_code(payload: ExchangeRequest) -> ExchangeResponse:
        token = app.state.auth.exchange(payload.code)
        if token is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Launch code is invalid, used or expired")
        return ExchangeResponse(token=token)

    # Override dependency to provide live DatabaseManager
    app.dependency_overrides[get_db] = lambda: db_manager

    app.include_router(router)
    return app
