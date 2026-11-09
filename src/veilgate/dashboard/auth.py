"""Dashboard access control: a one-time launch code that is exchanged for a per-run session token.

`veilgate dashboard` opens the browser at `/#code=<launch code>`. The fragment is never sent to a server; the page posts the code to
`/auth/exchange` once, keeps the returned token in the tab's sessionStorage and sends it as `Authorization: Bearer` on every API call.
A code works once and only for a short time; the token lives only as long as this dashboard process. Nothing is copied by hand.
"""

import hmac
import secrets
import time
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status

LAUNCH_CODE_SECONDS = 60


class DashboardAuth:
    """Issues launch codes, exchanges each once for the session token, and checks the token."""

    def __init__(self, launch_code_seconds: int = LAUNCH_CODE_SECONDS) -> None:
        self.session_token: str = secrets.token_urlsafe(32)
        self._launch_code_seconds: int = launch_code_seconds
        self._codes: dict[str, float] = {}

    def new_launch_code(self) -> str:
        """Create a one-time code that can be exchanged for the session token."""
        code = secrets.token_urlsafe(24)
        self._codes[code] = time.monotonic() + self._launch_code_seconds
        return code

    def exchange(self, code: str) -> str | None:
        """Return the session token for a valid, unused, unexpired code (and use the code up), else None."""
        expires = self._codes.pop(code, None)
        if expires is None or time.monotonic() > expires:
            return None
        return self.session_token

    def accepts(self, authorization: str | None) -> bool:
        """True for `Bearer <session token>`."""
        scheme, _, token = (authorization or "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(token.strip(), self.session_token)


def get_auth(request: Request) -> DashboardAuth:
    """Dependency provider for the dashboard's DashboardAuth (kept on the app)."""
    auth: DashboardAuth = request.app.state.auth
    return auth


def require_auth(
    auth: Annotated[DashboardAuth, Depends(get_auth)],
    authorization: Annotated[str | None, Header()] = None,
) -> None:
    """Reject any API call that does not carry the session token."""
    if not auth.accepts(authorization):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Dashboard access requires the session started by `veilgate dashboard`",
            headers={"WWW-Authenticate": "Bearer"},
        )
