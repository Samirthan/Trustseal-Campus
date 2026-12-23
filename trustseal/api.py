"""FastAPI service: issue / seal / revoke (issuer-only) and verify (public)."""
from __future__ import annotations

import hmac
import io
import os
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal, Optional

import segno
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .merkle import leaf_hash, verify_proof
from .signing import Signer, signing_payload, verify_signature
from .store import Store

HEX64 = re.compile(r"^[0-9a-f]{64}$")
WEB_DIR = Path(__file__).resolve().parent.parent / "web"

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


class IssueBody(BaseModel):
    sha256: str = Field(description="Lowercase hex SHA-256 of the document")
    issuer: str = Field(min_length=1, max_length=120)
    title: str = Field(default="", max_length=200)
    doc_type: str = Field(default="", max_length=40)
    expires_at: Optional[int] = Field(default=None, ge=0, description="Unix seconds")


class RevokeBody(BaseModel):
    sha256: str


class ReportBody(BaseModel):
    sha256: str
    reason: Literal["fake", "altered", "scam", "other"] = "other"


def _norm(digest: str) -> str:
    d = digest.strip().lower()
    if not HEX64.match(d):
        raise HTTPException(status_code=422, detail="sha256 must be 64 hex characters")
    return d


class RateLimiter:
    """Tiny in-memory sliding window per client IP (demo only; see ROADMAP)."""

    def __init__(self, limit: int, window: int = 60):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)

    def __call__(self, request: Request) -> None:
        ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        q = self.hits[ip]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            raise HTTPException(status_code=429, detail="rate limit exceeded")
        q.append(now)


def create_app(
    data_dir: Optional[Path] = None,
    api_key: Optional[str] = None,
    rate_limit: int = 120,
) -> FastAPI:
    data_dir = Path(data_dir or os.getenv("TRUSTSEAL_DATA_DIR", "data"))
    api_key = api_key or os.getenv("TRUSTSEAL_API_KEY")
    public_url = os.getenv("TRUSTSEAL_PUBLIC_URL")  # used inside QR codes
    signer = Signer(data_dir)
    store = Store(data_dir, signer)
    limiter = RateLimiter(rate_limit)
    report_limiter = RateLimiter(10)
    if os.getenv("TRUSTSEAL_DEMO") == "1":  # fictional sample documents, see trustseal/demo.py
        from .demo import ensure_samples, seed
        ensure_samples(WEB_DIR / "samples")
        seed(store)

    app = FastAPI(title="TrustSeal Campus", version="0.2.0")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        # Swagger UI (/docs) loads its own scripts, so it is exempt from the CSP.
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
            resp.headers["Content-Security-Policy"] = CSP
        return resp

    def require_issuer(x_api_key: Optional[str] = Header(default=None)) -> None:
        if not api_key:
            raise HTTPException(status_code=503, detail="issuer API key not configured")
        if not x_api_key or not hmac.compare_digest(x_api_key, api_key):
            raise HTTPException(status_code=401, detail="invalid API key")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/public-key")
    def public_key():
        return signer.public_info()

    @app.get("/stats")
    def stats():
        return store.stats()

    @app.get("/batches")
    def batches():
        return store.batches_public()

    # ---- issuer-only ----------------------------------------------------
    @app.post("/issue", dependencies=[Depends(require_issuer), Depends(limiter)])
    def issue(body: IssueBody):
        if body.expires_at is not None and body.expires_at <= int(time.time()):
            raise HTTPException(status_code=422, detail="expires_at must be in the future")
        return store.issue(
            _norm(body.sha256),
            body.issuer.strip(),
            body.title.strip(),
            body.doc_type.strip(),
            body.expires_at,
        )

    @app.post("/seal", dependencies=[Depends(require_issuer)])
    def seal():
        result = store.seal()
        if result is None:
            raise HTTPException(status_code=409, detail="nothing pending")
        return result

    @app.post("/revoke", dependencies=[Depends(require_issuer)])
    def revoke(body: RevokeBody):
        if not store.revoke(_norm(body.sha256)):
            raise HTTPException(status_code=404, detail="not found or already revoked")
        return {"revoked": True}

    @app.get("/issued", dependencies=[Depends(require_issuer)])
    def issued():
        return {"docs": store.list_docs()}

    # ---- public ---------------------------------------------------------
    @app.get("/verify/{digest}", dependencies=[Depends(limiter)])
    def verify(digest: str):
        d = _norm(digest)
        found = store.lookup(d)
        reports = store.report_count(d)
        if found is None:
            return {"status": "unknown", "sha256": d, "reports": reports}
        doc, receipt = found["doc"], found["receipt"]
        base = {
            "sha256": d,
            "issuer": doc["issuer"],
            "title": doc["title"],
            "doc_type": doc.get("doc_type", ""),
            "issued_at": doc["issued_at"],
            "expires_at": doc.get("expires_at"),
            "reports": reports,
        }
        if receipt is None:
            return {**base, "status": "pending"}  # issued but not yet sealed
        root = bytes.fromhex(receipt["root"])
        proof = [(bytes.fromhex(p["hash"]), p["side"]) for p in receipt["proof"]]
        merkle_ok = verify_proof(leaf_hash(bytes.fromhex(d)), proof, root)
        payload = signing_payload(receipt["batch_id"], receipt["timestamp"], root)
        sig_check = verify_signature(payload, receipt["signature"], signer.public_info())
        authentic = merkle_ok and sig_check["valid"]
        expired = doc.get("expires_at") is not None and int(time.time()) > doc["expires_at"]
        if doc["revoked"]:
            status = "revoked"
        elif not authentic:
            status = "invalid"
        elif expired:
            status = "expired"
        else:
            status = "authentic"
        return {
            **base,
            "status": status,
            "merkle_proof_ok": merkle_ok,
            "signature_check": sig_check,
            "revoked_at": doc["revoked_at"],
            "receipt": receipt,
        }

    @app.post("/report", dependencies=[Depends(report_limiter)])
    def report(body: ReportBody):
        if not store.report(_norm(body.sha256), body.reason):
            raise HTTPException(status_code=503, detail="report queue is full")
        return {"reported": True}

    @app.get("/qr/{digest}.svg")
    def qr(digest: str, request: Request):
        d = _norm(digest)
        if store.lookup(d) is None:
            raise HTTPException(status_code=404, detail="unknown document")
        base = (public_url or str(request.base_url)).rstrip("/")
        buf = io.BytesIO()
        segno.make(f"{base}/verify?h={d}", error="m").save(
            buf, kind="svg", scale=6, border=2, xmldecl=False, nl=False,
            dark="#14202e", light="#ffffff",
        )
        return Response(buf.getvalue(), media_type="image/svg+xml")

    @app.get("/log")
    def log():
        return {"entries": store.state["log"], "check": store.verify_log()}

    @app.get("/log/verify")
    def log_verify():
        return store.verify_log()

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def home(h: Optional[str] = None):
            # Older QR codes pointed at "/?h=<hash>"; keep them working.
            if h and HEX64.match(h):
                return RedirectResponse(f"/verify?h={h}")
            return FileResponse(WEB_DIR / "home.html")

        for route, page in (
            ("/verify", "verify.html"), ("/wallet", "wallet.html"), ("/console", "console.html"),
            ("/transparency", "transparency.html"), ("/learn", "learn.html"),
            ("/about", "about.html"), ("/attack", "attack.html"), ("/evidence", "evidence.html"),
        ):
            def _page(page=page):
                return FileResponse(WEB_DIR / page)
            app.add_api_route(route, _page, methods=["GET"], include_in_schema=False)

    return app
