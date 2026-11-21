import logging
import os
import sqlite3
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.trustedhost import TrustedHostMiddleware

import src.schemas as s
import src.services as services
from src.auth import Authenticator, JwtAuth, User
from src.db import connect
from src.risk import expire_acceptances
from urllib.parse import quote
from fastapi import Response
from src.storage import LocalStore
import src.security_log

log = logging.getLogger("sflm")
bearer = HTTPBearer(auto_error=False)
ERRORS = {PermissionError: 403, LookupError: 404, ValueError: 409, sqlite3.IntegrityError: 409}
HEADERS = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
           "Strict-Transport-Security": "max-age=31536000"}


def create_app(auth: Authenticator, db_path: str, hosts: list[str], docs=False,store=None) -> FastAPI:
    store = store or LocalStore(Path(db_path).parent / "evidence_files")
    connect(db_path).close()  # create tables once, at startup
    app = FastAPI(title="Security Findings API", docs_url="/docs" if docs else None,
                  redoc_url=None, openapi_url="/openapi.json" if docs else None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    @app.middleware("http")
    async def protect(request: Request, call_next):
        length = request.headers.get("content-length", "")
        if request.method == "POST" and not (length.isdigit() and int(length) <= 8_000_000):
            response = JSONResponse({"error": "length missing or too large"}, 413)
        else:
            response = await call_next(request)
        src.security_log.write(response.status_code, request.method, request.url.path,
                           request.client.host if request.client else "unknown",
                           getattr(request.state, "user", None))
        response.headers.update(HEADERS)
        return response

    def fail(request: Request, error: Exception):
        code = next(c for kind, c in ERRORS.items() if isinstance(error, kind))
        log.warning("%s %s -> %s", request.method, request.url.path, code)
        message = "conflict" if isinstance(error, sqlite3.Error) else str(error)
        return JSONResponse({"error": message}, code)

    for kind in ERRORS:
        app.add_exception_handler(kind, fail)

    def current_user(request:Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> User:
        user = auth.authenticate(cred.credentials) if cred else None
        if not user:
            log.warning("authentication failed")
            raise HTTPException(401, "unauthenticated", {"WWW-Authenticate": "Bearer"})
        request.state.user = user
        return user

    def database(user: User = Depends(current_user)):
        db = connect(db_path)
        try:
            db.execute("BEGIN IMMEDIATE")  # one writer at a time: no check-then-write races
            expire_acceptances(db)         # commits
            db.execute("BEGIN IMMEDIATE")
            yield db
        finally:
            db.rollback()
            db.close()

    U, D = Depends(current_user), Depends(database)

    @app.post("/assets")
    def create_asset(body: s.AssetIn, user=U, db=D):
        return services.create_asset(db, user, body.model_dump())

    @app.post("/assets/{item}/imports/zap")
    def import_zap(item: int, body: s.ZapReport, user=U, db=D):
        return services.import_zap(db, user, item, body.model_dump())

    @app.get("/findings/{item}/evidence/{evidence_id}")
    def download(item: int, evidence_id: int, user=U, db=D):
        name, content = services.download_evidence(db, user, item, evidence_id, store)
        return Response(content, media_type="application/octet-stream", headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})

    @app.post("/findings")
    def create_finding(body: s.FindingIn, user=U, db=D):
        return services.create_finding(db, user, body.model_dump())

    @app.get("/findings")
    def list_findings(user=U, db=D):
        return services.list_findings(db, user, {})

    @app.post("/findings/{item}/triage")
    def triage(item: int, body: s.TriageIn, user=U, db=D):
        return services.triage_finding(db, user, item, body.model_dump())

    @app.post("/findings/{item}/assign")
    def assign(item: int, body: s.AssignIn, user=U, db=D):
        return services.assign_finding(db, user, item, body.model_dump())

    @app.post("/findings/{item}/evidence")
    def evidence(item: int, body: s.EvidenceIn, user=U, db=D):
        return services.upload_evidence(db, user, item, body.model_dump())

    @app.post("/findings/{item}/rescan")
    def rescan(item: int, body: s.RescanIn, user=U, db=D):
        return services.rescan_finding(db, user, item, body.model_dump())

    @app.post("/findings/{item}/close")
    def close(item: int, user=U, db=D):
        return services.close_finding(db, user, item, {})

    @app.post("/findings/{item}/risk-request")
    def risk_request(item: int, body: s.ApprovalIn, user=U, db=D):
        return services.request_risk(db, user, item, body.model_dump(mode="json"))

    @app.post("/findings/{item}/exception-request")
    def exception_request(item: int, body: s.ApprovalIn, user=U, db=D):
        return services.request_exception(db, user, item, body.model_dump(mode="json"))

    @app.post("/requests/{item}/approve")
    def approve(item: int, user=U, db=D):
        return services.approve_request(db, user, item, {})

    @app.get("/reports/executive")
    def executive(user=U, db=D):
        return services.executive_report(db, user, {})

    @app.get("/findings/{item}/evidence-pack")
    def evidence_pack(item: int, user=U, db=D):
        return services.export_evidence(db, user, item, {})

    return app


def build() -> FastAPI:
    env = os.environ
    if url := env.get("SFLM_JWKS_URL"):
        client = jwt.PyJWKClient(url)
        key_for = lambda token: client.get_signing_key_from_jwt(token).key
    else:
        pem = Path(env["SFLM_PUBLIC_KEY_FILE"]).read_text()
        key_for = lambda token: pem
    auth = JwtAuth(key_for, env["SFLM_ISSUER"], env["SFLM_AUDIENCE"])
    return create_app(auth, env.get("SFLM_DB", "sflm.db"),
                      env.get("SFLM_HOSTS", "127.0.0.1,localhost").split(","),
                      docs=env.get("SFLM_DOCS") == "1")