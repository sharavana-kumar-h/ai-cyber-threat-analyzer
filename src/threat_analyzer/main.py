from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from .auth import (
    get_current_user,
    login_user,
    logout_user,
    register_user,
    require_admin_user,
    require_api_token,
    require_authenticated_user,
)
from .config import settings
from .models import (
    AnalystComment,
    AnalystCommentCreate,
    AnalystLoginRequest,
    AnalystUser,
    AnalystUserCreate,
    AnalystUserRoleUpdate,
    AuthSessionResponse,
    CaseListItem,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse,
)
from .parsers import parse_uploaded_payload
from .reports import build_markdown_report, build_pdf_report
from .repository import ThreatAnalysisRepository
from .service import ThreatAnalyzerService

BASE_DIR = Path(__file__).resolve().parents[2]
STATIC_DIR = BASE_DIR / "static"
service = ThreatAnalyzerService()
repository = ThreatAnalysisRepository()

app = FastAPI(
    title="AI-Powered Cybersecurity Threat Analyzer Agent",
    version="0.1.0",
    description="Analyze network logs and threat descriptions with a structured multi-agent workflow.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "x-api-token"],
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.middleware("http")
async def add_security_headers(request, call_next):  # type: ignore[no-untyped-def]
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        f"connect-src {settings.csp_connect_src}; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/auth/register", response_model=AuthSessionResponse)
def auth_register(payload: AnalystUserCreate) -> AuthSessionResponse:
    return register_user(payload)


@app.post("/auth/login", response_model=AuthSessionResponse)
def auth_login(payload: AnalystLoginRequest) -> AuthSessionResponse:
    return login_user(payload)


@app.post("/auth/logout")
def auth_logout(
    _: AnalystUser | None = Depends(get_current_user),
    __: None = Depends(logout_user),
) -> dict[str, str]:
    return {"status": "logged_out"}


@app.get("/auth/me", response_model=AnalystUser | None)
def auth_me(user: AnalystUser | None = Depends(get_current_user)) -> AnalystUser | None:
    return user


@app.get("/admin/users", response_model=list[AnalystUser])
def list_users(_: AnalystUser = Depends(require_admin_user)) -> list[AnalystUser]:
    return repository.list_users()


@app.patch("/admin/users/{user_id}/role", response_model=AnalystUser)
def update_user_role(
    user_id: int,
    payload: AnalystUserRoleUpdate,
    _: AnalystUser = Depends(require_admin_user),
) -> AnalystUser:
    return repository.update_user_role(user_id, payload.role)


@app.delete("/cases/{case_id}")
def delete_case(case_id: str, _: AnalystUser = Depends(require_admin_user)) -> dict[str, str]:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    repository.delete_case(case_id)
    return {"status": "deleted"}


@app.post("/analyze", response_model=ThreatAnalysisResponse)
def analyze(
    request: ThreatAnalysisRequest,
    _: None = Depends(require_api_token),
) -> ThreatAnalysisResponse:
    try:
        return service.analyze(request)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except Exception as exc:  # pragma: no cover
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc


@app.get("/cases", response_model=list[CaseListItem])
def list_cases(_: None = Depends(require_api_token)) -> list[CaseListItem]:
    return [CaseListItem.model_validate(asdict(item)) for item in repository.list_cases()]


@app.get("/cases/{case_id}", response_model=ThreatAnalysisResponse)
def get_case(case_id: str, _: None = Depends(require_api_token)) -> ThreatAnalysisResponse:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    _, response = record
    return response


@app.get("/cases/{case_id}/report", response_class=PlainTextResponse)
def get_case_report(case_id: str, _: None = Depends(require_api_token)) -> PlainTextResponse:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    request, response = record
    report = build_markdown_report(request, response)
    return PlainTextResponse(report, media_type="text/markdown")


@app.get("/cases/{case_id}/report.pdf")
def get_case_pdf_report(case_id: str, _: None = Depends(require_api_token)) -> Response:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    request, response = record
    pdf_bytes = build_pdf_report(request, response)
    headers = {"Content-Disposition": f'attachment; filename="{case_id}-report.pdf"'}
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)


@app.get("/cases/{case_id}/comments", response_model=list[AnalystComment])
def list_case_comments(case_id: str, _: None = Depends(require_api_token)) -> list[AnalystComment]:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return [AnalystComment.model_validate(item) for item in repository.list_comments(case_id)]


@app.post("/cases/{case_id}/comments", response_model=AnalystComment)
def create_case_comment(
    case_id: str,
    comment: AnalystCommentCreate,
    user: AnalystUser = Depends(require_authenticated_user),
) -> AnalystComment:
    record = repository.get_case(case_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    comment_id = repository.add_comment(case_id, user.full_name, comment.body)
    comments = repository.list_comments(case_id)
    created = next((item for item in comments if item["comment_id"] == comment_id), None)
    if created is None:
        raise HTTPException(status_code=500, detail="Comment could not be loaded after creation.")
    return AnalystComment.model_validate(created)


@app.post("/upload", response_model=ThreatAnalysisResponse)
async def upload_and_analyze(
    file: UploadFile = File(...),
    _: None = Depends(require_api_token),
) -> ThreatAnalysisResponse:
    try:
        payload = parse_uploaded_payload(file.filename or "upload", await file.read())
        return service.analyze(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
