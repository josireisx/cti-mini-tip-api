"""FastAPI application for the CTI Malware Triage Platform."""

from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.agent.c2_graph import C2TriageAgent
from app.agent.graph import MalwareTriageAgent, TriageAgentError
from app.config import Settings, get_settings
from app.database import AnalysisRepository
from app.schemas import (
    AnalysisRecord,
    AnalyzeC2Request,
    AnalyzeHashRequest,
    C2AnalysisRecord,
    C2HistoryResponse,
    HistoryResponse,
    validate_c2_indicator,
    validate_sha256,
)
from app.services.virustotal import VirusTotalClient, VirusTotalError

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def get_repository(settings: Settings = Depends(get_settings)) -> AnalysisRepository:
    return AnalysisRepository(settings.resolved_database_path)


def get_vt_client(settings: Settings = Depends(get_settings)) -> VirusTotalClient:
    return VirusTotalClient(
        api_key=settings.vt_api_key,
        timeout=settings.vt_timeout_seconds,
    )


def get_triage_agent(settings: Settings = Depends(get_settings)) -> MalwareTriageAgent:
    return MalwareTriageAgent(
        google_api_key=settings.google_api_key,
        model_name=settings.gemini_model,
    )


def require_access_key(
    x_api_key: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> None:
    """Exige X-API-Key nas rotas que gastam cota do VirusTotal e do Gemini, quando API_ACCESS_KEY está definida."""
    expected = settings.api_access_key.strip()
    if not expected:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key.strip().encode(), expected.encode()):
        raise HTTPException(
            status_code=401,
            detail="Chave de acesso ausente ou inválida. Envie o cabeçalho X-API-Key.",
        )


def get_c2_agent(settings: Settings = Depends(get_settings)) -> C2TriageAgent:
    return C2TriageAgent(
        google_api_key=settings.google_api_key,
        model_name=settings.gemini_model,
    )


@asynccontextmanager
async def lifespan(application: FastAPI):
    settings_fn = application.dependency_overrides.get(get_settings, get_settings)
    settings = settings_fn()
    configure_logging(settings.log_level)
    repo_fn = application.dependency_overrides.get(get_repository)
    repo = repo_fn() if repo_fn is not None else AnalysisRepository(settings.resolved_database_path)
    repo.init_db()
    yield


app = FastAPI(
    title="CTI Malware Triage API",
    description=(
        "Plataforma de Threat Intelligence para triagem automatizada de hashes SHA-256 "
        "integrando VirusTotal v3, LangGraph, Gemini (MITRE ATT&CK / D3FEND) e SQLite3."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

logger = logging.getLogger(__name__)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Erro interno não tratado na API")
    return JSONResponse(
        status_code=500,
        content={"detail": f"Erro interno inesperado: {type(exc).__name__}: {exc}"},
    )


@app.get("/health", tags=["System"])
async def healthcheck() -> dict[str, str]:
    """Healthcheck endpoint for containers and orchestration."""
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse, tags=["Frontend"])
async def index_page(
    request: Request,
    repo: AnalysisRepository = Depends(get_repository),
) -> HTMLResponse:
    """Render the interactive frontend for submitting SHA-256 hashes, C2 indicators, and viewing history."""
    _, recent_items = repo.list_history(limit=20, offset=0)
    _, recent_c2_items = repo.list_c2_history(limit=20, offset=0)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "recent_items": recent_items,
            "recent_c2_items": recent_c2_items,
        },
    )


@app.post(
    "/analyze/hash",
    response_model=AnalysisRecord,
    dependencies=[Depends(require_access_key)],
    tags=["Threat Intelligence"],
    summary="Analisar um hash SHA-256 via VirusTotal v3 + Agente LangGraph/Gemini",
)
async def analyze_hash(
    payload: AnalyzeHashRequest,
    repo: AnalysisRepository = Depends(get_repository),
    vt_client: VirusTotalClient = Depends(get_vt_client),
    agent: MalwareTriageAgent = Depends(get_triage_agent),
) -> AnalysisRecord:
    """Query VirusTotal v3, execute GenAI triage via LangGraph, persist to SQLite3, and return JSON."""
    sha256 = payload.hash

    if not payload.force_refresh:
        existing = repo.get_by_hash(sha256)
        if existing is not None:
            return existing

    try:
        vt_raw = await vt_client.fetch_full_report(sha256)
    except VirusTotalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    try:
        vt_data, triage_report = await agent.run(vt_raw)
    except TriageAgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    return repo.save_analysis(
        sha256=sha256,
        vt_raw=vt_raw,
        vt_data=vt_data,
        triage_report=triage_report,
    )


@app.get(
    "/history",
    response_model=HistoryResponse,
    tags=["Threat Intelligence"],
    summary="Consultar histórico de análises salvas no SQLite3",
)
async def get_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    repo: AnalysisRepository = Depends(get_repository),
) -> HistoryResponse:
    """Return paginated history of saved malware triage analyses."""
    total, items = repo.list_history(limit=limit, offset=offset)
    return HistoryResponse(total=total, items=items)


@app.post(
    "/analyze/c2",
    response_model=C2AnalysisRecord,
    dependencies=[Depends(require_access_key)],
    tags=["C2 Infrastructure"],
    summary="Analisar um IP ou domínio suspeito de C2 via VirusTotal v3 + LangGraph/Gemini",
)
async def analyze_c2(
    payload: AnalyzeC2Request,
    repo: AnalysisRepository = Depends(get_repository),
    vt_client: VirusTotalClient = Depends(get_vt_client),
    c2_agent: C2TriageAgent = Depends(get_c2_agent),
) -> C2AnalysisRecord:
    """Query VirusTotal v3 IP/Domain intelligence + Passive DNS + communicating files and triage via LangGraph."""
    indicator_type, indicator = validate_c2_indicator(payload.indicator)

    if not payload.force_refresh:
        existing = repo.get_c2_by_indicator(indicator)
        if existing is not None:
            return existing

    try:
        vt_raw = await vt_client.fetch_c2_report(indicator, indicator_type)
    except VirusTotalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    try:
        vt_data, triage_report = await c2_agent.run(vt_raw)
    except TriageAgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    return repo.save_c2_analysis(
        indicator=indicator,
        vt_raw=vt_raw,
        vt_data=vt_data,
        triage_report=triage_report,
    )


@app.get(
    "/c2/history",
    response_model=C2HistoryResponse,
    tags=["C2 Infrastructure"],
    summary="Consultar histórico de análises de C2 (IPs e domínios) salvas no SQLite3",
)
async def get_c2_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    repo: AnalysisRepository = Depends(get_repository),
) -> C2HistoryResponse:
    """Return paginated history of saved C2 infrastructure triage analyses."""
    total, items = repo.list_c2_history(limit=limit, offset=offset)
    return C2HistoryResponse(total=total, items=items)


@app.get(
    "/report/c2/{indicator:path}",
    response_class=HTMLResponse,
    tags=["Reports"],
    summary="Renderizar relatório HTML profissional de triagem de infraestrutura C2",
)
async def render_c2_report(
    indicator: str,
    request: Request,
    repo: AnalysisRepository = Depends(get_repository),
) -> HTMLResponse:
    """Render a clean HTML C2 triage report for a previously analyzed IP or domain."""
    try:
        _, normalized = validate_c2_indicator(indicator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = repo.get_c2_by_indicator(normalized)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Nenhuma análise de C2 encontrada para '{normalized}'. "
                "Execute POST /analyze/c2 primeiro."
            ),
        )

    context: dict[str, Any] = {
        "record": record,
        "vt": record.vt_data,
        "report": record.triage_report,
    }
    return templates.TemplateResponse(
        request=request,
        name="c2_report.html",
        context=context,
    )


@app.get(
    "/report/{file_hash}",
    response_class=HTMLResponse,
    tags=["Reports"],
    summary="Renderizar relatório HTML profissional de triagem de malware",
)
async def render_report(
    file_hash: str,
    request: Request,
    repo: AnalysisRepository = Depends(get_repository),
) -> HTMLResponse:
    """Render a clean, printable HTML triage report for a previously analyzed SHA-256 hash."""
    try:
        normalized_hash = validate_sha256(file_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = repo.get_by_hash(normalized_hash)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"Nenhuma análise encontrada para o hash '{normalized_hash}'. "
                "Execute POST /analyze/hash primeiro."
            ),
        )

    context: dict[str, Any] = {
        "record": record,
        "vt": record.vt_data,
        "report": record.triage_report,
    }
    return templates.TemplateResponse(
        request=request,
        name="report.html",
        context=context,
    )
