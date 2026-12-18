"""FastAPI application for the CTI Malware Triage Platform."""

from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import APIKeyHeader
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


api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    scheme_name="APIKeyHeader",
    description="Chave de acesso enviada no cabeçalho `X-API-Key`. Exigida só nas rotas de análise.",
)


def require_access_key(
    x_api_key: str | None = Security(api_key_header),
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


API_DESCRIPTION = """
Triagem automatizada de **malware** (hash SHA-256) e de **infraestrutura de C2** (IP ou domínio).
A API consulta o VirusTotal v3, remove o ruído de sandbox e usa um agente **LangGraph** com **Gemini**
para devolver veredito, família, TTPs do MITRE ATT&CK, IoCs e mitigações do MITRE D3FEND, em JSON.
Cada análise fica gravada em SQLite e pode ser aberta como relatório HTML.

## Quem usa esta API

O site **[CTI Mini-TIP](https://cti-mini-tip.streamlit.app)** é a interface para o analista: a aba
**Triagem com IA** chama `POST /analyze/hash` e mostra o resultado. Qualquer outro sistema (SOAR, SIEM,
scripts) pode usar as mesmas rotas.

## Como a triagem funciona

| Etapa | O que faz | IA |
|---|---|---|
| Extrair | Organiza o JSON do VirusTotal: detecções, tipo de arquivo, comportamento e rede | Não |
| Filtrar | Identifica a plataforma real (ex.: macOS Mach-O) e descarta artefatos de outra plataforma e telemetria benigna | Não |
| Classificar | Gemini, com saída estruturada, define veredito, família, TTPs, IoCs e D3FEND | Sim |
| Validar | Corrige hashes, aplica a família de artefatos conhecidos e descarta códigos D3FEND fora do catálogo | Não |

## Autenticação

As rotas de análise (`POST /analyze/hash` e `POST /analyze/c2`) consomem cota paga do VirusTotal e do Gemini,
por isso exigem o cabeçalho `X-API-Key`. As rotas de leitura (`/history`, `/c2/history`, `/report/...`, `/health`)
são abertas. Para testar aqui, clique em **Authentication** e informe a chave.

## Início rápido

```bash
curl -X POST https://meli-cti-triage-api.onrender.com/analyze/hash \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: $CHAVE" \\
  -d '{"hash": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"}'
```

## Cache, limites e erros

- **Cache:** um hash já analisado volta do SQLite com `"cached": true`. Use `"force_refresh": true` para reprocessar.
- **Plano gratuito:** o serviço hiberna após cerca de 15 minutos sem uso; a primeira chamada pode levar até 1 minuto.
- **Erros:** `401` chave ausente ou inválida · `404` indicador desconhecido no VirusTotal · `422` entrada inválida ·
  `429` limite do VirusTotal · `502`/`504` falha ou demora do VirusTotal ou do Gemini. O motivo vem em `detail`.
"""

OPENAPI_TAGS = [
    {"name": "Arquivos (hash)", "description": "Triagem de arquivos por SHA-256 e histórico das análises."},
    {"name": "Infraestrutura de C2", "description": "Triagem de IPs e domínios suspeitos de comando e controle."},
    {"name": "Relatórios", "description": "Relatórios HTML prontos para leitura e impressão, gerados a partir das análises salvas."},
    {"name": "Sistema", "description": "Verificação de saúde do serviço."},
]

app = FastAPI(
    title="CTI Malware Triage API",
    description=API_DESCRIPTION,
    version="1.1.0",
    openapi_tags=OPENAPI_TAGS,
    servers=[
        {"url": "https://meli-cti-triage-api.onrender.com", "description": "Produção (Render)"},
        {"url": "http://localhost:8000", "description": "Local (Docker)"},
    ],
    docs_url="/swagger",
    redoc_url=None,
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


@app.get("/health", tags=["Sistema"], summary="Verificar se a API está no ar")
async def healthcheck() -> dict[str, str]:
    """Responde `{"status": "ok"}` quando o serviço está no ar. Útil para acordar a API no plano gratuito antes de uma demonstração."""
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def api_docs_portal(request: Request) -> HTMLResponse:
    """Portal de documentação da API. A interface para o analista é o site CTI Mini-TIP."""
    return templates.TemplateResponse(request=request, name="docs.html", context={})


@app.get("/docs", include_in_schema=False)
async def docs_alias() -> RedirectResponse:
    return RedirectResponse(url="/", status_code=307)


@app.post(
    "/analyze/hash",
    response_model=AnalysisRecord,
    dependencies=[Depends(require_access_key)],
    tags=["Arquivos (hash)"],
    summary="Analisar um arquivo (SHA-256)",
)
async def analyze_hash(
    payload: AnalyzeHashRequest,
    repo: AnalysisRepository = Depends(get_repository),
    vt_client: VirusTotalClient = Depends(get_vt_client),
    agent: MalwareTriageAgent = Depends(get_triage_agent),
) -> AnalysisRecord:
    """Consulta o VirusTotal v3, executa o agente LangGraph com Gemini e grava o resultado no SQLite.

    Devolve veredito, severidade, risco de 0 a 100, família atribuída com justificativa, TTPs do MITRE ATT&CK,
    IoCs, mitigações do MITRE D3FEND, ruídos de sandbox descartados e o link `report_url` do relatório HTML.
    Se o hash já foi analisado, volta do cache com `cached: true`; use `force_refresh: true` para reprocessar.
    Exige o cabeçalho `X-API-Key`.
    """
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
    tags=["Arquivos (hash)"],
    summary="Listar análises de arquivos",
)
async def get_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    repo: AnalysisRepository = Depends(get_repository),
) -> HistoryResponse:
    """Lista, da mais recente para a mais antiga, as análises de hash gravadas no SQLite, com paginação por `limit` e `offset`."""
    total, items = repo.list_history(limit=limit, offset=offset)
    return HistoryResponse(total=total, items=items)


@app.post(
    "/analyze/c2",
    response_model=C2AnalysisRecord,
    dependencies=[Depends(require_access_key)],
    tags=["Infraestrutura de C2"],
    summary="Analisar um IP ou domínio (C2)",
)
async def analyze_c2(
    payload: AnalyzeC2Request,
    repo: AnalysisRepository = Depends(get_repository),
    vt_client: VirusTotalClient = Depends(get_vt_client),
    c2_agent: C2TriageAgent = Depends(get_c2_agent),
) -> C2AnalysisRecord:
    """Consulta reputação, ASN, DNS passivo e arquivos que se comunicam com o indicador no VirusTotal v3 e classifica com o agente LangGraph.

    Aceita IP, domínio, URL ou valor com defang (ex.: `kys[.]li`). Indica se o endereço é infraestrutura
    compartilhada (CDN, serviços do sistema), o papel provável na campanha e pistas para pivoting.
    Exige o cabeçalho `X-API-Key`.
    """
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
    tags=["Infraestrutura de C2"],
    summary="Listar análises de C2",
)
async def get_c2_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    repo: AnalysisRepository = Depends(get_repository),
) -> C2HistoryResponse:
    """Lista as análises de IPs e domínios gravadas no SQLite, com paginação por `limit` e `offset`."""
    total, items = repo.list_c2_history(limit=limit, offset=offset)
    return C2HistoryResponse(total=total, items=items)


@app.get(
    "/report/c2/{indicator:path}",
    response_class=HTMLResponse,
    tags=["Relatórios"],
    summary="Relatório HTML de C2",
)
async def render_c2_report(
    indicator: str,
    request: Request,
    repo: AnalysisRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
) -> HTMLResponse:
    """Abre o relatório HTML de um IP ou domínio já analisado. Responde 404 se ele ainda não passou por `POST /analyze/c2`."""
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
        "site_url": settings.site_url,
    }
    return templates.TemplateResponse(
        request=request,
        name="c2_report.html",
        context=context,
    )


@app.get(
    "/report/{file_hash}",
    response_class=HTMLResponse,
    tags=["Relatórios"],
    summary="Relatório HTML de arquivo",
)
async def render_report(
    file_hash: str,
    request: Request,
    repo: AnalysisRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
) -> HTMLResponse:
    """Abre o relatório HTML, pronto para imprimir, de um hash já analisado. Responde 404 se ele ainda não passou por `POST /analyze/hash`. É o link que o site abre na aba Triagem com IA."""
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
        "site_url": settings.site_url,
    }
    return templates.TemplateResponse(
        request=request,
        name="report.html",
        context=context,
    )
