# CTI Malware Triage Platform

Plataforma completa em Python para **Cyber Threat Intelligence (CTI)** e triagem automatizada de malware por hash **SHA-256**, integrando **FastAPI**, **VirusTotal API v3**, **LangGraph + LangChain + Gemini** (saída estruturada em JSON) e persistência local em **SQLite3**.

---

## Arquitetura

```text
Usuário ─► Site CTI Mini-TIP (cti-mini-tip.streamlit.app, aba "Triagem com IA")
        │
        ▼
  FastAPI API
  ├── GET  /                     → Portal de documentação da API (Scalar; /docs redireciona para cá)
  ├── POST /analyze/hash         → Consulta VirusTotal v3 + Agente LangGraph + Salva no SQLite3
  ├── GET  /history              → Lista histórico de análises de hash salvas
  ├── GET  /report/{hash}        → Relatório HTML limpo, profissional e imprimível (com pivô para C2)
  ├── POST /analyze/c2           → Triagem de C2 (IP/Domínio) via VT v3 + Passive DNS + LangGraph
  ├── GET  /c2/history           → Lista histórico de análises de C2 salvas
  ├── GET  /report/c2/{indicador}→ Relatório HTML de infraestrutura C2 (ASN, JARM, Passive DNS, D3FEND)
  └── GET  /health               → Healthcheck do serviço
        │
        ├──► VirusTotal API v3 (/files/{hash}, /behaviour_summary, /behaviours,
        │                       /contacted_domains, /contacted_ips, /contacted_urls)
        │
        ├──► Agente LangGraph (StateGraph)
        │      1. extract_vt_telemetry  → Normaliza JSON bruto do VirusTotal
        │      2. filter_sandbox_noise  → Identifica SO real (ex: macOS/Mach-O) e descarta
        │                                 ruídos de sandbox (ex: artefatos Windows, OCSP/DNS)
        │      3. triage_with_gemini    → Gemini via langchain-google-genai (.with_structured_output)
        │                                 gera veredito, família, IoCs, MITRE ATT&CK e MITRE D3FEND
        │      4. finalize_report       → Garante integridade dos hashes e trilha de auditoria de ruído
        │
        └──► SQLite3 (data/cti_triage.db)
```

---

## Principais Funcionalidades

- **Coleta completa no VirusTotal v3**: extrai detecções AV, tipo de arquivo (`magic`, `type_description`, `type_tag`), nomes observados, tags, comportamento de sandboxes, técnicas MITRE e relações de rede (`contacted_domains`, `contacted_ips`, `contacted_urls`, `dns_lookups`).
- **Filtragem determinística de ruído de sandbox + auditoria**: identifica automaticamente a plataforma alvo do binário (ex.: `macOS (Mach-O)`, `Linux (ELF)`, `Windows (PE)`, `Android (APK)`) e remove artefatos incompatíveis (como chaves de registro, DLLs e executáveis Windows em binários Mach-O) além de domínios/IPs benignos de telemetria e DNS público, registrando tudo em `filtered_noise`.
- **Triagem técnica com GenAI (LangGraph + Gemini)**: produz JSON estritamente validado por Pydantic (`TriageReport`) com:
  - Veredito (`malicious`, `suspicious`, `benign`, `inconclusive`), severidade e `risk_score` (0–100);
  - Atribuição da provável família de malware com nível de confiança e justificativa;
  - Mapeamento de **TTPs no MITRE ATT&CK** com evidências observadas;
  - Lista curada de **IoCs**;
  - Contramedidas acionáveis mapeadas para **MITRE D3FEND**;
  - Próximos passos para SOC / Threat Intelligence.
- **Persistência local em SQLite3**: salva todas as análises com cache por hash (com opção `force_refresh: true` para reanálise).
- **Frontend: site CTI Mini-TIP** ([cti-mini-tip.streamlit.app](https://cti-mini-tip.streamlit.app)): é a interface do usuário e consome esta API na aba "Triagem com IA". A API expõe apenas a documentação (`/docs`) e o **relatório HTML** (`/report/{hash}`), aberto a partir do site.

---

## Estrutura do Projeto

```text
meli-cti-challenge/
├── app/
│   ├── agent/
│   │   ├── graph.py          # Grafo LangGraph + integração Gemini structured output
│   │   ├── noise_filter.py   # Filtro de ruídos cross-platform e telemetria benigna
│   │   ├── prompts.py        # Prompts de especialista CTI
│   │   └── state.py          # Estado tipado do LangGraph
│   ├── services/
│   │   └── virustotal.py     # Cliente assíncrono VirusTotal API v3 + extrator
│   ├── static/
│   │   └── styles.css        # Estilos da interface web e do relatório HTML
│   ├── templates/
│   │   ├── index.html        # Frontend antigo (não usado: a interface é o site CTI Mini-TIP)
│   │   └── report.html       # Relatório HTML profissional de triagem
│   ├── config.py             # Carregamento de variáveis do .env
│   ├── database.py           # Persistência em SQLite3
│   ├── main.py               # Aplicação FastAPI e rotas
│   └── schemas.py            # Contratos Pydantic (API, VT e TriageReport)
├── tests/                    # Testes unitários com pytest e mocks (zero consumo de cota)
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Configuração do `.env`

1. Copie o arquivo de exemplo:

```bash
cp .env.example .env
```

2. Preencha suas chaves no `.env`:

```dotenv
VT_API_KEY=sua_chave_virustotal_aqui
GOOGLE_API_KEY=sua_chave_google_gemini_aqui
GEMINI_MODEL=gemini-3.5-flash-lite
DATABASE_PATH=data/cti_triage.db
VT_TIMEOUT_SECONDS=30
LOG_LEVEL=INFO
```

- **VirusTotal API Key**: gere em [virustotal.com](https://www.virustotal.com/) (perfil → API Key).
- **Google Gemini API Key**: gere no [Google AI Studio](https://aistudio.google.com/apikey).

---

## Executando Localmente

Pré-requisito: Python 3.11 ou superior.

```bash
# 1. Criar e ativar o ambiente virtual
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows (PowerShell)

# 2. Instalar dependências
pip install -r requirements.txt

# 3. Configurar o .env
cp .env.example .env
# Edite o .env com VT_API_KEY e GOOGLE_API_KEY

# 4. Iniciar o servidor FastAPI
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Acesse no navegador:
- Portal de documentação da API: `http://localhost:8000/` (Scalar, com exemplos em curl, Python e JavaScript e botão para testar). Swagger UI em `/swagger`.
- Interface do usuário: site CTI Mini-TIP, apontando `TRIAGE_API_URL` para esta API

---

## Executando com Docker

```bash
# 1. Garanta que o arquivo .env existe na raiz do projeto
cp .env.example .env
# Edite o .env com suas chaves

# 2. Build e subida do container
docker compose up --build -d

# 3. Acompanhe os logs (opcional)
docker compose logs -f
```

O banco SQLite3 é persistido automaticamente em `./data/cti_triage.db` via volume Docker.

Para encerrar:

```bash
docker compose down
```

---

## Exemplos de Uso da API

### 1. Analisar um hash SHA-256 (`POST /analyze/hash`)

```bash
curl -X POST http://localhost:8000/analyze/hash \
  -H "Content-Type: application/json" \
  -d '{
    "hash": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e",
    "force_refresh": false
  }'
```

### 2. Consultar histórico de análises (`GET /history`)

```bash
curl http://localhost:8000/history?limit=20&offset=0
```

### 3. Visualizar relatório HTML (`GET /report/{hash}`)

Abra no navegador:

```text
http://localhost:8000/report/7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e
```

### 4. Analisar infraestrutura C2 — IP ou Domínio (`POST /analyze/c2`)

```bash
curl -X POST http://localhost:8000/analyze/c2 \
  -H "Content-Type: application/json" \
  -d '{
    "indicator": "3.139.131.151",
    "force_refresh": false
  }'
```

Relatório HTML de C2:

```text
http://localhost:8000/report/c2/3.139.131.151
```

---

## Publicação no Render e integração com o site

A API pode ser publicada para que o site **CTI Mini-TIP** (cti-mini-tip.streamlit.app) a use na aba **Triagem com IA**. Assim há uma única porta de entrada: o site faz a triagem por consenso e chama esta API para a atribuição de família com LangGraph + Gemini.

```text
Navegador ─► Site (Streamlit Cloud) ─► API (Render, X-API-Key) ─► VirusTotal v3 + Gemini
```

1. No Render, crie um **Blueprint** a partir deste repositório. O arquivo `render.yaml` já descreve o serviço Docker.
2. Preencha no painel: `VT_API_KEY`, `GOOGLE_API_KEY` e `API_ACCESS_KEY` (gere com `python -c "import secrets; print(secrets.token_urlsafe(32))"`).
3. Com `API_ACCESS_KEY` definida, `POST /analyze/hash` e `POST /analyze/c2` exigem o cabeçalho `X-API-Key`. Leitura (`/health`, `/history`, `/report/...`) continua aberta, porque não consome cota.

```bash
curl -X POST https://<sua-api>.onrender.com/analyze/hash \
  -H "Content-Type: application/json" -H "X-API-Key: <chave>" \
  -d '{"hash": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"}'
```

Limites do plano gratuito: o serviço "dorme" após ~15 minutos sem uso (a primeira chamada leva até ~1 minuto) e o SQLite não persiste entre reinícios. Para uso local nada muda: sem `API_ACCESS_KEY`, a API fica aberta como antes.

---

## Executando os Testes Unitários (`pytest`)

Todos os testes usam **mocks** para VirusTotal e Gemini, garantindo execução rápida, determinística e **sem consumo de cota de API**:

```bash
pytest -v
```

Os testes cobrem:
- Cliente VirusTotal v3 (extração de detecções, comportamento, rede e tratamento de erros 404/401/429);
- Filtro de ruídos de sandbox (incluindo descarte de artefatos Windows em binários macOS/Mach-O e domínios/IPs benignos);
- Grafo LangGraph ponta a ponta com Gemini mockado e validação de saída estruturada JSON;
- Persistência e paginação no SQLite3;
- Todos os endpoints FastAPI (`/`, `/health`, `/analyze/hash`, `/history`, `/report/{hash}`).
