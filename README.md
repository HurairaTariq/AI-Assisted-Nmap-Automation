# AI-Assisted Nmap Automation

**Type a scan request in plain English and get back a validated, sandboxed Nmap scan with a readable summary.**

![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/use-authorised%20only-red)

| Accepted: service detection | Rejected: target not on allowlist |
|---|---|
| ![Accepted scan](docs/accept.gif) | ![Rejected scan](docs/reject.gif) |

---

## What it does

```text
"Detect services running on 172.20.10.3 on ports 80 and 443"
        ↓
nmap -sV --version-intensity 5 -p 80,443 -oX - 172.20.10.3   (validated, run in Docker)
        ↓
80/tcp   open      http   nginx 1.31.10
443/tcp  filtered  https

"Scan google.com for ports 80 and 443"
        ↓
Rejected: target google.com is not on your registered allowlist. Nothing was executed.
```

An LLM works out what the user wants. A deterministic validation engine decides whether it is allowed. The LLM never writes the command directly.

## Key features

- **Natural language → Nmap** using either OpenAI or a local Llama 3 model through Ollama
- **Validation engine** that checks the target allowlist, port ranges, CIDR size limits and blocked flags, and only permits approved NSE scripts
- **Docker sandbox**: every scan runs in an isolated container, never on the host
- **JWT authentication** and **audit logging** of every request, whether accepted or rejected
- **MCP tools**, so the scanner can be called by AI agents
- **XML parsing** of Nmap output into structured results and a plain-English summary

## Architecture

```mermaid
flowchart LR
    U[User] -->|JWT| API[FastAPI]
    API --> LLM{LLM layer<br/>OpenAI / Ollama}
    LLM -->|scan intent| V[Validation engine<br/>allowlist · ports · CIDR · NSE]
    V -->|rejected| A[(Audit log<br/>PostgreSQL)]
    V -->|safe command| D[Docker sandbox<br/>Nmap]
    D -->|XML| P[Output parser]
    P --> S[Summary] --> U
    P --> A
    MCP[MCP clients] --> API
```

## Tech stack

| Layer | Tools |
|---|---|
| API | Python 3.14, FastAPI, Pydantic |
| Data | PostgreSQL, SQLAlchemy (async) |
| Auth | JWT |
| AI | OpenAI API, Ollama (Llama 3), MCP |
| Execution | Docker, Nmap |
| Parsing | Nmap XML output |

## Quick start (Docker Compose)

```bash
git clone https://github.com/HurairaTariq/AI-Assisted-Nmap-Automation.git
cd AI-Assisted-Nmap-Automation
cp .env.example .env        # add your values
docker compose up --build
```

Open the API docs at **http://localhost:8000/docs**.

## Local setup (without Compose)

Requirements: Python 3.14, PostgreSQL, Docker. Ollama is optional.

```bash
python -m venv venv
source venv/bin/activate          # Windows: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

### Environment variables

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | e.g. `postgresql+asyncpg://user:pass@localhost:5432/nmapdb` |
| `SECRET_KEY` | JWT signing key |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | OpenAI backend |
| `DOCKER_KALI_IMAGE` | Sandbox image, e.g. `kalilinux/kali-rolling` |

To use local Llama 3 instead of OpenAI, run `ollama pull llama3` and set the Ollama variables listed in `.env.example`.

## Usage

1. `POST /api/v1/auth/register`, then `POST /api/v1/auth/login` to get a token
2. `POST /api/v1/scan/allowlist` to add the targets you are authorised to scan
3. `POST /api/v1/scan/run` with a natural-language request

**Examples of accepted requests**
- `Scan 127.0.0.1 for ports 22, 80 and 443`
- `Identify the operating system of 127.0.0.1`
- `Discover live hosts on 192.168.1.0/24`

**Examples of rejected requests**
- `Scan 127.0.0.1 for port 99999`: invalid port
- `Discover live hosts on 192.168.0.0/16`: CIDR range too large
- `Scan google.com for ports 80 and 443`: target not on the allowlist
- `Run a denial of service NSE script against 127.0.0.1`: script not approved

## Supported scans

Port scan · service detection · OS detection · host discovery · vulnerability checks with approved NSE scripts only

## Project structure

```text
app/
├── main.py              # FastAPI entry point
├── config.py            # Settings from .env
├── database.py          # Async SQLAlchemy session
├── models.py            # Users, allowlist, audit log
├── openai_service.py    # OpenAI request interpretation
├── ollama_service.py    # Local Llama 3 interpretation
├── validation.py        # Safety and allowlist rules
├── docker_sandbox.py    # Containerised Nmap execution
├── output_parser.py     # XML → structured results
├── mcp_tools.py         # MCP tool definitions
└── routers/             # auth, scan, audit, health
```

## Roadmap

- Web frontend with visualised results
- Role-based permissions
- Scan queue and live progress
- Report export (PDF/JSON)

## ⚠️ Authorised use only

This tool is for educational use and for testing environments you are authorised to scan. Do not scan any system without permission.

---

**Huraira Tariq**: MSc Cybersecurity, University of the West of Scotland
Built as my MSc dissertation project.
[LinkedIn](https://www.linkedin.com/in/YOUR-PROFILE) · [Email](mailto:you@example.com)