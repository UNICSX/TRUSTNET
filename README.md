# TRUSTNET — Multi-Agent Cybersecurity Investigation Framework

TRUSTNET is an autonomous, multi-agent system that investigates suspicious
emails, hunts for threats, and triages SOC alerts. A **Coordinator** agent
plans an investigation, delegates work to specialist agents, aggregates their
findings, and produces a single executive report. A Streamlit dashboard
visualises the whole investigation live.

**Live demo:** <https://trustnet-cybersec.streamlit.app/>

> **Note:** This is an academic / demonstration project. The specialist tools
> (domain age, IP reputation, MITRE mapping, SIEM lookups, etc.) are **mocked
> heuristics** for demonstration and are not connected to live threat-intel
> feeds. It is a *defensive* security tool — it detects and analyses phishing
> and threats; it does not create them.

---

## Architecture

```
                    ┌────────────────────┐
                    │   Coordinator      │  plans, delegates, aggregates,
                    │   Agent            │  writes the executive report
                    └─────────┬──────────┘
          ┌───────────────────┼───────────────────┐
          ▼                   ▼                   ▼
  ┌───────────────┐  ┌────────────────┐  ┌──────────────────┐
  │  Phishing     │  │  Threat        │  │  SOC Alert       │
  │  Investigation│  │  Hunting       │  │  Triage          │
  │  Agent        │  │  Agent         │  │  Agent           │
  └───────────────┘  └────────────────┘  └──────────────────┘
```

Every specialist replies using a shared **Agent Communication Protocol (ACP)**
so the Coordinator can parse, merge, and reason over their outputs
consistently.

## Specialist agents

- **Phishing Investigation Agent** — analyses sender/reply-to mismatch, domain
  spoofing, typosquatting, suspicious URLs, and social-engineering language.
- **Threat Hunting Agent** — investigates IOCs: processes, network
  connections, IP reputation, startup persistence, and MITRE ATT&CK mapping.
- **SOC Alert Triage Agent** — investigates alerts: parent processes, hash
  reputation, user activity, asset criticality, and prior alerts.

## Tech stack

- **Python**
- **Groq** LLM API (`openai/gpt-oss-20b`) with tool calling, for every agent
- **Custom multi-agent orchestration**: coordinator and specialists built
  from scratch (no LangChain or CrewAI), communicating over ACP
- **Streamlit** for the live dashboard, deployed on Streamlit Community Cloud
- **FastAPI** with a static HTML/CSS/JS frontend and **Docker**, as an
  alternative deployment
- Libraries: `groq`, `streamlit`, `python-dotenv`, `fastapi`, `uvicorn`

Models are set per agent in `config.py`.

---

## Project structure

```
TRUSTNET/
├── main.py                 # CLI entry point (runs an investigation in the terminal)
├── config.py               # Models, limits, env var names
├── coordinator.py          # Coordinator orchestration
├── agent_core.py           # BaseAgent (shared agent loop)
├── acp.py / acp_prompts.py # Agent Communication Protocol
├── coordinator_prompts.py
├── phishing_agent.py / phishing_prompts.py / phishing_tool_specs.py
├── tools.py                # Phishing analysis tools
├── tool_registry.py        # Generic tool registry
├── soc/                    # SOC specialist (agent, prompts, tools, specs)
├── threat_hunter/          # Threat specialist (agent, prompts, tools, specs)
├── data/                   # Sample emails
├── Dashboard/
│   ├── app.py              # Streamlit entry point
│   ├── assets/style.css
│   ├── Components/         # Dashboard UI components
│   └── utils/api.py        # Bridges the dashboard to the coordinator
├── investigation_service.py # UI-independent investigation runner (used by the API)
├── api/server.py           # FastAPI server
├── web/                    # HTML/CSS/JS dashboard served by FastAPI
├── Dockerfile
├── requirements.txt        # Streamlit deployment
└── requirements-api.txt    # FastAPI deployment
```

---

## Getting started (local)

### 1. Clone

```bash
git clone https://github.com/UNICSX/TRUSTNET.git
cd TRUSTNET
```

### 2. Create a virtual environment

```bash
python -m venv venv
# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Add your API keys

Copy the example file and fill in your Groq key(s):

```bash
cp .env.example .env      # Windows: copy .env.example .env
```

Get a free Groq API key at <https://console.groq.com/keys>. You can reuse the
same key for all four values, or use separate keys.

```
GROQ_COORDINATOR_KEY=your_groq_key_here
GROQ_PHISHING_KEY=your_groq_key_here
GROQ_THREAT_KEY=your_groq_key_here
GROQ_SOC_KEY=your_groq_key_here
```

---

## Running

### Dashboard (recommended)

```bash
streamlit run Dashboard/app.py
```

Then open the URL Streamlit prints (usually <http://localhost:8501>).

### Web app (FastAPI, no Streamlit)

```bash
pip install -r requirements-api.txt
uvicorn api.server:app --reload
```

Open <http://localhost:8000> for the dashboard, or <http://localhost:8000/docs>
for interactive API docs.

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET`  | `/api/health` | Liveness check |
| `POST` | `/api/investigations` | Start an investigation. Body: `{"query": "..."}`. Returns `202` and a job `id` |
| `GET`  | `/api/investigations/{id}` | Poll status (`queued`, `running`, `completed`, `failed`) and get the result. Add `?include_raw=true` for the full coordinator output |
| `GET`  | `/api/investigations/{id}/report` | Download the full JSON report |

An investigation takes one to three minutes, so it runs in the background
and the client polls for the result. Investigations run **one at a time**,
because the coordinator and its shared memory are global to the process.
Others wait in a queue.

Files: `investigation_service.py` (turns coordinator output into a clean
result, with no UI code), `api/server.py` (FastAPI) and `web/` (static HTML,
CSS and JS dashboard).

Optional environment variables:

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `TRUSTNET_CORS_ORIGINS` | *(none)* | Comma-separated origins allowed to call the API, if you host a frontend elsewhere |
| `TRUSTNET_MAX_QUERY_CHARS` | `8000` | Longest accepted request |
| `TRUSTNET_MAX_QUEUED_JOBS` | `10` | Queued and running jobs allowed before new ones get `429` |
| `TRUSTNET_MAX_STORED_JOBS` | `100` | Finished jobs kept in memory |

### Command line

```bash
python main.py
```

Enter an investigation request when prompted. The final report is printed and
saved to `final_report.json`.

### Example investigation input

```
Received an email from support@micros0ft-security.com asking users to verify
their Office365 credentials immediately. The email contains the link
https://micros0ft-login-security.xyz — please investigate whether this is a
phishing campaign.
```

---

## Deploying the FastAPI web app

The included `Dockerfile` runs the API and dashboard on `$PORT` (default
8000). Set the four `GROQ_*` keys as environment variables on the host, and
never bake `.env` into the image (`.dockerignore` excludes it).

```bash
docker build -t trustnet .
docker run -p 8000:8000 --env-file .env trustnet
```

**Render** (free tier): New → Web Service → connect the repo → Runtime:
Docker → add the `GROQ_*` keys under Environment → Deploy.

**Railway / Fly.io / Google Cloud Run**: deploy from the Dockerfile the
same way, with the keys set as environment variables or secrets.

**Without Docker** (Render "Python" runtime, a VPS and similar):

- Build command: `pip install -r requirements-api.txt`
- Start command: `uvicorn api.server:app --host 0.0.0.0 --port $PORT --workers 1`

Keep **one worker** (`--workers 1`). Jobs are stored in memory, so with more
workers the polling request may reach a process that doesn't know the job.
A restart also clears jobs in progress. That's fine for a demo. For heavier
use, move jobs to Redis or a database.

---

## Deploying to Streamlit Community Cloud

1. Push this repo to GitHub (see below).
2. Go to <https://share.streamlit.io> and sign in with GitHub.
3. Click **New app**, choose this repo, and set the main file to
   `Dashboard/app.py`.
4. Under **Advanced settings**, pick a supported Python version (e.g. 3.12).
5. In the **Secrets** field, paste your keys in TOML format (top-level keys
   become environment variables, so your existing `os.getenv(...)` code works):

   ```toml
   GROQ_COORDINATOR_KEY = "your_groq_key_here"
   GROQ_PHISHING_KEY = "your_groq_key_here"
   GROQ_THREAT_KEY = "your_groq_key_here"
   GROQ_SOC_KEY = "your_groq_key_here"
   ```

6. Click **Deploy**. Share the resulting URL — no setup required on the
   viewer's side.

---

## Security

- Never commit your `.env` file or real API keys. `.gitignore` already excludes
  them.
- If a key is ever pushed by accident, rotate it immediately in the Groq
  console.
