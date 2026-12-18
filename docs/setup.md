# Local Setup & Development Guide

The platform can be run either using **Docker Compose** or directly on your machine (**bare-metal** with Python & Node.js).

---

## Method 1: Docker Compose (Recommended for Full Stack)

Ensure Docker Desktop is installed and running, then execute:

```bash
# 1. Clone or navigate to the workspace
cd "agentic-threat detect"

# 2. Copy the environment configuration
cp .env.example .env

# 3. Build and launch all services
docker compose up --build -d

# 4. Check container status
docker compose ps
```

Services will be available at:
- **Web UI (SOC Dashboard)**: `http://localhost:3000`
- **FastAPI Backend**: `http://localhost:8000`
- **Swagger Interactive API Docs**: `http://localhost:8000/docs`
- **PostgreSQL Database**: `localhost:5432`

---

## Method 2: Bare-Metal Local Development (Zero Docker Overhead)

### Backend Setup (Python 3.11+)

```bash
cd backend

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1
# On Linux/macOS:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run database migrations and seed default users
python -m app.db.init_db

# Start FastAPI server with live reload
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### Frontend Setup (Node.js 18+)

```bash
cd frontend

# Install dependencies
npm install

# Start Next.js development server
npm run dev
```

Visit `http://localhost:3000` in your browser.

---

## Default Seed Credentials

Upon database initialization, the following demo personas are available:

| Role | Username | Password | Notes |
|---|---|---|---|
| `ADMIN` | `admin@soc.local` | `AdminPass123!` | Full administrative capabilities |
| `SOC_ANALYST` | `analyst@soc.local` | `AnalystPass123!` | Alert triage and incident investigation |
| `SOC_MANAGER` | `manager@soc.local` | `ManagerPass123!` | Incident assignment and approval actions |
| `SECURITY_ENGINEER` | `engineer@soc.local` | `EngineerPass123!` | Telemetry ingestion and detection config |
| `AUDITOR` | `auditor@soc.local` | `AuditorPass123!` | Read-only compliance and audit logs |

---

## Running Automated Tests

```bash
cd backend
pytest -v
```
