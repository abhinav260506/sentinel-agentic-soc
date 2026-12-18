# AEGIS — Production Deployment & Infrastructure Guide

## 1. Local & Containerized Deployment (Docker Compose)

The recommended method for local testing, demonstration, and standard deployment is **Docker Compose**.

### Prerequisites
- Docker Engine 24.0+
- Docker Compose v2.20+
- 4 CPU Cores, 8 GB RAM minimum

### Quick Start
```bash
# Clone the repository
git clone https://github.com/aegis-soc/aegis.git
cd aegis

# Copy example environment configuration
cp .env.example .env

# Build and start all services
docker compose up --build -d
```

### Services Started
- **`aegis-web`**: Next.js 14 SOC Web Console (`http://localhost:3000`).
- **`aegis-api`**: FastAPI Backend & Agent Runtime (`http://localhost:8000`).
- **`aegis-db`**: PostgreSQL with pgvector extension (`localhost:5432`).

---

## 2. Air-Gapped & Offline Sovereign Mode

AEGIS is designed to operate in completely disconnected or air-gapped sovereign environments without any external internet dependency:
1. **Local LLM Provider**: Configure `LLM_PROVIDER=deterministic` (or `ollama` with a locally pulled model like `llama3.1:8b`).
2. **Local Threat Intelligence**: Uses the built-in synthetic indicator database; external VirusTotal or OTX lookups are disabled by default.
3. **Local Vector Search**: In-memory dense cosine indexing or local pgvector instance.

---

## 3. Environment Variables Reference

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./threat_detect.db` | PostgreSQL or SQLite connection string |
| `JWT_SECRET` | `generate-with-openssl-rand-hex-32` | 256-bit secret for signing analyst session tokens |
| `LLM_PROVIDER` | `deterministic` | Provider choice: `deterministic`, `gemini`, `ollama` |
| `GEMINI_API_KEY` | *(Optional)* | Google Gemini API key (only needed if using Gemini) |
| `AUTONOMY_LEVEL` | `LEVEL_2_HUMAN_APPROVAL` | Default baseline operating autonomy level (0 to 3) |
| `LOG_LEVEL` | `INFO` | Structured JSON log verbosity (`DEBUG`, `INFO`, `WARNING`) |

---

## 4. Kubernetes Transition Strategy

For enterprise deployments exceeding 10,000 events/sec, AEGIS services map cleanly to Kubernetes workloads:
- **`aegis-api` Deployment**: Stateless horizontal pod autoscaler (HPA) targeting CPU > 70%.
- **`aegis-worker` Deployment**: Celery / Redis event consumer pods for background ingestion queues.
- **`aegis-web` Deployment**: Next.js static asset and SSR replica pods.
- **`aegis-postgres` StatefulSet**: Clustered PostgreSQL with pgvector and persistent volume claims.
