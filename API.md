# AEGIS — REST API Reference Specification

All API endpoints are versioned under `/api/v1`. The interactive OpenAPI / Swagger specification is available at `http://localhost:8000/docs`.

---

## 1. Authentication & Identity (`/api/v1/auth`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Authenticate with username and password, returns JWT bearer token | Public |
| `POST` | `/api/v1/auth/refresh` | Refresh an existing JWT session | Authenticated |
| `GET` | `/api/v1/auth/me` | Retrieve profile and assigned roles of current authenticated user | Authenticated |

---

## 2. Telemetry & Ingestion (`/api/v1/events`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/events/` | Ingest and normalize a single security telemetry event (JSON) | `SECURITY_ENGINEER`, `ADMIN` |
| `POST` | `/api/v1/events/bulk` | Ingest batches up to 10,000 events via JSON array or NDJSON stream | `SECURITY_ENGINEER`, `ADMIN` |
| `GET` | `/api/v1/events/` | Query normalized security events with filtering and pagination | All Analyst Roles |
| `GET` | `/api/v1/events/{event_id}` | Retrieve full event details including raw and normalized payloads | All Analyst Roles |

---

## 3. Alerts & Correlation (`/api/v1/alerts`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/alerts/` | List alerts with filtering by severity, status, source, and host | All Analyst Roles |
| `GET` | `/api/v1/alerts/{alert_id}` | Retrieve alert details and linked detection rule metadata | All Analyst Roles |
| `GET` | `/api/v1/alerts/{alert_id}/evidence` | Retrieve raw forensic evidence events supporting the alert | All Analyst Roles |
| `PATCH`| `/api/v1/alerts/{alert_id}/status` | Update alert triage status (`NEW`, `TRIAGING`, `CLOSED`, etc.) | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` |

---

## 4. Incident Management & Q&A (`/api/v1/incidents`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/incidents/` | List correlated multi-stage security incidents | All Analyst Roles |
| `GET` | `/api/v1/incidents/{incident_id}` | Retrieve comprehensive incident dossier | All Analyst Roles |
| `GET` | `/api/v1/incidents/{incident_id}/timeline` | Retrieve chronological attack timeline events | All Analyst Roles |
| `GET` | `/api/v1/incidents/{incident_id}/graph` | Retrieve entity relationship graph (nodes & edges) | All Analyst Roles |
| `POST`| `/api/v1/incidents/{incident_id}/ask` | Submit grounded investigation query to AI Analyst | All Analyst Roles |
| `PATCH`| `/api/v1/incidents/{incident_id}/status` | Update incident workflow state and assignees | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` |
| `POST`| `/api/v1/incidents/{incident_id}/verdict` | Record final human analyst verdict & feedback | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` |

---

## 5. Autonomous Multi-Agent Investigations (`/api/v1/investigations`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/investigations/{incident_id}/start` | Launch LangGraph autonomous multi-agent state graph | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` |
| `GET` | `/api/v1/investigations/incident/{incident_id}/latest` | Retrieve latest completed investigation report | All Analyst Roles |
| `GET` | `/api/v1/investigations/{investigation_id}/trace` | Retrieve step-by-step agent execution audit trace | All Analyst Roles |

---

## 6. Response, Governance & Policy (`/api/v1/response`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/response/actions` | List proposed response actions across incidents | All Analyst Roles |
| `POST`| `/api/v1/response/incidents/{incident_id}/recommendations` | Generate policy-compliant containment recommendations | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` |
| `POST`| `/api/v1/response/actions/{action_id}/decision` | Submit human approval, rejection, or modification with token | `SOC_ANALYST` (low), `SOC_MANAGER` (high), `ADMIN` |
| `POST`| `/api/v1/response/actions/{action_id}/rollback` | Revert previously executed response action | `SOC_MANAGER`, `ADMIN` |
| `GET` | `/api/v1/response/policy/autonomy` | Inspect current operational autonomy level (0-3) | All Analyst Roles |
| `POST`| `/api/v1/response/policy/autonomy` | Modify operational autonomy level with mandatory justification | `SOC_MANAGER`, `ADMIN` |
| `GET` | `/api/v1/response/adapters/live-state` | Query status of mock EDR, Firewall, and IAM adapters | All Analyst Roles |

---

## 7. AI Security Gateway & Evaluation (`/api/v1/security`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/security/gateway/stats` | Retrieve cumulative AI Security Gateway telemetry | All Analyst Roles |
| `POST`| `/api/v1/security/gateway/inspect` | Test injection detection & sanitization on arbitrary text | All Analyst Roles |
| `GET` | `/api/v1/security/evaluation/adversarial` | Run live 18-vector adversarial testing benchmark | All Analyst Roles |
| `GET` | `/api/v1/security/evaluation/soc-comparison` | Return reproducible Baseline SOC vs. Agentic SOC metrics | All Analyst Roles |

---

## 8. Operational & Detection Metrics (`/api/v1/metrics`)

| Method | Endpoint | Description | Permitted Roles |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/metrics/soc` | Retrieve live calculated SOC metrics (MTTD, MTTR, MTT, Alert counts) | All Analyst Roles |
| `GET` | `/api/v1/metrics/evaluation` | Retrieve benchmark confusion matrix and PR-AUC scores | All Analyst Roles |
