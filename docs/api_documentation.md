# API Documentation: v1 Specification

Base URL: `/api/v1`

All API endpoints (except public health checks and login) require an HTTP Bearer JWT token in the `Authorization` header:
```
Authorization: Bearer <access_token>
```

---

## 1. System & Health Endpoints

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `GET` | `/healthz` | Public | Liveness probe (returns 200 if process running) |
| `GET` | `/readyz` | Public | Readiness probe (verifies database connectivity) |
| `GET` | `/api/v1/health` | Public | Detailed system health with timestamp & version |

---

## 2. Authentication & Identity

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | Public | Authenticate with username/password, returns JWT access token |
| `GET` | `/api/v1/auth/me` | Authenticated | Retrieve current user profile and assigned roles |
| `POST` | `/api/v1/auth/refresh` | Authenticated | Refresh current access token |

---

## 3. User Management (`ADMIN` only)

| Method | Endpoint | Required Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/users` | `ADMIN` | List all users with pagination and role filters |
| `POST` | `/api/v1/users` | `ADMIN` | Create a new user and assign roles |
| `GET` | `/api/v1/users/{id}` | `ADMIN` | Retrieve user details |
| `PUT` | `/api/v1/users/{id}` | `ADMIN` | Update user status or assign new roles |
| `DELETE` | `/api/v1/users/{id}` | `ADMIN` | Deactivate/delete a user |

---

## 4. Telemetry & Security Events

| Method | Endpoint | Required Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/events/ingest` | `SECURITY_ENGINEER`, `ADMIN` | Ingest batch of normalized or raw security events |
| `GET` | `/api/v1/events` | `SOC_ANALYST`, `SOC_MANAGER`, `SECURITY_ENGINEER`, `ADMIN` | Search & query security events with filters |
| `GET` | `/api/v1/events/{id}` | `SOC_ANALYST`, `SOC_MANAGER`, `SECURITY_ENGINEER`, `ADMIN` | Get full event details including raw log payload |

---

## 5. Alerts & Incidents

| Method | Endpoint | Required Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/alerts` | `SOC_ANALYST`, `SOC_MANAGER`, `SECURITY_ENGINEER`, `ADMIN` | List generated alerts with severity & status filters |
| `GET` | `/api/v1/alerts/{id}` | `SOC_ANALYST`, `SOC_MANAGER`, `SECURITY_ENGINEER`, `ADMIN` | Get single alert details |
| `GET` | `/api/v1/incidents` | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN`, `AUDITOR` | List correlated security incidents |
| `POST` | `/api/v1/incidents` | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` | Manually or programmatically create an incident |
| `GET` | `/api/v1/incidents/{id}` | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN`, `AUDITOR` | Retrieve incident details, timeline, and blast radius |
| `PATCH` | `/api/v1/incidents/{id}` | `SOC_ANALYST`, `SOC_MANAGER`, `ADMIN` | Update incident status, severity, or assignee |

---

## 6. Audit Logging

| Method | Endpoint | Required Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/audit` | `AUDITOR`, `ADMIN`, `SOC_MANAGER` | Query immutable audit trail logs |

---

## 7. Standard Error Response

```json
{
  "error": {
    "code": "PERMISSION_DENIED",
    "message": "User does not possess required role(s) for this action",
    "details": ["Required: SOC_MANAGER or ADMIN"],
    "request_id": "c7a88d18-3a52-473c-99c5-6b5832a884f1"
  }
}
```
