# Security Assumptions & Threat Model

## 1. Core Threat Model

### Principle of Untrusted Telemetry
- All incoming security logs, events, process names, command-line arguments, usernames, and domains are treated as **untrusted data**.
- No event field is ever concatenated directly into SQL queries (SQLAlchemy ORM with parameterized queries is enforced everywhere).
- No event field or LLM response is ever directly passed to shell commands, sub-processes, or OS-level execution.

### Principle of Least Privilege
- API endpoints strictly enforce role authorization via the `require_roles` dependency.
- Destructive containment actions (e.g., host isolation, credential revocation) cannot be triggered automatically by AI agents without explicit human approval (Human-in-the-Loop policy gate).
- Read-only users (`AUDITOR`) are cryptographically and logically prohibited from altering incident states or telemetry records.

### LLM Containment & Guardrails
- LLMs are utilized strictly for **evidence analysis, summarization, hypothesis evaluation, and scoring recommendations**.
- LLMs do NOT execute detection rules or database queries directly.
- Provider interfaces (`LLMProvider`) enforce structured Pydantic schemas on all model outputs. Malformed outputs from models are rejected before reaching downstream state.

---

## 2. Cryptography & Secrets Management
- **Passwords**: Hashed with `bcrypt` using salted hashes (work factor 12).
- **JWT**: Signed using HMAC-SHA256 with strong secrets (`SECRET_KEY`).
- **Audit Trails**: Every authenticated state mutation logs the user identity, client IP, action, resource, timestamp, and HTTP `request_id`.
