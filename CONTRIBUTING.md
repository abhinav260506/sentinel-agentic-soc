# Contributing to AEGIS

Thank you for contributing to AEGIS (Agentic Engine for Intelligent Security Investigation and Response). AEGIS is a safety-critical cybersecurity engineering platform.

---

## 1. Development Principles & Code Standards

1. **Security Invariant**: Never introduce shell execution primitives (`exec`, `system`, `subprocess`) into agent workflows or tools.
2. **Database Invariant**: Never accept or execute raw SQL strings from agents or untrusted input. Use SQLAlchemy ORM with bound parameters.
3. **Evidence-First Invariant**: Never permit agents or models to return claims without supporting telemetry evidence IDs.
4. **Zero Fabrication**: Benchmark numbers, confusion matrices, and detection rates must be derived from reproducible experiments.
5. **Typed Interfaces**:
   - Python: Strict type hints with Pydantic v2 schemas.
   - Frontend: Strict TypeScript with `strict: true` in `tsconfig.json`.

---

## 2. Local Development Setup

```bash
# Backend Setup
cd backend
python -m venv .venv
source .venv/bin/activate  # Or .venv\Scripts\activate on Windows
pip install -r requirements.txt

# Frontend Setup
cd ../frontend
npm install
npm run dev
```

---

## 3. Mandatory Pre-Commit Validation

Before submitting a Pull Request, all automated validation suites must pass with zero errors:

```bash
# 1. Run backend unit, integration, and security regression tests
cd backend
python -m pytest tests/test_phase*.py -v

# 2. Run the live 18-vector adversarial verification script
python tests/verify_phase9_live.py

# 3. Run frontend TypeScript compiler verification
cd ../frontend
npx tsc --noEmit
```

---

## 4. Pull Request Workflow

1. Fork the repository and create a feature branch (`git checkout -b feature/sigma-rule-enhancement`).
2. Implement your changes adhering to existing architectural layers.
3. Add corresponding unit and integration tests in `backend/tests/`.
4. Ensure all CI checks pass.
5. Submit your PR with a clear summary of changes, threat model impact, and verification steps.
