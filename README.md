# Enterprise LLM Security Correlation Framework

## 1. Project Overview

The Enterprise LLM Security Correlation Framework is a security monitoring and analysis prototype designed to identify and correlate multi-stage attacks targeting AI applications.

It collects security events across the AI application lifecycle, normalizes them, identifies suspicious event sequences, constructs attack graphs, assesses risk and presents security findings through a dashboard.

## 2. Architecture

Identity
  ↓
Prompt
  ↓
RAG
  ↓
LLM
  ↓
Agent / Tools
  ↓
API
  ↓
Data Movement
  ↓
Event Collection
  ↓
Normalization
  ↓
Correlation Engine
  ↓
Attack Graph
  ↓
Risk Assessment
  ↓
AI Security Analyst
  ↓
Dashboard / Report

## 3. Main Components

- Application API: FastAPI-based application interface.
- Identity and Access Management: Authentication, account management and role-based access control.
- Event Collection: Collects application and security events.
- Normalization: Converts events into a consistent representation.
- Correlation Engine: Identifies related multi-stage attack sequences.
- Attack Graph: Represents relationships between events and attack stages.
- Risk Assessment: Evaluates findings and assigns risk levels.
- AI Security Analyst: Produces security analysis and recommendations.
- Incident History: Stores and retrieves security incident records.
- Checkpoint Service: Provides external checkpoint operations for IAM event integrity.
- Dashboard: Presents security events, findings, risk information and incident history.

## 4. Technology Stack

- Python
- FastAPI
- Pydantic
- SQLite
- Streamlit
- Ollama
- Pytest

Refer to requirements.txt for the project's pinned Python dependencies.

## 5. Project Structure

    llm-security-correlation/
    ├── app/
    ├── checkpoint_service/
    ├── dashboard/
    ├── data/
    ├── docs/
    ├── tests/
    ├── .env.example
    ├── requirements.txt
    └── README.md

## 6. Environment Configuration

The .env.example file documents supported configuration variables.

The application currently reads configuration through environment variables. Creating .env.example does not automatically load environment values.

Do not commit actual secrets, authentication tokens or passwords.

Important settings include:

- CHECKPOINT_MODE
- CHECKPOINT_SERVICE_URL
- CHECKPOINT_API_SECRET
- IAM_DATABASE_PATH
- IAM_EVENT_INTEGRITY_SECRET
- IAM_SIGNING_SECRET
- OLLAMA_TIMEOUT_SECONDS

See .env.example and docs/CHECKPOINT_SERVICE_SETUP.md for configuration guidance.

## 7. Running the API

Prerequisite: Ollama running locally (`ollama serve`) with the configured model (`qwen2.5:3b` by default; `ollama pull qwen2.5:3b`).

Open PowerShell in the project root:

    powershell -ExecutionPolicy Bypass -File scripts\Start-Backend.ps1

Equivalent manual command:

    $env:CHECKPOINT_MODE = "optional"
    .\.venv\Scripts\python.exe -m uvicorn app.application.server:app --host 127.0.0.1 --port 18001

Endpoints:

- `GET /health` - process liveness only (does not contact Ollama)
- `GET /health/ollama` - live probe of Ollama and the configured model
- `POST /auth/login`, `GET /auth/me`, `POST /auth/logout`
- `POST /chat`, `GET|POST /chat/conversations`, `GET /chat/conversations/{id}/messages` (permission `app:use`)
- `POST /run` - controlled simulation of the full Identity -> Data Movement chain (`app:use`)
- `POST /analyze-events` - analyse submitted events (`security:incidents:read`)
- `GET /security/incidents[/summary|/{id}]` - incident history (`security:incidents:read`)
- `POST /admin/accounts/{user_id}/status` - suspend/restore (`accounts:suspend` / `accounts:restore`)

Interactive API documentation: http://127.0.0.1:18001/docs

Token signing: if `IAM_SIGNING_SECRET` is not set, a persistent key is created at `data/iam.sqlite3.signing.key`, so issued tokens remain valid across restarts until they expire (15 minutes). Keep this file private; it is excluded by `.gitignore`.

## 8. Running the Dashboard

Open a second PowerShell terminal in the project root:

    powershell -ExecutionPolicy Bypass -File scripts\Start-Dashboard.ps1

Open http://localhost:8501, keep the backend URL `http://127.0.0.1:18001`, and log in. Live workspaces:

- **Current Analysis** - run the controlled multi-stage / authorized scenarios through the API.
- **Employee Chat** - the monitored enterprise AI assistant (Ollama + role-filtered knowledge base).
- **Incident History** - persisted incidents (security roles only).

"Local Demo Scenarios" runs predefined scenarios in-process without the backend.

Demo accounts: `python tests/create_iam_users.py` creates missing demo accounts (employee, HR, finance, analyst, admin) and prompts for each password; nothing is stored in source code.

## 9. Running Tests

Run the complete test suite from the project root:

    .\.venv\Scripts\python.exe -m pytest -q

This includes the script-style suites (detection matrix, boundaries, realistic scenarios, robustness, analyst validation, scenario evaluation and others), which `tests/test_script_suites.py` executes as subprocesses. API tests (`tests/test_server_api.py`) use temporary databases and a fake model; they do not prove live Ollama behaviour.

Run an individual script-style suite using:

    .\.venv\Scripts\python.exe -m tests.test_detection_matrix

Use module execution from the project root so that application imports resolve correctly.

## 10. Security Considerations and Limitations

- CHECKPOINT_MODE=optional supports local-only IAM integrity operation. It does not establish external rollback protection.
- Independent checkpoint protection requires deployment in a genuinely separate trusted failure and security domain.
- The checkpoint service uses authenticated HTTP headers. The supplied service does not configure TLS; do not expose it directly to an untrusted network.
- Chat and incident SQLite stores are ordinary persistent stores, not tamper-evident logs.
- Prompt-injection phrase detection is pattern-based and is not proof of semantic attack intent. It runs before inference; with `PROMPT_INJECTION_POLICY=block` matching prompts are not sent to the model. Paraphrased or obfuscated injections can evade it.
- Retrieved documents are delivered to the model as escaped, delimited data in the user turn, not in the system role. This reduces but does not eliminate indirect prompt injection.
- The "AI Security Analyst" is deterministic and rule-based; it does not use an LLM, so its findings are reproducible and derived only from recorded evidence.
- Simulated execution scenarios do not establish that real sensitive data was accessed or transferred.
- This project is a research and development prototype, not a production SOC deployment.

Read docs/SECURITY_POSTURE.md before changing the security configuration or deployment profile.

## 11. Documentation

Additional documentation is available in the docs directory:

- CHECKPOINT_SERVICE_SETUP.md
- SECURITY_POSTURE.md
- VALIDATION.md
- FINAL_COMPLETION_REPORT.md - audit, changes, test results, checklist, demo steps
- PROJECT_REPORT.md - academic project report content
- PRESENTATION_AND_VIVA.md - slide structure, demo script and viva answers

## 12. Development and Validation

Preserve the existing application architecture and tests when making changes.

New security functionality should include corresponding regression tests.

Distinguish implemented and tested controls from planned functionality and known limitations. Do not claim protections that have not been independently validated.

