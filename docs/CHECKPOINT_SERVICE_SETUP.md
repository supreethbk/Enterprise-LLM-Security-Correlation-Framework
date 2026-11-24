# Checkpoint service setup (Windows / PowerShell)

The service is a separate FastAPI application imported as `checkpoint_service.server:app`.
Its database defaults to `checkpoint_service/data/checkpoint.sqlite3` and can be overridden with
`CHECKPOINT_DB_PATH`. The API secret must be at least 32 characters/bytes.

## 1. Integration-test profile on one machine

Open PowerShell terminal A at the project root and generate a strong secret:

```powershell
$env:CHECKPOINT_API_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(48))")
$env:CHECKPOINT_DB_PATH = (Join-Path $PWD "checkpoint_service\data\checkpoint.sqlite3")
python -m uvicorn checkpoint_service.server:app --host 127.0.0.1 --port 8100
```

Keep the generated secret private. It must be present in both processes. In a second PowerShell
terminal, set the same value (do not generate a different one) and start the main API:

```powershell
$env:CHECKPOINT_MODE = "required"
$env:CHECKPOINT_SERVICE_URL = "http://127.0.0.1:8100"
$env:CHECKPOINT_API_SECRET = "<paste-the-same-secret-from-terminal-A>"
python -m uvicorn app.application.server:app --host 127.0.0.1 --port 18001
```

For the existing virtual environment, use `..\.venv\Scripts\python.exe` from the project root instead of `python`.

## 2. Local-only profile

The existing project quick start uses `CHECKPOINT_MODE=optional` without a secret. This verifies
local IAM event-store integrity but does not contact an external checkpoint service and must not be
described as external rollback resistance.

## 3. Trust boundary requirements

Running both processes on `127.0.0.1` on the same Windows host is only a local integration test.
It does not protect against an attacker who can compromise or roll back the entire host or both
processes. For meaningful external checkpoint protection, deploy the checkpoint service and its
persistent storage in an independently administered trusted failure/security domain, with
transport protection (TLS or a private authenticated channel), strict network access controls,
backups and monitoring. TLS, remote-host deployment automation and operational key management are
not implemented by this package.

Do not bind the service to `0.0.0.0` or expose it to the public internet with the supplied HTTP
configuration.
