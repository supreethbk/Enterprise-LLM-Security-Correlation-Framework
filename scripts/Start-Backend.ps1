[CmdletBinding()]
param(
    [int]$Port = 18001,
    [ValidateSet("block", "monitor")]
    [string]$PromptInjectionPolicy = "block"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw "Project virtual environment not found: $Python"
}

# Local development profile. External checkpointing stays optional unless
# CHECKPOINT_API_SECRET is configured (see docs/CHECKPOINT_SERVICE_SETUP.md).
if (-not $env:CHECKPOINT_MODE) { $env:CHECKPOINT_MODE = "optional" }
$env:PROMPT_INJECTION_POLICY = $PromptInjectionPolicy

try {
    $tags = Invoke-RestMethod "http://127.0.0.1:11434/api/tags" -TimeoutSec 3
    Write-Host "Ollama models: $(($tags.models | ForEach-Object { $_.name }) -join ', ')"
}
catch {
    Write-Warning "Ollama is not reachable. Chat will return HTTP 503 until it is started ('ollama serve')."
}

Push-Location $ProjectRoot
try {
    Write-Host "Starting API on http://127.0.0.1:$Port (docs: /docs, policy: $PromptInjectionPolicy)"
    & $Python -m uvicorn app.application.server:app --host 127.0.0.1 --port $Port
}
finally {
    Pop-Location
}
