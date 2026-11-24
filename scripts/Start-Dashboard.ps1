[CmdletBinding()]
param(
    [int]$Port = 8501
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw "Project virtual environment not found: $Python"
}

Push-Location $ProjectRoot
try {
    Write-Host "Starting dashboard on http://localhost:$Port (backend URL in the sidebar: http://127.0.0.1:18001)"
    & $Python -m streamlit run dashboard/dashboard.py --server.port $Port --server.headless true
}
finally {
    Pop-Location
}
