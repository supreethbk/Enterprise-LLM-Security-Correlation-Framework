[CmdletBinding()]
param(
    [string]$ProjectRoot = "D:\Supreeth\llm-security-correlation"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ProjectRoot -PathType Container)) {
    throw "Project directory not found: $ProjectRoot"
}

$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path

Push-Location $ProjectRoot

try {
    $VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

    if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
        throw "Project virtual environment Python not found: $VenvPython"
    }

    Write-Host "Project: $ProjectRoot"
    Write-Host "Python: $VenvPython"
    Write-Host "`nStarting complete test suite..." -ForegroundColor Cyan

    & $VenvPython -m pytest -q

    $TestExitCode = $LASTEXITCODE

    if ($TestExitCode -ne 0) {
        throw "Test suite failed. Exit code: $TestExitCode"
    }

    Write-Host "`nAll tests passed successfully." -ForegroundColor Green
}
finally {
    Pop-Location
}
