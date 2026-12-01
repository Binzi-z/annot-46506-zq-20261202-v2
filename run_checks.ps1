# Cabin isolation rule auditor - one-click Windows check
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File .\run_checks.ps1
# NOTE: keep this file ASCII-only so Windows PowerShell 5.1 parses it
#       regardless of the system ANSI code page.
$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
Set-Location -Path $PSScriptRoot

Write-Host '== [1/4] Build deterministic fixtures (rules/ and tables/) =='
python -m auditor build-fixtures
if ($LASTEXITCODE -ne 0) { throw 'build-fixtures failed' }

Write-Host '== [2/4] End-to-end audit (exhaustive + w32 samples + proofs + change log) =='
python -m auditor run
if ($LASTEXITCODE -ne 0) { throw 'auditor run reported failed checks' }

Write-Host '== [3/4] unittest suite =='
python -m unittest discover -s tests
if ($LASTEXITCODE -ne 0) { throw 'unit tests failed' }

Write-Host '== [4/4] Independent small interpreter replays all three proofs =='
foreach ($p in @(
    'artifacts/proof_w8.json',
    'artifacts/proof_chain_w8.json',
    'artifacts/proof_w32.json'
)) {
    python -m auditor.replay $p
    if ($LASTEXITCODE -ne 0) { throw "proof replay failed: $p" }
}

Write-Host ''
Write-Host 'ALL CHECKS OK: audit, tests and proof replays all passed.'
