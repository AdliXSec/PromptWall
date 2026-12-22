<#
.SYNOPSIS
    Stops PromptWall's console and backend services. Data in PostgreSQL is kept.

.PARAMETER RemoveData
    Also delete the PostgreSQL volume: every workspace, key, policy, learned pattern and
    audit log is permanently lost.

.EXAMPLE
    .\stop-all.ps1
#>
param([switch]$RemoveData)

$ErrorActionPreference = 'Continue'
Set-Location -LiteralPath $PSScriptRoot

Write-Host '==> Stopping console' -ForegroundColor Cyan
docker compose -f frontend/docker-compose.yml down

Write-Host '==> Stopping backend' -ForegroundColor Cyan
if ($RemoveData) {
    Write-Host 'Deleting the PostgreSQL volume (all PromptWall data).' -ForegroundColor Yellow
    docker compose -f backend/docker-compose.yml down -v
} else {
    docker compose -f backend/docker-compose.yml down
}

Write-Host ''
if ($RemoveData) { Write-Host 'PromptWall stopped and its data deleted.' -ForegroundColor Green }
else { Write-Host 'PromptWall stopped. Data is kept; start again with .\start-all.ps1' -ForegroundColor Green }
