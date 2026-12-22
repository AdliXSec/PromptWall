<#
.SYNOPSIS
    Starts PromptWall: the backend service (API + PostgreSQL) and the console service.

.DESCRIPTION
    Each service lives in its own folder with its own Dockerfile, docker-compose.yml and .env:
      backend\   API, OpenAI-compatible proxy and PostgreSQL   (config: backend\.env)
      frontend\  web console (nginx)                           (config: frontend\.env)
    Missing .env files are created from .env.example; an empty ADMIN_API_KEY or
    POSTGRES_PASSWORD is generated. Existing values are never replaced.

.PARAMETER NoBuild
    Start the existing images without rebuilding them.

.EXAMPLE
    .\start-all.ps1
#>
param([switch]$NoBuild)

$ErrorActionPreference = 'Continue'   # native commands report failures through $LASTEXITCODE
Set-Location -LiteralPath $PSScriptRoot
$Network = 'promptwall'

function Write-Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

function Stop-WithError([string]$Text) {
    Write-Host "ERROR: $Text" -ForegroundColor Red
    exit 1
}

function New-Secret([int]$Bytes = 32, [switch]$Hex) {
    $buffer = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer)
    $rng.Dispose()
    if ($Hex) { return -join ($buffer | ForEach-Object { $_.ToString('x2') }) }
    return [Convert]::ToBase64String($buffer).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-EnvValue([string]$Path, [string]$Name) {
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match "^\s*$Name\s*=(.*)$") { return $Matches[1].Trim() }
    }
    return ''
}

function Set-EnvValue([string]$Path, [string]$Name, [string]$Value) {
    $found = $false
    $lines = foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match "^\s*$Name\s*=") { $found = $true; "$Name=$Value" } else { $line }
    }
    if (-not $found) { $lines = @($lines) + "$Name=$Value" }
    $full = (Resolve-Path -LiteralPath $Path).Path
    [System.IO.File]::WriteAllLines($full, [string[]]$lines, (New-Object System.Text.UTF8Encoding $false))
}

function Initialize-EnvFile([string]$ServiceDir) {
    $envFile = Join-Path $ServiceDir '.env'
    if (-not (Test-Path -LiteralPath $envFile)) {
        Copy-Item -LiteralPath (Join-Path $ServiceDir '.env.example') -Destination $envFile
        Write-Host "    created $envFile from .env.example"
    }
    return $envFile
}

function Start-PromptWallService([string]$ServiceDir, [string]$Label) {
    Write-Step "Starting $Label"
    $composeArgs = @('compose', '-f', (Join-Path $ServiceDir 'docker-compose.yml'), 'up', '-d', '--wait')
    if (-not $NoBuild) { $composeArgs += '--build' }
    & docker @composeArgs
    if ($LASTEXITCODE -ne 0) {
        Stop-WithError "$Label did not start. Logs: docker compose -f $ServiceDir\docker-compose.yml logs"
    }
}

# --- 1. Docker ---------------------------------------------------------------------
Write-Step 'Checking Docker'
docker info --format '{{.ServerVersion}}' > $null 2> $null
if ($LASTEXITCODE -ne 0) { Stop-WithError 'Docker is not running. Start Docker Desktop and run this script again.' }

# --- 2. Configuration -----------------------------------------------------------------
Write-Step 'Checking configuration'
$backendEnv = Initialize-EnvFile 'backend'
$frontendEnv = Initialize-EnvFile 'frontend'
if (-not (Get-EnvValue $backendEnv 'ADMIN_API_KEY')) {
    Set-EnvValue $backendEnv 'ADMIN_API_KEY' (New-Secret 32)
    Write-Host '    generated ADMIN_API_KEY in backend\.env'
}
if (-not (Get-EnvValue $backendEnv 'POSTGRES_PASSWORD')) {
    Set-EnvValue $backendEnv 'POSTGRES_PASSWORD' (New-Secret 24 -Hex)
    Write-Host '    generated POSTGRES_PASSWORD in backend\.env'
}

# --- 3. Shared network ------------------------------------------------------------------
docker network inspect $Network > $null 2> $null
if ($LASTEXITCODE -ne 0) {
    Write-Step "Creating Docker network '$Network'"
    docker network create $Network > $null
    if ($LASTEXITCODE -ne 0) { Stop-WithError "Could not create the Docker network '$Network'." }
}

# --- 4. Services (backend first: the console forwards to it) ------------------------------
Start-PromptWallService 'backend' 'backend (API + PostgreSQL)'
Start-PromptWallService 'frontend' 'console'

# --- 5. Summary -------------------------------------------------------------------------
$consolePort = Get-EnvValue $frontendEnv 'CONSOLE_PORT'; if (-not $consolePort) { $consolePort = '8088' }
$backendPort = Get-EnvValue $backendEnv 'BACKEND_PORT'; if (-not $backendPort) { $backendPort = '8000' }
$adminKey = Get-EnvValue $backendEnv 'ADMIN_API_KEY'

Write-Host ''
Write-Host 'PromptWall is running' -ForegroundColor Green
Write-Host "  Console     http://localhost:$consolePort"
Write-Host "  API / proxy http://localhost:$backendPort   (docs: http://localhost:$backendPort/docs)"
if ((Get-EnvValue $backendEnv 'MULTI_TENANT') -eq 'true') {
    Write-Host '  Mode        hosted (SaaS): customers sign up for their own workspace'
    Write-Host "  Sign-up     http://localhost:$consolePort/#/signup"
    Write-Host "  Operator key $adminKey"
    Write-Host '              (backend\.env ADMIN_API_KEY: manages workspaces via /api/v1/platform/...,'
    Write-Host '               it cannot open a workspace console; sign in there with a pw_admin_ key)'
} else {
    Write-Host '  Mode        self-hosted: one workspace'
    Write-Host "  Admin key   $adminKey"
    Write-Host '              (from backend\.env; paste it into the console when asked)'
}
Write-Host ''
Write-Host 'Stop with .\stop-all.ps1'
