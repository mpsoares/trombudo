# PowerShell 7. Run in the main checkout. Never print secrets during startup.
#Requires -Version 7.0
[CmdletBinding()]
param([switch]$ShowPassword, [switch]$PrepareOnly)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:LOCALAPPDATA 'Tromba/OperatorUat'
$passwordFile = Join-Path $root 'password.txt'
if ($ShowPassword) {
    Get-Content -LiteralPath $passwordFile
    return
}

foreach ($folder in @('policy', 'audit')) {
    [void][IO.Directory]::CreateDirectory((Join-Path $root $folder))
}
foreach ($file in @($passwordFile, (Join-Path $root 'reader.txt'))) {
    if (!(Test-Path -LiteralPath $file)) {
        $bytes = [byte[]]::new(24)
        [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        [IO.File]::WriteAllText($file, [Convert]::ToBase64String($bytes))
    }
}
$policy = Join-Path $root 'policy/policy.json'
if (!(Test-Path -LiteralPath $policy)) {
    $initial = @{
        schemaVersion = 1
        installation = 'local'
        revision = 1
        displayName = 'Local portal'
        plan = 'Professional'
        modules = @('sla','war-room','watchlist','ai-review','ai-fix','ai-triage','reports','integrations')
    }
    [IO.File]::WriteAllText($policy, ($initial | ConvertTo-Json))
}
$env:OPERATOR_LOCAL_DIR = $root
$env:OPERATOR_QUOTA_READ_KEY = [IO.File]::ReadAllText((Join-Path $root 'reader.txt')).Trim()
if ($PrepareOnly) { return }
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    docker compose -f docker-compose.yml -f deploy/compose.operator-local.yml --profile operator up -d --build --wait backend frontend operator
    if ($LASTEXITCODE) { throw 'Local Operator startup failed.' }
    docker compose -f docker-compose.yml -f deploy/compose.operator-local.yml --profile operator port operator 8080
    Write-Host 'Use ./deploy/start-local-operator.ps1 -ShowPassword to view your local password.'
} finally {
    Pop-Location
}
