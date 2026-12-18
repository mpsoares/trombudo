# Run the template's actual scan step offline, without the Azure publishing steps.
param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
$root = [System.IO.Directory]::CreateTempSubdirectory('tromba-azure-').FullName
$template = Get-Content -Raw (Join-Path $PSScriptRoot 'tromba-scan.yml')
$end = $template.IndexOf("    displayName: 'Tromba: scan'")
$marker = '  - pwsh: |'
$start = $template.LastIndexOf($marker, $end) + $marker.Length
$script = Join-Path $root 'scan.ps1'
Set-Content -LiteralPath $script -Value $template.Substring($start, $end - $start)

$fixtures = Join-Path $PSScriptRoot '../../tests/Tromba.Tests/Fixtures'
$env:TROMBA_EXE = (Get-Command $Executable -CommandType Application).Source
$env:TROMBA_TARGET = Join-Path $fixtures 'mixed/web'
$env:TROMBA_SOURCES = 'local:' + (Join-Path $fixtures 'advisories')
$env:TROMBA_ENRICH = 'none'
$env:TROMBA_FAIL_ON = 'high'
$env:TROMBA_COMMENT_FORMAT = 'pr-comment'
$env:TROMBA_CACHE = 'False'
$env:TROMBA_NEW_ONLY = 'True'

function Invoke-TemplateScan([string]$Name, [int]$ExpectedCode) {
    $env:TROMBA_OUT = Join-Path $root $Name
    New-Item -ItemType Directory -Path (Join-Path $env:TROMBA_OUT 'sarif') -Force | Out-Null
    $log = pwsh -NoProfile -File $script
    if ($LASTEXITCODE -ne 0 -or $log -notcontains "##vso[task.setvariable variable=TROMBA_EXIT_CODE]$ExpectedCode") {
        throw "Unexpected gate for $Name. $log"
    }
    Get-Content -Raw (Join-Path $env:TROMBA_OUT 'tromba.json') | ConvertFrom-Json
}

$env:TROMBA_BASELINE = ''
$env:TROMBA_EXTRA_ARGS = '["--severity","critical","--no-cache"]'
# Gate blockers bypass display filters, so gate on critical to keep the view critical-only.
$env:TROMBA_FAIL_ON = 'critical'
$first = Invoke-TemplateScan 'filtered' 1
$env:TROMBA_FAIL_ON = 'high'
if ($first.findings.Count -ne 3 -or $first.metadata.reportView.kind -ne 'full') { throw 'Incomplete JSON baseline' }
$sarif = Get-Content -Raw (Join-Path $env:TROMBA_OUT 'sarif/tromba.sarif') | ConvertFrom-Json
if ($sarif.runs[0].results.Count -ne 1) { throw 'SARIF lost the severity filter' }
foreach ($file in 'tromba.html', 'comment.md') {
    if ((Get-Content -Raw (Join-Path $env:TROMBA_OUT $file)) -notmatch '1 of 3 active findings') {
        throw "$file lost the severity filter"
    }
}

$env:TROMBA_BASELINE = Join-Path $env:TROMBA_OUT 'tromba.json'
$env:TROMBA_EXTRA_ARGS = '["--no-cache"]'
$next = Invoke-TemplateScan 'unfiltered' 0
if ($next.baselineSummary.existing -ne 3 -or $next.baselineSummary.new -ne 0) { throw 'Incorrect baseline delta' }
Write-Host 'Azure scan passed with filtered outputs and a reusable full baseline.'
