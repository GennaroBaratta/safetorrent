[CmdletBinding()]
param(
    [ValidateSet('Fast','Fixtures','Receipt','Preflight','Native','E2E','Sandbox','StartHold','ResumeHold')]
    [string]$Mode = 'Preflight',
    [ValidatePattern('^[a-zA-Z0-9._-]+$')][string]$Distro = 'SafeTorrentLab',
    [ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if ($Mode -in @('E2E','Sandbox','StartHold','ResumeHold') -and $Distro -notlike 'SafeTorrentLab*') {
        throw 'Use an isolated SafeTorrentLab distro for live tests.'
    }
    if ($Mode -eq 'ResumeHold' -and !$RunId) { throw 'ResumeHold requires the original RunId.' }
    if (!$RunId) { $RunId = [guid]::NewGuid().ToString('N') }
    Write-Host "SafeTorrent $Mode run $RunId"
    if ($Mode -eq 'Sandbox') {
        $monitor = "SafeTorrent-$RunId"
        $query = "SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName='sample.exe'"
        Register-CimIndicationEvent -Query $query -SourceIdentifier $monitor | Out-Null
    }
    try {
        python.exe -I e2e/windows_run.py $Mode $Distro $RunId
        $code = $LASTEXITCODE
        if ($Mode -eq 'Sandbox') {
            Start-Sleep -Seconds 2
            $events = @(Get-Event -SourceIdentifier $monitor -ErrorAction SilentlyContinue)
            $reportPath = ".qa/Sandbox-$RunId.json"
            $report = Get-Content -Raw -LiteralPath $reportPath | ConvertFrom-Json
            $report | Add-Member -NotePropertyName hostSampleStarts -NotePropertyValue $events.Count
            if ($events.Count) {
                $report.cases[-1].status = 'FAIL'
                $code = 1
            }
            $report | ConvertTo-Json -Depth 30 | Set-Content -Encoding utf8 -LiteralPath $reportPath
        }
    } finally {
        if ($Mode -eq 'Sandbox') {
            Unregister-Event -SourceIdentifier $monitor
            Remove-Event -SourceIdentifier $monitor -ErrorAction SilentlyContinue
        }
    }
} finally {
    Pop-Location
}
exit $code
