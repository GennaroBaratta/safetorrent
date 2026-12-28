[CmdletBinding()]
param(
    [ValidateSet('Fast','Fixtures','Preflight','Native','E2E','Sandbox','StartHold','ResumeHold')]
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
    python.exe -I e2e/windows_run.py $Mode $Distro $RunId
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
