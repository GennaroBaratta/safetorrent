# Windows PowerShell 5.1. Data arrives only on stdin. Never interpret a sample as a command.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$log = 'Microsoft-Windows-Windows Defender/Operational'

function Read-Protection {
    $mp = Get-MpComputerStatus
    $last = $mp.AntivirusSignatureLastUpdated.ToUniversalTime()
    @{
        active = ($mp.AMServiceEnabled -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled -and
            $mp.AMRunningMode -eq 'Normal' -and !$mp.DefenderSignaturesOutOfDate)
        engine = $mp.AMEngineVersion
        definitions = $mp.AntivirusSignatureVersion
        updated = $last.ToString('o')
        age = ([datetime]::UtcNow - $last).TotalSeconds
    }
}

function Read-Evidence($file, $first) {
    $xpath = "*[System[(EventRecordID > $first) and (EventID=1000 or EventID=1001 or EventID=1002 or EventID=1005 or EventID=1006 or EventID=1007 or EventID=1008 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)]]"
    try {
        $items = @(Get-WinEvent -LogName $log -FilterXPath $xpath -MaxEvents 256)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
    if ($items.Count -ge 256) { throw 'ambiguous event window' }
    foreach ($event in $items) {
        $data = @{}
        foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) {
            $data[$field.Name] = $field.'#text'
        }
        $exact = $data['Scan Resources'] -in @($file, "file:_$file")
        [pscustomobject]@{
            id = $event.Id
            record = $event.RecordId
            scan = $data['Scan ID']
            exact = ($exact -and $data['Scan Parameters Index'] -eq '3')
        }
    }
}

function Invoke-FileScan($file) {
    $before = (Get-WinEvent -LogName $log -MaxEvents 1).RecordId
    $failed = $false
    try { Start-MpScan -ScanType CustomScan -ScanPath $file -ErrorAction Stop }
    catch { $failed = $true }
    $settled = 0
    for ($i=0; $i -lt 12; $i++) {
        Start-Sleep -Milliseconds 500
        $events = @(Read-Evidence $file $before)
        if ($events.id -contains 1001 -or $failed) { $settled++ }
        if ($settled -ge 4) { break }
    }
    @{ events=$events; failed=$failed; protection=(Read-Protection) }
}

function Read-Signature($file) {
    Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'trust.cs')))
    $leaf = ''
    $rc = [NativeTrust]::Check($file, [ref]$leaf)
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    $cert = $signature.SignerCertificate
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    @{
        code=$rc.ToString('X8')
        matches=($leaf -and $leaf -eq $cert.Thumbprint)
        status=$signature.Status.ToString()
        type=$signature.SignatureType.ToString()
        publisher=$cert.Subject
        issuer=$cert.Issuer
        certificate=$cert.Thumbprint
        codeSigning=($eku -contains '1.3.6.1.5.5.7.3.3')
        timestampSigner=$signature.TimeStamperCertificate.Thumbprint
    }
}

function New-PrivateFolder($folder) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($account in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $dir = [IO.Directory]::CreateDirectory($folder,$acl)
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'unsafe staging' }
    $current = $dir.GetAccessControl()
    $section = [Security.AccessControl.AccessControlSections]::Access
    if (!$current.AreAccessRulesProtected -or $current.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
        $acl.GetSecurityDescriptorSddlForm($section) -ne $current.GetSecurityDescriptorSddlForm($section)) {
        throw 'unprotected staging'
    }
    @{private=$true}
}

function Read-Platform {
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $feature = Get-CimInstance Win32_OptionalFeature -Filter "Name='Containers-DisposableClientVM'"
    $system = Get-CimInstance Win32_ComputerSystem
    @{
        build=[int]$os.CurrentBuild
        edition=$os.EditionID
        version=$os.DisplayVersion
        interactive=([Environment]::UserInteractive -and [Diagnostics.Process]::GetCurrentProcess().SessionId -gt 0)
        hypervisor=$system.HypervisorPresent
        feature=($feature.InstallState -eq 1)
    }
}

try {
    $answer = switch ($request.action) {
        'protection' { Read-Protection }
        'scan' { Invoke-FileScan $request.path }
        'events' {
            @{events=@(Read-Evidence $request.path ([long]$request.first)); failed=$false; protection=(Read-Protection)}
        }
        'signature' { Read-Signature $request.path }
        'private' { New-PrivateFolder $request.path }
        'platform' { Read-Platform }
        'confirm' {
            if (![Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
                throw 'No interactive session'
            }
            Add-Type -AssemblyName PresentationFramework
            $choice = [Windows.MessageBox]::Show($request.path, 'SafeTorrent', 'YesNo', 'Warning', 'No')
            @{yes=($choice -eq 'Yes')}
        }
        'clipboard' { @{match=((Get-Clipboard -Raw) -ceq $request.path)} }
        default { throw 'unsupported request' }
    }
    [Console]::WriteLine(($answer | ConvertTo-Json -Depth 6 -Compress))
} catch {
    [Console]::Error.WriteLine(($_.Exception.GetType().Name + ' at line ' + $_.InvocationInfo.ScriptLineNumber))
    exit 1
}
