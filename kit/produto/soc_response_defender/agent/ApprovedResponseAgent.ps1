# SOC Response Actions for Microsoft Defender - response agent (Windows PowerShell 5.1).
# Copyright 2026 SOTEEERO. Licensed under the Apache License, Version 2.0 (see LICENSE.txt in the app).
#
# Every minute (scheduled task) it reads the APPROVED requests addressed to this host from the KV Store
# collection approved_response_requests of the app (only approvers can write there; agents can only read),
# executes them with guardrails and writes the result with its own HEC token
# (sourcetype approved_response:result). It never reads requests from the index, where anyone
# with access to receivers/simple could write.
# It never executes a request twice and never runs an action that is not enabled for its role.
#
#   Identity role: disable_user, enable_user   (Active Directory; RSAT ActiveDirectory module)
#     - only accounts inside the allowed OUs (AllowedOu)
#     - never built-in or protected accounts (RID 500/501/502, krbtgt, adminCount=1, names in config)
#     - never members of privileged groups (checked by SID, so it works in any language)
#   Endpoint role: quarantine_file, restore_file
#     - only paths that match the allow list (AllowedPathRegex; default: C:\Users\<user>\Downloads\<file>)
#     - Microsoft Defender scan first (when available); if not detected, moves the file to the quarantine folder
#     - restore only files this agent quarantined, with SHA-256 check, never overwriting
#
# Least privilege: one Splunk user per agent with only the approved_response_agent role (search only,
# only the mailbox index) and one HEC token per agent (only the mailbox index). Identity role: run the
# task as a gMSA that can only write userAccountControl in the allowed OUs (Prepare-IdentityAgent.ps1).
#
# Install (as administrator; asks for the Splunk user, password and HEC token and stores them with DPAPI):
#   .\ApprovedResponseAgent.ps1 -Install -Role Identity -SplunkApiUrl https://splunk.example.com:8089 `
#       -HecUrl https://splunk.example.com:8088 -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' -RunAs 'EXAMPLE\gmsa-resp$'
#   .\ApprovedResponseAgent.ps1 -Install -Role Endpoint -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://splunk.example.com:8088
# Options: -Index (default approved_response), -AgentName (default the computer name), -QuarantineDir,
#   -AllowedPathRegex, -ProtectedAccount, -SkipCertificateCheck (test labs with self-signed certificates only),
#   -KeepCredential (upgrade or reinstall without typing the credentials again, when agent.cred already exists),
#   -CredentialFile <path> (unattended install by SCCM/Intune/GPO: JSON {"user":..,"password":..,"hec":..};
#   the file is deleted right after it is read, even on error).
# Upgrade (as administrator, from the new script): .\ApprovedResponseAgent.ps1 -Upgrade
#   reuses the installed config.json, the scheduled task account and agent.cred; any option given overrides it.
# Uninstall: .\ApprovedResponseAgent.ps1 -Uninstall
# ASCII only on purpose (the file is sometimes typed on keyboards with other layouts).
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Upgrade,
    [ValidateSet('Identity', 'Endpoint')][string]$Role,
    [string]$SplunkApiUrl,
    [string]$HecUrl,
    [string]$Index = 'approved_response',
    [string]$AgentName = $env:COMPUTERNAME,
    [string[]]$AllowedOu = @(),
    [string[]]$AllowedPathRegex = @('^[A-Za-z]:\\Users\\[^\\/:*?"<>|]{1,64}\\Downloads\\[^\\/:*?"<>|]{1,128}$'),
    [string[]]$ProtectedAccount = @(),
    [string]$QuarantineDir,
    [string]$RunAs = 'SYSTEM',
    [switch]$SkipCertificateCheck,
    [switch]$KeepCredential,
    [string]$CredentialFile,
    [string]$BaseDir = (Join-Path $env:ProgramData 'ApprovedResponse')
)
$ErrorActionPreference = 'Stop'
$TaskName = 'Approved Response Agent'
$Version = '1.0.0'
Add-Type -AssemblyName System.Security

function Write-Log($text) { Add-Content -Path (Join-Path $BaseDir 'agent.log') -Value ((Get-Date -Format s) + ' ' + $text) }
function ConvertFrom-Secure($s) { [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) }

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $BaseDir 'agent.cred') -Force -ErrorAction SilentlyContinue
    'Scheduled task and credentials removed. Logs and quarantine folder kept in ' + $BaseDir
    return
}

if ($Upgrade) {
    # Reuse what is installed; options given on the command line win
    $cfgPath = Join-Path $BaseDir 'config.json'
    if (-not (Test-Path -LiteralPath $cfgPath)) { throw ('No installed agent to upgrade in ' + $BaseDir) }
    if (-not (Test-Path -LiteralPath (Join-Path $BaseDir 'agent.cred'))) { throw 'agent.cred not found: use -Install with the credentials' }
    $old = Get-Content -Raw -LiteralPath $cfgPath | ConvertFrom-Json
    $bound = $PSBoundParameters
    if (-not $bound.ContainsKey('Role')) { $Role = [string]$old.role }
    if (-not $bound.ContainsKey('SplunkApiUrl')) { $SplunkApiUrl = [string]$old.splunk_api_url }
    if (-not $bound.ContainsKey('HecUrl')) { $HecUrl = [string]$old.hec_url }
    if (-not $bound.ContainsKey('Index')) { $Index = [string]$old.index }
    if (-not $bound.ContainsKey('AgentName')) { $AgentName = [string]$old.agent_name }
    if (-not $bound.ContainsKey('AllowedOu')) { $AllowedOu = @($old.allowed_ou | Where-Object { $_ }) }
    if (-not $bound.ContainsKey('AllowedPathRegex') -and $old.allowed_path_regex) { $AllowedPathRegex = @($old.allowed_path_regex) }
    if (-not $bound.ContainsKey('ProtectedAccount')) { $ProtectedAccount = @($old.protected_accounts | Where-Object { $_ }) }
    if (-not $bound.ContainsKey('QuarantineDir') -and $old.quarantine_dir) { $QuarantineDir = [string]$old.quarantine_dir }
    if (-not $bound.ContainsKey('SkipCertificateCheck')) { $SkipCertificateCheck = [bool]$old.skip_certificate_check }
    if (-not $bound.ContainsKey('RunAs')) {
        if ($old.run_as) { $RunAs = [string]$old.run_as }
        else {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            $id = if ($task) { [string]$task.Principal.UserId } else { 'SYSTEM' }
            if (-not $id -or $id -match '^(SYSTEM|S-1-5-18)$' -or $id -match 'SYSTEM$') { $RunAs = 'SYSTEM' }
            elseif ($id.Contains('\')) { $RunAs = $id } else { $RunAs = $env:USERDOMAIN + '\' + $id }
        }
    }
    $KeepCredential = $true
    $Install = $true
}

if ($Install) {
    if (-not $Role) { throw 'Use -Role Identity or -Role Endpoint' }
    if ($SplunkApiUrl -notmatch '^https://[^/\s]+(:\d+)?/?$') { throw 'Use -SplunkApiUrl https://<host>:8089' }
    if ($HecUrl -notmatch '^https://[^/\s]+(:\d+)?/?$') { throw 'Use -HecUrl https://<host>:8088' }
    if ($Index -notmatch '^[a-z0-9][a-z0-9_-]{0,79}$') { throw 'Invalid -Index' }
    if ($AgentName -notmatch '^[A-Za-z0-9-]{1,63}$') { throw 'Invalid -AgentName' }
    if ($Role -eq 'Identity' -and $AllowedOu.Count -eq 0) { throw 'Identity role: give at least one -AllowedOu (distinguished name)' }
    foreach ($rx in $AllowedPathRegex) { [void][regex]::new($rx) }
    if (-not $QuarantineDir) { $QuarantineDir = Join-Path $BaseDir 'Quarantine' }
    New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null
    New-Item -ItemType Directory -Force -Path $QuarantineDir | Out-Null
    # Only SYSTEM and Administrators (plus the task account) can read the folder
    icacls $BaseDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($RunAs -ne 'SYSTEM') { icacls $BaseDir /grant ($RunAs + ':(OI)(CI)M') | Out-Null }
    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $BaseDir 'ApprovedResponseAgent.ps1') -Force
    $actions = if ($Role -eq 'Identity') { @('disable_user', 'enable_user') } else { @('quarantine_file', 'restore_file') }
    $config = [ordered]@{
        version = $Version; role = $Role; actions = $actions; agent_name = $AgentName.ToUpper()
        splunk_api_url = $SplunkApiUrl.TrimEnd('/'); hec_url = $HecUrl.TrimEnd('/'); index = $Index
        allowed_ou = $AllowedOu; allowed_path_regex = $AllowedPathRegex; protected_accounts = $ProtectedAccount
        quarantine_dir = $QuarantineDir; skip_certificate_check = [bool]$SkipCertificateCheck; run_as = $RunAs
    }
    $config | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $BaseDir 'config.json') -Encoding UTF8
    $credFile = Join-Path $BaseDir 'agent.cred'
    if ($KeepCredential -and (Test-Path -LiteralPath $credFile)) {
        # Upgrade or reinstall: keep the DPAPI-protected credential already on this host
        $user = ([Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($credFile), $null, 'LocalMachine')) | ConvertFrom-Json).user
    } else {
        if ($CredentialFile) {
            # Unattended install (SCCM, Intune, GPO): read the JSON file, protect it with DPAPI, delete the file
            try { $in = Get-Content -Raw -LiteralPath $CredentialFile | ConvertFrom-Json }
            finally { Remove-Item -LiteralPath $CredentialFile -Force -ErrorAction SilentlyContinue }
            if (-not $in.user -or -not $in.password -or -not $in.hec) { throw 'CredentialFile needs user, password and hec' }
            $user = [string]$in.user
            $cred = @{ user = $user; password = [string]$in.password; hec = [string]$in.hec } | ConvertTo-Json -Compress
            $in = $null
        } else {
            $user = Read-Host 'Splunk user of this agent'
            $pass = Read-Host -AsSecureString 'Password of that Splunk user'
            $token = Read-Host -AsSecureString 'HEC token of this agent'
            $cred = @{ user = $user; password = (ConvertFrom-Secure $pass); hec = (ConvertFrom-Secure $token) } | ConvertTo-Json -Compress
        }
        $enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($cred), $null, 'LocalMachine')
        [IO.File]::WriteAllBytes($credFile, $enc)
    }
    $script = Join-Path $BaseDir 'ApprovedResponseAgent.ps1'
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $script + '" -BaseDir "' + $BaseDir + '"')
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
    if ($RunAs -eq 'SYSTEM') { $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest }
    else { $principal = New-ScheduledTaskPrincipal -UserId $RunAs -LogonType Password }
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Log ('agent ' + $Version + ' installed; role ' + $Role + '; task runs as ' + $RunAs + '; Splunk user ' + $user)
    'Installed in ' + $BaseDir + ' (role ' + $Role + ', task as ' + $RunAs + '). Log: ' + (Join-Path $BaseDir 'agent.log')
    return
}

# ---------------------------------------------------------------- run (scheduled task)
$Cfg = Get-Content -Raw -Path (Join-Path $BaseDir 'config.json') | ConvertFrom-Json
$Agent = [string]$Cfg.agent_name
$Idx = [string]$Cfg.index
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($Cfg.skip_certificate_check) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }

$Cred = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $BaseDir 'agent.cred')), $null, 'LocalMachine')) | ConvertFrom-Json
$login = Invoke-RestMethod -Method Post -Uri ($Cfg.splunk_api_url + '/services/auth/login') -Body @{ username = $Cred.user; password = $Cred.password; output_mode = 'json' }
$Headers = @{ Authorization = 'Splunk ' + $login.sessionKey }

function Get-Requests {
    # Approved requests for this agent from the last 30 days, from the KV Store queue (read-only for agents)
    $query = @{ agent = $Agent; created = @{ '$gt' = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 30 * 86400) } } | ConvertTo-Json -Compress
    $uri = $Cfg.splunk_api_url + '/servicesNS/nobody/soc_response_defender/storage/collections/data/approved_response_requests?output_mode=json&sort=created&limit=500&query=' + [Uri]::EscapeDataString($query)
    $txt = (Invoke-WebRequest -UseBasicParsing -Method Get -Uri $uri -Headers $Headers).Content
    if (-not $txt) { return @() }
    $items = $txt | ConvertFrom-Json   # PowerShell 5.1 returns the whole array as one object: enumerate it
    $list = @()
    foreach ($i in $items) { if ($i.request_id -match '^rsp-[0-9a-f]{12}$' -and $i.agent -eq $Agent) { $list += $i } }
    return $list
}

function Search-Splunk($spl) {
    # JSON results, one object per line (JSON fields are already extracted by the sourcetype)
    $txt = (Invoke-WebRequest -UseBasicParsing -Method Post -Uri ($Cfg.splunk_api_url + '/services/search/jobs/export') -Headers $Headers -Body @{ search = $spl; output_mode = 'json' }).Content
    if (-not $txt) { return @() }
    $txt.Split([char]10) | Where-Object { $_.Trim() } | ForEach-Object { ($_ | ConvertFrom-Json).result } | Where-Object { $_ }
}

function Send-Result($request, $status, $detail) {
    # approved_by = Splunk user that approved; account = who executed on this host
    $event = [ordered]@{ request_id = $request.request_id; status = $status; detail = $detail; action = $request.action; target = $request.target
        approved_by = $request.approved_by; agent = $Agent; account = (whoami); agent_version = $Version }
    $body = @{ event = $event; sourcetype = 'approved_response:result'; index = $Idx; host = $Agent; source = 'approved_response_agent' } | ConvertTo-Json -Compress -Depth 4
    Invoke-RestMethod -Method Post -Uri ($Cfg.hec_url + '/services/collector/event') -Headers @{ Authorization = 'Splunk ' + $Cred.hec } -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($body)) | Out-Null
    Add-Content -Path (Join-Path $BaseDir 'done.txt') -Value $request.request_id
    Write-Log ($request.request_id + ' ' + $status + ': ' + $detail)
}

# ---------------------------------------------------------------- identity actions
$PrivilegedRids = @('512', '516', '518', '519', '520', '521', '498', '526', '527')        # domain groups: admins, DCs, schema, enterprise, GPO creators, RODCs...
$PrivilegedBuiltin = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552')  # Administrators, Account/Server/Print/Backup Operators, Replicator

function Get-AllowedAccount($request) {
    # Common guardrails of disable and enable. Returns the account, or $null after writing the rejection.
    Import-Module ActiveDirectory
    $name = [string]$request.target
    if ($name -notmatch '^[A-Za-z0-9_.-]{1,64}$') { Send-Result $request 'Rejected' ('invalid account name: ' + $name); return $null }
    $u = Get-ADUser -Identity $name -Properties Enabled, adminCount, SID
    $rid = $u.SID.Value.Split('-')[-1]
    if (@('500', '501', '502', '503') -contains $rid -or $name -eq 'krbtgt') { Send-Result $request 'Rejected' ('built-in account: ' + $name); return $null }
    foreach ($p in @($Cfg.protected_accounts)) {
        if ($p -and $name -like $p) { Send-Result $request 'Rejected' ('protected account (config): ' + $name); return $null }
    }
    if ($u.adminCount -eq 1) { Send-Result $request 'Rejected' ('protected account (adminCount=1): ' + $name); return $null }
    $inOu = $false
    foreach ($ou in @($Cfg.allowed_ou)) { if ($ou -and $u.DistinguishedName.ToLower().EndsWith(',' + $ou.ToLower())) { $inOu = $true } }
    if (-not $inOu) { Send-Result $request 'Rejected' ('account outside the allowed OUs: ' + $u.DistinguishedName); return $null }
    # Nested groups by SID (tokenGroups); if the agent account cannot read it, fall back to direct membership
    # (tokenGroups is a constructed attribute: AD only returns it on a base-scope search)
    $groups = @()
    try { $groups = @((Get-ADUser -SearchBase $u.DistinguishedName -SearchScope Base -Filter * -Properties tokenGroups).tokenGroups) } catch { Write-Log ('tokenGroups not readable: ' + $_.Exception.Message) }
    if (-not $groups) { $groups = @((Get-ADPrincipalGroupMembership -Identity $u).SID) }
    foreach ($sid in $groups) {
        $s = [string]$sid.Value
        if ($PrivilegedBuiltin -contains $s -or $PrivilegedRids -contains $s.Split('-')[-1]) {
            Send-Result $request 'Rejected' ('member of a privileged group (' + $s + ')'); return $null
        }
    }
    return $u
}

function Invoke-DisableUser($request) {
    $u = Get-AllowedAccount $request
    if (-not $u) { return }
    if (-not $u.Enabled) { Send-Result $request 'Completed' ('account ' + $request.target + ' was already disabled'); return }
    Disable-ADAccount -Identity $u
    if ((Get-ADUser -Identity $u.SID).Enabled) { Send-Result $request 'Failed' 'the account is still enabled after Disable-ADAccount'; return }
    Send-Result $request 'Completed' ('account ' + $request.target + ' disabled in Active Directory. Undo: action enable AD user')
}

function Invoke-EnableUser($request) {
    $u = Get-AllowedAccount $request
    if (-not $u) { return }
    if ($u.Enabled) { Send-Result $request 'Completed' ('account ' + $request.target + ' was already enabled'); return }
    Enable-ADAccount -Identity $u
    if (-not (Get-ADUser -Identity $u.SID).Enabled) { Send-Result $request 'Failed' 'the account is still disabled after Enable-ADAccount'; return }
    Send-Result $request 'Completed' ('account ' + $request.target + ' enabled in Active Directory')
}

# ---------------------------------------------------------------- endpoint actions
function Test-AllowedPath($request) {
    $c = [string]$request.target
    $ok = $false
    foreach ($rx in @($Cfg.allowed_path_regex)) { if ($c -match $rx) { $ok = $true } }
    if ($c -like '*..*' -or -not $ok) { Send-Result $request 'Rejected' ('path not in the allow list: ' + $c); return $false }
    return $true
}

function Get-DefenderDetection($path) {
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { return @() }
    return @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.Resources -contains ('file:_' + $path) })
}

function Invoke-QuarantineFile($request) {
    if (-not (Test-AllowedPath $request)) { return }
    $c = [string]$request.target
    if (-not (Test-Path -LiteralPath $c)) {
        $hist = Get-DefenderDetection $c
        if ($hist) { Send-Result $request 'Completed' ('the file no longer exists: Microsoft Defender detected and quarantined it (ThreatID ' + $hist[0].ThreatID + ')') }
        else { Send-Result $request 'Failed' ('file not found and no Microsoft Defender record: ' + $c) }
        return
    }
    $hash = (Get-FileHash -LiteralPath $c -Algorithm SHA256).Hash
    if (Get-Command Start-MpScan -ErrorAction SilentlyContinue) {
        try { Start-MpScan -ScanType CustomScan -ScanPath $c; Start-Sleep -Seconds 5 } catch { Write-Log ('Defender scan failed: ' + $_.Exception.Message) }
        if (-not (Test-Path -LiteralPath $c)) { Send-Result $request 'Completed' ('Microsoft Defender detected it on scan and quarantined it (sha256 ' + $hash + ')'); return }
    }
    $folder = Join-Path $Cfg.quarantine_dir $request.request_id
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    Move-Item -LiteralPath $c -Destination (Join-Path $folder ((Split-Path -Leaf $c) + '.quarantine'))
    Set-Content -Path (Join-Path $folder 'origin.txt') -Value ($c + ' sha256 ' + $hash)
    Send-Result $request 'Completed' ('file moved to ' + $folder + ' (sha256 ' + $hash + '). Undo: action restore file')
}

function Invoke-RestoreFile($request) {
    # Restores only files that THIS agent quarantined (folder with origin.txt).
    if (-not (Test-AllowedPath $request)) { return }
    $c = [string]$request.target
    $found = @(Get-ChildItem -Path $Cfg.quarantine_dir -Directory -ErrorAction SilentlyContinue | Where-Object {
        $o = Join-Path $_.FullName 'origin.txt'
        (Test-Path $o) -and ((Get-Content $o -TotalCount 1) -like ($c + ' sha256 *'))
    } | Sort-Object LastWriteTime -Descending)
    if (-not $found) {
        $hist = Get-DefenderDetection $c
        if ($hist) { Send-Result $request 'Rejected' ('the file is in the Microsoft Defender quarantine (ThreatID ' + $hist[0].ThreatID + '); restore it from Defender') }
        else { Send-Result $request 'Failed' ('no file in the agent quarantine came from ' + $c) }
        return
    }
    if (Test-Path -LiteralPath $c) { Send-Result $request 'Rejected' ('a file already exists at ' + $c + '; nothing was overwritten'); return }
    $folder = $found[0].FullName
    $origin = Get-Content (Join-Path $folder 'origin.txt') -TotalCount 1
    $hashOriginal = $origin.Substring($origin.LastIndexOf(' ') + 1)
    $file = Join-Path $folder ((Split-Path -Leaf $c) + '.quarantine')
    if (-not (Test-Path -LiteralPath $file)) { Send-Result $request 'Failed' ('file missing in the quarantine folder ' + $folder); return }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hashOriginal) { Send-Result $request 'Rejected' 'the quarantined file does not match the recorded sha256; nothing was restored'; return }
    Move-Item -LiteralPath $file -Destination $c
    Rename-Item -Path (Join-Path $folder 'origin.txt') -NewName ('restored-' + $request.request_id + '.txt')
    Send-Result $request 'Completed' ('file restored to ' + $c + ' from ' + $folder + ' (sha256 ' + $hashOriginal + ' checked)')
}

# ---------------------------------------------------------------- main loop
$done = @()
if (Test-Path (Join-Path $BaseDir 'done.txt')) { $done = @(Get-Content (Join-Path $BaseDir 'done.txt')) }
$answered = @(Search-Splunk ('search index=' + $Idx + ' sourcetype="approved_response:result" earliest=-30d | table request_id') | ForEach-Object { $_.request_id })
$requests = Get-Requests
foreach ($r in $requests) {
    if (-not $r.request_id -or $done -contains $r.request_id -or $answered -contains $r.request_id) { continue }
    Write-Log ('running ' + $r.request_id + ' ' + $r.action + ' ' + $r.target + ' (alert ' + $r.alert_id + ', approved in Splunk by ' + $r.approved_by + ')')
    try {
        if (@($Cfg.actions) -notcontains $r.action) { Send-Result $r 'Rejected' ('action not enabled on this agent (role ' + $Cfg.role + '): ' + $r.action); continue }
        switch ($r.action) {
            'disable_user' { Invoke-DisableUser $r }
            'enable_user' { Invoke-EnableUser $r }
            'quarantine_file' { Invoke-QuarantineFile $r }
            'restore_file' { Invoke-RestoreFile $r }
        }
    } catch {
        Send-Result $r 'Failed' $_.Exception.Message
    }
}
