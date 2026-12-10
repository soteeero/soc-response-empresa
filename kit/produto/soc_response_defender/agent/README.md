# Response agent for SOC Response Actions for Microsoft Defender

Copyright 2026 SOTEEERO. Apache License 2.0.

| File | Purpose |
|---|---|
| `ApprovedResponseAgent.ps1` | The agent. Installs itself as a scheduled task that runs every minute, reads the approved requests addressed to its host from the app's KV Store queue (read only; only approvers can write there), executes them with guardrails and sends the result with its own HEC token |
| `Prepare-IdentityAgent.ps1` | Run once by a domain administrator: creates the gMSA of the identity agent and delegates only `userAccountControl` of user objects in the allowed OUs |

Requirements: Windows PowerShell 5.1; HTTPS access from the host to the Splunk management port (8089) and to HEC (8088). Identity role: RSAT Active Directory module. Endpoint role: Microsoft Defender Antivirus is used when present. Both scripts are ASCII only, so they survive copy and paste between keyboard layouts.

## Before installing (in Splunk)

1. A user for this agent with **only** the `approved_response_agent` role (remove `user`), without "require password change".
2. An HEC token for this agent whose only allowed index is the mailbox index (default `approved_response`).
3. Check the SHA-256 of the script you copied to the host (`Get-FileHash .\ApprovedResponseAgent.ps1`) against the one published with the release.

## Identity agent

```powershell
# 1. Once, as a domain administrator (DC or host with RSAT)
.\Prepare-IdentityAgent.ps1 -AgentComputer MGMT01 `
    -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' `
    -ServiceAccountOu 'OU=Service Accounts,DC=example,DC=com'
#    Add -CreateKdsRootKey if the forest has no KDS root key yet (wait for AD replication).
#    Add the printed SID to "Log on as a batch job" in the GPO of MGMT01.

# 2. On MGMT01, as administrator
Install-ADServiceAccount gmsa-resp-ad
Test-ADServiceAccount gmsa-resp-ad        # must return True
.\ApprovedResponseAgent.ps1 -Install -Role Identity `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 `
    -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' -RunAs 'EXAMPLE\gmsa-resp-ad$' `
    -ProtectedAccount 'adm.*','svc.*'
```

Then set the **Identity agent host** on the app Configuration page to `MGMT01`.

## Endpoint agent

```powershell
.\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088
```

The task runs as SYSTEM.

## Unattended install and upgrade (SCCM, Intune, GPO)

Software distribution tools run the install as SYSTEM with no one at the screen, so the credential prompt cannot be used. Put the credential in a JSON file inside the deployment package and pass it with `-CredentialFile`; the installer reads it, protects it with DPAPI and **deletes the file right away, even on error**:

```json
{"user": "resp_agent_ws01", "password": "...", "hec": "..."}
```

```powershell
# Install command of the Intune Win32 app or of the SCCM application (the package holds both files)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 -CredentialFile .\agent-cred.json
# Detection rule: C:\ProgramData\ApprovedResponse\config.json exists and contains "version": "1.0.0"

# Upgrade to a new version (keeps config.json, the task account and agent.cred; options given override them)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ApprovedResponseAgent.ps1 -Upgrade
```

Identity granularity (decide with the security team):

| Option | Least privilege | Effort |
|---|---|---|
| One Splunk user and one HEC token per host (one package per host or per small batch) | Best: a stolen credential only exposes that host | More objects to create and rotate |
| One user and token per deployment group (site, collection) | A stolen credential can read the requests of that group and write results for its hosts. It can never create requests (agents cannot write to the queue) | One package per group |

Keep the deployment package readable only by the deployment administrators, and rotate the credential when a package is rebuilt.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Install` / `-Uninstall` | — | Install (or reinstall) the scheduled task; remove the task and the credential |
| `-Role` | — | `Identity` (disable_user, enable_user) or `Endpoint` (quarantine_file, restore_file). An agent rejects actions of the other role |
| `-SplunkApiUrl` | — | `https://<search head or SHC load balancer>:8089` |
| `-HecUrl` | — | `https://<HEC host>:8088` |
| `-Index` | `approved_response` | Mailbox index; must match the app configuration |
| `-AgentName` | computer name | Name the requests must be addressed to (upper case, no domain) |
| `-AllowedOu` | — | Identity: distinguished names of the OUs whose users may be changed (required) |
| `-ProtectedAccount` | — | Account names or wildcards that are always refused |
| `-AllowedPathRegex` | `C:\Users\<user>\Downloads\<file>` | Endpoint: regular expressions of the paths that may be quarantined or restored |
| `-QuarantineDir` | `C:\ProgramData\ApprovedResponse\Quarantine` | Endpoint: quarantine folder |
| `-RunAs` | `SYSTEM` | Account of the scheduled task (a gMSA ends with `$`) |
| `-KeepCredential` | — | Reinstall without typing the credentials again (reuses `agent.cred`) |
| `-CredentialFile` | — | Unattended install: JSON file with `user`, `password` and `hec`; deleted right after it is read |
| `-Upgrade` | — | Upgrade from the new script: reuses `config.json`, the task account and `agent.cred` |
| `-SkipCertificateCheck` | — | Accept any certificate. **Test labs only** |
| `-BaseDir` | `C:\ProgramData\ApprovedResponse` | Folder of the agent |

## Files on the host

`C:\ProgramData\ApprovedResponse` (only SYSTEM, Administrators and the task account):

| File | Content |
|---|---|
| `ApprovedResponseAgent.ps1` | Copy of the script run by the task |
| `config.json` | Version, role, URLs, index, allow lists, task account (no secrets) |
| `agent.cred` | Splunk user, password and HEC token, encrypted with DPAPI (LocalMachine) |
| `agent.log` | One line per run step and per request |
| `done.txt` | Request IDs already answered (prevents duplicates) |
| `Quarantine\<request_id>\` | Quarantined file (`<name>.quarantine`) and `origin.txt` with the original path and SHA-256 |

## Guardrails

- Identity: only users inside `-AllowedOu`; never built-in accounts (RID 500/501/502/503, krbtgt), `adminCount=1`, `-ProtectedAccount`, or members of privileged groups (Domain/Enterprise/Schema Admins, domain controllers, GPO creators, Administrators, Account/Server/Print/Backup Operators, Replicator...), checked by SID including nested groups. Verifies the change after making it.
- Endpoint: only paths matching `-AllowedPathRegex`, never `..`; Defender scan first; restore only from its own quarantine, after checking the SHA-256, never overwriting an existing file; files quarantined by Defender are left to Defender.
- Both: only requests read from the KV Store queue (never from the index, where other Splunk users could write events), only requests addressed to `-AgentName`, only actions of its role, never twice.

## Test after installing

1. In Splunk, as an analyst with `approved_response_analyst`, run the action on a test finding (a test user in the allowed OU, or a harmless file in `Downloads`).
2. Within two minutes the finding gets the result note, and `agent.log` shows `running <request_id>` and the status.
3. Test a refusal too: an account in `-ProtectedAccount` must come back **Rejected**.
