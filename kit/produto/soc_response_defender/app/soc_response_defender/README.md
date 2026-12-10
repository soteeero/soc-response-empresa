# SOC Response Actions for Microsoft Defender

Version 1.0.0 · Author SOTEEERO · Apache License 2.0 · Português: [README.pt-BR.md](README.pt-BR.md)

Microsoft and Microsoft Defender are trademarks of the Microsoft group of companies. This app is not affiliated with or endorsed by Microsoft.

## Contents

1. [Overview](#overview)
2. [Compatibility](#compatibility)
3. [Architecture](#architecture)
4. [Installation](#installation)
5. [Configuration](#configuration)
6. [Response agent](#response-agent)
7. [Using the actions](#using-the-actions)
8. [Security model](#security-model)
9. [Data reference](#data-reference)
10. [Troubleshooting](#troubleshooting)
11. [Upgrade and uninstall](#upgrade-and-uninstall)
12. [Known limitations](#known-limitations)
13. [Release notes](#release-notes)
14. [Support and license](#support-and-license)

## Overview

SOC Response Actions for Microsoft Defender adds four **adaptive response actions** to **Splunk Enterprise Security** (ES 8.x, findings and investigations). An analyst **approves** a response from the finding, and a small **pull-based agent** on the target host executes it with its own guardrails. The result comes back as **notes on the finding and on the investigation**, and every step goes to an audit dashboard.

| Action | What it does | Runs on | Undo |
|---|---|---|---|
| **SOC Response: disable AD user** | Disables an Active Directory user account | Identity agent (management server with RSAT, or a domain controller) | enable AD user |
| **SOC Response: enable AD user** | Enables the account again | Identity agent | — |
| **SOC Response: quarantine file** | Asks Microsoft Defender Antivirus to scan the file; if Defender does not remove it, moves it to the agent quarantine folder | Endpoint agent (Windows) | restore file |
| **SOC Response: restore file from quarantine** | Puts back a file that the agent quarantined, after checking its SHA-256 | Endpoint agent | — |

What makes it different:

- **Human approval, recorded.** Running the action *is* the approval. The analyst's Splunk user is written in the request, in the notes and on the dashboard.
- **Splunk never connects to your hosts** and never stores administrator credentials. The agents pull their own requests over HTTPS.
- **Guardrails on both sides.** The action validates the target before writing the request; the agent checks it again against its own allow list (OUs, paths, protected and privileged accounts) and refuses anything outside it.
- **Least privilege by design.** One Splunk user and one HEC token per agent, restricted to a single index; a gMSA for the identity agent that can only change `userAccountControl` in the allowed OUs.
- **Idempotent.** An agent never runs the same request twice, even when a finding is processed again.

**Where Microsoft Defender comes in:** the file actions run on Windows endpoints protected by **Microsoft Defender Antivirus**. Before quarantining, the agent asks Defender to scan the file (`Start-MpScan`). If Defender detects it, Defender's own quarantine is used, and the restore action never touches files that Defender quarantined. This version does **not** call the Microsoft Defender for Endpoint API (device isolation, indicators, Live Response).

## Compatibility

| Component | Supported | Tested |
|---|---|---|
| Splunk Enterprise | 9.1 or later | 10.4.4 |
| Splunk Enterprise Security | 8.x (Mission Control findings and investigations) | 8.8.0 |
| Splunk Cloud Platform | Expected to work (the app passes the AppInspect cloud checks) | Not tested |
| Deployment | Standalone search head, distributed search, search head cluster | Standalone |
| Python | Python 3 (`python.required = 3.13, 3.14`, with `python.version = python3` for older Splunk versions) | 3.13 (Splunk 10.4) |
| Response agent | Windows PowerShell 5.1 on Windows 10/11 and Windows Server 2016 or later | Windows 11 Enterprise, Windows Server 2025 |
| Identity agent | RSAT Active Directory module; any domain functional level that supports gMSA | Windows Server 2025 domain |
| Endpoint agent | Microsoft Defender Antivirus (optional: without it the file is only moved to quarantine) | Defender Antivirus on Windows 11 |
| Browser | Any browser supported by Splunk Web | — |

Install the app on the **search heads** only. It has no inputs, so it is not needed on indexers, heavy forwarders or universal forwarders. The only index it uses must exist on the indexers (see [Installation](#installation)).

## Architecture

```
 Analyst (Splunk ES)                     Splunk                                Target host
 ───────────────────                     ──────                                ───────────
 1. Runs "SOC Response: ..."  ──►  2. Action validates the target,
    on a finding (= approval)          stores the REQUEST in the KV
                                       Store queue (only approvers can
                                       write) and adds the note
                                                                  ◄── 3. Agent (every minute) reads
                                                                         its own requests from the
                                                                         queue (read only)
                                                                      4. Applies its guardrails and runs
                                                                         the action (AD or file)
                                   5. RESULT arrives in the        ◄──    and sends the result with its
                                      mailbox index                       own HEC token
 6. Result note on the finding ◄── Action (waiting up to
    and the investigation           wait_seconds) adds the note
```

Network flows (all initiated by the agent, HTTPS):

| From | To | Port | Purpose |
|---|---|---|---|
| Agent host | Search head (or the search head cluster load balancer) | 8089 (management) | Log in, read its own requests (KV Store) and check answered requests |
| Agent host | HEC endpoint (indexers or heavy forwarder) | 8088 (HEC) | Write the result |
| Identity agent | Domain controllers | LDAP/Kerberos (AD Web Services 9389) | Read and change the account |

No inbound connection to the agent hosts is needed.

## Installation

### 1. Install the app on the search heads

- **Splunk Enterprise, single search head:** *Apps → Find more apps* and search for the app, or *Apps → Manage Apps → Install app from file* with the package from Splunkbase. No restart is needed.
- **Search head cluster:** put the app in `$SPLUNK_HOME/etc/shcluster/apps/` on the deployer and run `splunk apply shcluster-bundle`. The app configuration (`approved_response.conf`) is replicated across the cluster.
- **Splunk Cloud Platform:** install it from *Apps → Find more apps*, or ask Splunk support.

### 2. Create the mailbox index

The app uses one index, by default `approved_response`, for the results, the audit copy of the requests and the note markers (the request queue itself is a KV Store collection shipped with the app). The volume is tiny (one or two small events per action).

- **Standalone Splunk Enterprise:** the app ships `indexes.conf`, so the index is created when the app is installed.
- **Distributed deployment:** create the same index on the indexers (cluster manager bundle or `indexes.conf` on each indexer). The `indexes.conf` in the app only creates it on the search head.
- **Splunk Cloud Platform:** create it with the Admin Config Service or *Settings → Indexes*.

You can use another name: set it on the Configuration page (step 5) and in each agent (`-Index`).

### 3. Give analysts permission to run the actions

The app creates the role **`approved_response_analyst`**. Add it (inherit it) to the roles of the analysts who may approve responses. It grants only:

- write access to the request queue, the KV Store collection `approved_response_requests` (set in the app's `metadata/default.meta`). **This is what makes the approval mandatory:** the agents read requests only from this collection, and only this role and admins can write to it;
- search access to the mailbox index (the action waits for the agent result).

It grants no capability (Splunk's default capabilities for new roles are turned off). Analysts without this role can still see the actions, but the action stops with "refused: ... needs the approved_response_analyst role" and nothing reaches any agent. If you use another index name, add it to the role's allowed indexes.

### 4. Enable HTTP Event Collector

Turn on HEC (*Settings → Data inputs → HTTP Event Collector → Global Settings*) on the instance that will receive the agent results (indexers, heavy forwarder or standalone). Use HTTPS with a certificate that the agent hosts trust.

### 5. Configure the app

Open the app (**SOC Response for Defender**). The first time, Splunk opens the **Configuration** page. See [Configuration](#configuration).

### 6. Deploy the response agents

See [Response agent](#response-agent).

## Configuration

**Configuration** page (only `admin` and `sc_admin` can save; the values go to `local/approved_response.conf`):

| Setting | Default | Description |
|---|---|---|
| Mailbox index | `approved_response` | Index with the requests and the results. It must exist, and every agent must use the same name. Saving also updates the `approved_response_index` macro used by the dashboard |
| Identity agent host | (empty) | Host name of the agent that runs the Active Directory actions. Required for disable/enable user, unless the analyst fills in the *Agent* field |
| Wait for the agent (seconds) | `150` | How long the action waits for the result before adding a "waiting" note (0 to 600). The agent polls every minute, so keep it above 60 |
| Allowed file paths | `C:\Users\<user>\Downloads\<file>` | Regular expression of the files that quarantine and restore accept. The agent checks its own list again |
| Investigation ID format | `^[A-Z]{1,10}-\d{1,10}$` | Format accepted in the optional *Investigation* field |

Optional, in *Settings → Advanced search → Search macros*:

- `approved_response_ad_events`: Windows Security events 4722 (enabled) and 4725 (disabled), used by the audit dashboard to confirm what the AD recorded. Replace `index=*` with the index of your domain controllers' Security logs. It works with the Splunk Add-on for Microsoft Windows and with raw XML events.

The full list of settings is in `README/approved_response.conf.spec`.

## Response agent

The agent is a single PowerShell script, `ApprovedResponseAgent.ps1`, that runs as a scheduled task every minute. It ships inside this app package, in `$SPLUNK_HOME/etc/apps/soc_response_defender/agent/` (copy it from there to each agent host), together with `Prepare-IdentityAgent.ps1` (AD preparation) and its own README.

| Role | Actions | Runs as | Needs |
|---|---|---|---|
| `Identity` | disable_user, enable_user | A gMSA with write access only to `userAccountControl` of users in the allowed OUs | RSAT Active Directory module, a host listed as *Identity agent host* |
| `Endpoint` | quarantine_file, restore_file | SYSTEM | Microsoft Defender Antivirus (optional) |

For each agent host:

1. In Splunk, create a **user** with only the `approved_response_agent` role (search only, only the mailbox index; remove the default `user` role). Do not require a password change on first login: the agent logs in through the API.
2. Create an **HEC token** for this agent, with the mailbox index as its only allowed and default index.
3. Identity role only: run `Prepare-IdentityAgent.ps1` once as a domain administrator to create the gMSA and the minimal delegation, and add the gMSA to *Log on as a batch job* on the agent host.
4. Install the agent as administrator on the host. It asks for the Splunk user, password and HEC token (or reads them from `-CredentialFile` for unattended installs) and stores them encrypted with DPAPI (machine scope) in `C:\ProgramData\ApprovedResponse`, readable only by SYSTEM, Administrators and the task account.

```powershell
# Identity agent (management server with RSAT)
.\ApprovedResponseAgent.ps1 -Install -Role Identity `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 `
    -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' -RunAs 'EXAMPLE\gmsa-resp-ad$'

# Endpoint agent (each Windows endpoint)
.\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088
```

Check `C:\ProgramData\ApprovedResponse\agent.log` after a minute. All options are described in the agent README.

**Many endpoints (SCCM, Intune, GPO):** the software distribution tool runs the install as SYSTEM with no one at the screen, so use `-CredentialFile`: a JSON file `{"user": "...", "password": "...", "hec": "..."}` that the installer reads, protects with DPAPI and deletes right away (even on error). Keep that file only inside the deployment package, which only the deployment administrators can read. Choose the identity granularity with the security team: one Splunk user and HEC token per host is the least privilege; one per deployment group (site, collection) is easier to manage, but a stolen credential could read that group's requests and write results for its hosts (never create requests: agents cannot write to the queue). Upgrades: `.\ApprovedResponseAgent.ps1 -Upgrade` reuses the installed configuration, task account and credential.

```powershell
# Intune Win32 app / SCCM install command (the package holds the script and agent-cred.json)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ApprovedResponseAgent.ps1 -Install -Role Endpoint `
    -SplunkApiUrl https://splunk.example.com:8089 -HecUrl https://hec.example.com:8088 -CredentialFile .\agent-cred.json
# Detection rule: file C:\ProgramData\ApprovedResponse\config.json exists (and contains "version": "1.0.0")
```

## Using the actions

1. In ES, open a finding (in *Analyst queue* or inside an investigation) and choose **Run adaptive response actions** (in ES 8.8 the actions run on the finding, not on the investigation).
2. Pick a **SOC Response** action. Leave the form **empty** to use the finding's own fields:

| Field | Empty means | Fill it to |
|---|---|---|
| User (user actions) | the `user` field of the finding (`DOMAIN\user` and `user@domain` are accepted) | act on another account; a warning is added to the note |
| File (file actions) | the `file_path` field of the finding | act on another file; a warning is added to the note |
| Agent | user actions: the *Identity agent host* setting; file actions: the `dest` field of the finding | send the request to another agent |
| Investigation | the investigation the finding belongs to | also note on an investigation the finding is not linked to |

3. The finding gets the note **"request sent to the agent"** right away, with who approved it.
4. Within about one or two minutes, the result note arrives on the finding and on the investigation: **Completed**, **Rejected** (a guardrail refused it, with the reason) or **Failed** (with the error), plus the account that executed it on the host.

The **Response audit** dashboard (app menu) lists every request with its result, approver, origin, host, executing account, time to result, whether the note was written, warnings and the AD confirmation (4722/4725 and whether it was the agent account).

## Security model

| Control | How |
|---|---|
| Human approval | Only a person running the action creates a request. The approver is the Splunk user of the session; it cannot be typed in the form |
| Who can approve | Only roles that inherit `approved_response_analyst` can write to the request queue (KV Store collection `approved_response_requests`); the agents read requests only from there. Events written to the index (anyone with access to `receivers/simple` can write events) are never executed. Use Splunk roles to separate who investigates from who approves |
| Allow lists | The action limits file paths and ID formats; the agent limits OUs, paths, and refuses built-in accounts (RID 500/501/502/503, krbtgt), `adminCount=1`, members of privileged groups (checked by SID, nested, in any language) and accounts in `-ProtectedAccount` |
| Least privilege | Agent: Splunk role with only `search` on one index (Splunk's default capabilities such as `run_collect` are turned off) and read-only access to the queue; one user and one HEC token per host (or per deployment group). Identity: gMSA with only `userAccountControl` on user objects of the allowed OUs; no password reset, no group changes. Splunk holds no credentials for the hosts |
| Role per agent | An agent only runs the actions of its role, and only requests addressed to its own host name |
| No duplicates | The agent skips requests already answered (local `done.txt` and results in the index) |
| Transport | HTTPS; the agent verifies the certificate by default. `-SkipCertificateCheck` is for test labs only |
| Credentials | Stored on the agent host with DPAPI (machine scope); the folder is restricted to SYSTEM, Administrators and the task account. Nothing is stored in Splunk or in the app |
| Audit | Request (audit copy), result and note marker are indexed events; the queue keeps each request for 90 days; Splunk's `_audit` records every REST call; AD 4722/4725 events confirm the change independently |

Recommendations for production: keep the mailbox index restricted to the analyst and agent roles; rotate the agent passwords and HEC tokens; monitor `agent.log` and the dashboard; never install an endpoint agent on hosts that should not receive file actions.

## Data reference

Index: `approved_response` (configurable). Fields are extracted from JSON (`KV_MODE = json`).

| Sourcetype | Written by | Main fields |
|---|---|---|
| `approved_response:request` | the action, with the analyst session (audit copy, best effort: the queue is the KV Store) | `request_id`, `action`, `target`, `agent`, `approved_by`, `approved_by_name`, `approved_at`, `alert_id`, `finding_id`, `investigation`, `investigation_guid`, `warning`, `origin` |
| `approved_response:result` | the agent, with its HEC token | `request_id`, `status` (Completed, Rejected, Failed), `detail`, `action`, `target`, `approved_by`, `agent`, `account`, `agent_version` |
| `approved_response:note` | the action | `request_id`, `notes` (where the result note was written) |

Example: every action of the last 7 days with its result.

```
`approved_response_index` sourcetype="approved_response:*" earliest=-7d
| stats values(action) as action values(target) as target values(approved_by) as approved_by
        values(status) as status values(account) as account by request_id
```

KV Store collection `approved_response_requests` (the request queue): the same fields as `approved_response:request` plus `created` (epoch). Requests older than 90 days are removed by the action.

Knowledge objects shipped: macros `approved_response_index` and `approved_response_ad_events`; dashboards *Response audit* and *Configuration*; roles `approved_response_agent` and `approved_response_analyst`; the KV Store collection; 4 alert actions and their forms. No saved searches, no inputs, no lookups.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| The actions do not appear on the finding | The app is not installed on that search head, or it is disabled. In a cluster, check the deployer bundle |
| Note "waiting for the agent" | The agent did not answer within *wait_seconds*. Check `agent.log` on the host; the result will still appear on the dashboard. Common causes: agent host name different from the request (`agent` field), scheduled task not running, firewall to 8089/8088 |
| Action fails with "refused: ... needs the approved_response_analyst role" | The analyst's roles do not inherit `approved_response_analyst`, so the session cannot write to the request queue |
| Agent log: 403 or 404 reading the queue | The agent user lacks the `approved_response_agent` role, or the KV Store is disabled on the search head |
| "no identity agent" | Set *Identity agent host* on the Configuration page, or fill in the *Agent* field |
| "file outside the allowed paths" | The path does not match *Allowed file paths*; adjust the regular expression if the path is legitimate |
| Result **Rejected** | A guardrail refused the target; the reason is in the note (protected account, outside the OUs, privileged group, path not allowed, action not enabled for the agent role) |
| Agent log: 401 on login | Wrong user or password, the user still has "require password change", or the user lacks the `approved_response_agent` role. Reinstall without `-KeepCredential` to type them again |
| Agent log: 403 on HEC | The token is not allowed to write to the mailbox index |
| Agent log: certificate error | Install the Splunk CA on the host. Use `-SkipCertificateCheck` only in labs |
| Agent log: "tokenGroups not readable" | The gMSA cannot read `tokenGroups`; the agent falls back to direct group membership. Grant read access or add the account to *Windows Authorization Access Group* |
| Identity agent: "Access is denied" on disable | The gMSA lacks `userAccountControl` write permission on that OU; run `Prepare-IdentityAgent.ps1` for it |
| Notes do not appear on the investigation | The finding is not linked to an investigation; fill in the *Investigation* field |

Logs: the action writes to `index=_internal sourcetype=splunkd component=sendmodalert action="approved_response_*"` and to the search log of the action; the agent writes to `C:\ProgramData\ApprovedResponse\agent.log`.

## Upgrade and uninstall

- **Upgrade the app:** install the new package with *Upgrade app* checked (or replace it on the deployer). Settings in `local/` are kept.
- **Upgrade the agent:** run the new script with `-Upgrade` (reuses the installed configuration, the task account and the encrypted credential).
- **Uninstall the agent:** `.\ApprovedResponseAgent.ps1 -Uninstall` removes the scheduled task and the credential, and keeps the log and the quarantine folder (restore any quarantined files first).
- **Uninstall the app:** remove it in *Manage Apps* or from `etc/apps`. The mailbox index and its data stay until you delete them; delete the agent users, HEC tokens and the gMSA if no longer used.

## Known limitations

- Approvers can write to the queue directly through the REST API (that is how the action writes). They are authorized approvers anyway, the agent guardrails still apply, and `_audit` records the call; give `approved_response_analyst` only to people allowed to approve responses.
- The audit copy of the request in the index is best effort: if a deployment does not let the analyst session write through `receivers/simple`, the request still works and the agent result carries the approver.
- The results arrive in about one to two minutes (the agent polls every minute).
- Only Windows agents. Linux and macOS endpoints are not supported.
- No calls to the Microsoft Defender for Endpoint API (isolation, indicators, Live Response); planned for a future version.
- Response templates (the *Response* tab of the investigation) can describe the steps, but only Splunk SOAR can run an action from a template task.

## Release notes

### 1.0.0

- First public version: four adaptive response actions (disable and enable AD user, quarantine and restore file), Configuration page, *Response audit* dashboard, `approved_response_agent` and `approved_response_analyst` roles.
- Generic response agent (Identity and Endpoint roles) and AD preparation script with gMSA and minimal delegation.
- Request queue in a KV Store collection writable only by approvers (the agents never execute events from the index), unattended agent install (`-CredentialFile`) and `-Upgrade`.
- Passes Splunk AppInspect (precert mode, cloud and all checks) with no failures.

## Support and license

- Author: SOTEEERO. Support is provided on a best-effort basis through the contact on the Splunkbase listing.
- Copyright 2026 SOTEEERO. Licensed under the Apache License, Version 2.0 ([LICENSE.txt](LICENSE.txt)).
- The app sends no data outside your Splunk deployment and collects no telemetry.
