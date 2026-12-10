# SOC Response Actions for Microsoft Defender - prepares Active Directory for the identity agent with least privilege.
# Run once as a domain administrator, on a domain controller or a host with RSAT (ActiveDirectory module):
#
#   .\Prepare-IdentityAgent.ps1 -AgentComputer MGMT01 -AllowedOu 'OU=Users,OU=Corp,DC=example,DC=com' `
#       -ServiceAccountOu 'OU=Service Accounts,DC=example,DC=com'
#
# 1. KDS root key (required for gMSA). Created only with -CreateKdsRootKey; it takes effect after AD replication (up to 10 hours).
# 2. gMSA (default name gmsa-resp-ad): password managed by AD; only -AgentComputer can retrieve it.
# 3. Delegation: the gMSA can only read and write userAccountControl (enable/disable) of user objects
#    inside each -AllowedOu. Nothing else: no password reset, no group changes, nothing outside those OUs.
# 4. The scheduled task needs "Log on as a batch job" for the gMSA on -AgentComputer. This script does not
#    edit GPOs: it prints the SID to add to that right in the GPO that manages the agent host.
# Safe to run again. ASCII only on purpose.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$AgentComputer,
    [Parameter(Mandatory = $true)][string[]]$AllowedOu,
    [Parameter(Mandatory = $true)][string]$ServiceAccountOu,
    [string]$GmsaName = 'gmsa-resp-ad',
    [switch]$CreateKdsRootKey
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain
$computer = Get-ADComputer -Identity $AgentComputer

# 1. KDS root key
if (-not (Get-KdsRootKey)) {
    if (-not $CreateKdsRootKey) { throw 'No KDS root key in the forest. Run again with -CreateKdsRootKey and wait for replication.' }
    Add-KdsRootKey -EffectiveImmediately | Out-Null
    '1. KDS root key created. Wait for AD replication (up to 10 hours) before step 2 works everywhere.'
} else { '1. KDS root key already exists' }

# 2. gMSA
if (-not (Get-ADServiceAccount -Filter ('Name -eq "' + $GmsaName + '"'))) {
    New-ADServiceAccount -Name $GmsaName -DNSHostName ($GmsaName + '.' + $domain.DNSRoot) -Path $ServiceAccountOu `
        -PrincipalsAllowedToRetrieveManagedPassword $computer -Description 'Approved Response identity agent: only enables and disables user accounts in the allowed OUs'
    '2. gMSA ' + $GmsaName + ' created'
} else { '2. gMSA ' + $GmsaName + ' already exists' }
$account = $domain.NetBIOSName + '\' + $GmsaName + '$'

# 3. Minimal delegation (inherited only by user objects)
foreach ($ou in $AllowedOu) {
    Get-ADOrganizationalUnit -Identity $ou | Out-Null
    dsacls $ou /I:S /G ($account + ':RPWP;userAccountControl;user') | Out-Null
    '3. ' + $account + ' can read and write userAccountControl of users in ' + $ou
}

# 4. Batch logon right (manual, in your GPO)
$sid = (Get-ADServiceAccount -Identity $GmsaName).SID.Value
'4. Add *' + $sid + ' (' + $account + ') to "Log on as a batch job" in the GPO that applies to ' + $AgentComputer + '.'
'   Then, on ' + $AgentComputer + ': Install-ADServiceAccount ' + $GmsaName + '; Test-ADServiceAccount ' + $GmsaName
'   Install the agent with: -Role Identity -RunAs ''' + $account + ''' -AllowedOu ''' + ($AllowedOu -join ''',''') + ''''
