<#PSScriptInfo
.VERSION 2026.12
.GUID 15ae200d-d750-42ad-ba17-de2a7f3ffd7e
.AUTHOR Chad Cox
    https://blogs.technet.microsoft.com/chadcox/
    https://github.com/chadmcox
.COMPANYNAME
.COPYRIGHT This Sample Code is provided for the purpose of illustration only and is not
intended to be used in a production environment.  THIS SAMPLE CODE AND ANY
RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER
EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND/OR FITNESS FOR A PARTICULAR PURPOSE.  We grant You a
nonexclusive, royalty-free right to use and modify the Sample Code and to
reproduce and distribute the object code form of the Sample Code, provided
that You agree: (i) to not use Our name, logo, or trademarks to market Your
software product in which the Sample Code is embedded; (ii) to include a valid
copyright notice on Your software product in which the Sample Code is embedded;
and (iii) to indemnify, hold harmless, and defend Us and Our suppliers from and
against any claims or lawsuits, including attorneys` fees, that arise or result
from the use or distribution of the Sample Code..
.description
Remove sync accounts from retired servers.
url: Remove sync accounts from retired servers - https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions
#>
function Test-MPEIDC1147 {
    <#
    .SYNOPSIS
    Remove sync accounts from retired servers.
    .DESCRIPTION
    Unused sync accounts keep privileged directory access.
    Source check: EID-147 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1147
    .LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1147',
        Title        = 'Remove sync accounts from retired servers',
        Product      = 'entra',
        Feature      = 'account-lifecycle',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(3)',
        Permission   = ('Graph:Application:AuditLog.Read.All', 'Graph:Application:GroupMember.Read.All', 'Graph:Application:Organization.Read.All', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.AccountLifecycle',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }; $ids = @(Get-EIDCSyncUser).id; Test-EIDCNone (Get-EIDCData users | Where-Object { $_.id -in $ids -and (Test-EIDCOld $_.signInActivity.lastSignInDateTime 30) -and (Test-EIDCOld $_.signInActivity.lastNonInteractiveSignInDateTime 30) })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AuditLog.Read.All, GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
        } else {
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
        }
        return $null
    }

    switch ($Result.Status) {
        'Pass' {
            Add-MtTestResultDetail -Result "Well done. $($Result.Evidence)"
            return $true
        }
        'Fail' {
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'High'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
