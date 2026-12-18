<#PSScriptInfo
.VERSION 2026.12
.GUID 6a1583a4-88b6-4e0f-ba58-68ab17c6b93b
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
Check where sync accounts sign in from.
url: Check where sync accounts sign in from - https://learn.microsoft.com/entra/architecture/security-operations-infrastructure
#>
function Test-MPEIDC1146 {
    <#
    .SYNOPSIS
    Check where sync accounts sign in from.
    .DESCRIPTION
    A stolen sync account credential is most useful from an unknown address. This looks for an enabled policy that targets the Directory Synchronization Accounts role and blocks sign-in from all locations except the named locations you exclude.
    Source check: EID-146 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1146
    .LINK
    https://learn.microsoft.com/entra/architecture/security-operations-infrastructure
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1146',
        Title        = 'Check where sync accounts sign in from',
        Product      = 'entra',
        Feature      = 'monitoring',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AU-6',
        Permission   = ('Graph:Application:GroupMember.Read.All', 'Graph:Application:Organization.Read.All', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.Monitoring',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }
        Test-EIDCPolicy { $_.conditions.users.includeRoles -contains 'd29b2b05-8046-44ba-8758-1e26182fcf32' -and (Test-EIDCGrant $_ "block") -and $_.conditions.locations.includeLocations -contains "All" -and $_.conditions.locations.excludeLocations } "No enabled policy blocks the Directory Synchronization Accounts role everywhere except named locations."
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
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
