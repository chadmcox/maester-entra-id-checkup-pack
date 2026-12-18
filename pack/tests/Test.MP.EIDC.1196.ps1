<#PSScriptInfo
.VERSION 2026.12
.GUID c3a778c2-1928-4e66-a1f0-32b1051ecb27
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
Exclude sync accounts from Temporary Access Pass.
url: Exclude sync accounts from Temporary Access Pass - https://learn.microsoft.com/entra/identity/authentication/howto-authentication-temporary-access-pass
#>
function Test-MPEIDC1196 {
    <#
    .SYNOPSIS
    Exclude sync accounts from Temporary Access Pass.
    .DESCRIPTION
    A pass issued to a sync account is an easy way to take it over. This fails when Temporary Access Pass is on and a sync account is in its included users and not in its excluded users or groups.
    Source check: EID-196 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1196
    .LINK
    https://learn.microsoft.com/entra/identity/authentication/howto-authentication-temporary-access-pass
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1196',
        Title        = 'Exclude sync accounts from Temporary Access Pass',
        Product      = 'entra',
        Feature      = 'hybrid-identity',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:CM-6',
        Permission   = ('Graph:Application:GroupMember.Read.All', 'Graph:Application:Organization.Read.All', 'Graph:Application:Policy.Read.AuthenticationMethod', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.HybridIdentity',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $tap = Get-EIDCMethod "TemporaryAccessPass"
        if ($tap.state -ne "enabled") { New-EIDCResult "Pass" "Temporary Access Pass is disabled."; break }
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }
        $members = { param($Target) @($Target | Where-Object { $_.id -and $_.id -ne "all_users" } | ForEach-Object { $_.id; Get-EIDCGraphItem "groups/$($_.id)/transitiveMembers/microsoft.graph.user?`$select=id" | ForEach-Object { $_.id } }) }
        $everyone = @($tap.includeTargets.id) -contains "all_users"
        $included = @(& $members $tap.includeTargets)
        $excluded = @(& $members $tap.excludeTargets)
        Test-EIDCNone (Get-EIDCSyncUser | Where-Object { ($everyone -or $_.id -in $included) -and $_.id -notin $excluded })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: GroupMember.Read.All, Organization.Read.All, Policy.Read.AuthenticationMethod, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Medium'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
