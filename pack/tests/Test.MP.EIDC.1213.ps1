<#PSScriptInfo
.VERSION 2026.12
.GUID 2a743604-3eb6-488d-beb0-1ac1296783ed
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
Keep exclusion groups small.
url: Keep exclusion groups small - https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups
#>
function Test-MPEIDC1213 {
    <#
    .SYNOPSIS
    Keep exclusion groups small.
    .DESCRIPTION
    A large exclusion group leaves many users unprotected. This flags groups over 10 percent of members.
    Source check: EID-213 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1213
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1213',
        Title        = 'Keep exclusion groups small',
        Product      = 'entra',
        Feature      = 'conditional-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-3',
        Permission   = ('Graph:Application:Group.Read.All', 'Graph:Application:GroupMember.Read.All', 'Graph:Application:Policy.Read.All', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.ConditionalAccess',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $total = @(Get-EIDCData usersbasic | Where-Object { $_.accountEnabled -and $_.userType -eq "Member" }).Count
            Test-EIDCNone (Get-EIDCExclusionGroup | Where-Object { @(Get-EIDCGraphItem "groups/$($_.id)/transitiveMembers/microsoft.graph.user?`$select=id").Count -gt ($total * 0.1) }) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Group.Read.All, GroupMember.Read.All, Policy.Read.All, User.Read.All, User.ReadBasic.All."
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
