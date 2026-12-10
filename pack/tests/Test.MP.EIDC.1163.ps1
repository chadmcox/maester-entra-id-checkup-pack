<#PSScriptInfo
.VERSION 2026.12
.GUID e856cb1f-8dcd-4d1a-9f35-d2a783e14a35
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
Review apps in the Directory Writers role.
url: Review apps in the Directory Writers role - https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference
#>
function Test-MPEIDC1163 {
    <#
    .SYNOPSIS
    Review apps in the Directory Writers role.
    .DESCRIPTION
    The role is broader than most apps need.
    Source check: EID-163 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1163
    .LINK
    https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1163',
        Title        = 'Review apps in the Directory Writers role',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = ('Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory'),
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = & {
        Test-EIDCNone (Get-EIDCRoleMember "9360feb5-f418-4baa-8175-e2a00bac4301" | Where-Object { $_.principal.'@odata.type' -match "servicePrincipal$" } | ForEach-Object { $_.principal }) "Review"
        } | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory."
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
