<#PSScriptInfo
.VERSION 2026.12
.GUID 6dc0606a-d30c-4646-9383-c19f4d4db3a6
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
Limit how many people are eligible for each role.
url: Limit how many people are eligible for each role - https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices
#>
function Test-MPEIDC1062 {
    <#
    .SYNOPSIS
    Limit how many people are eligible for each role.
    .DESCRIPTION
    Eligibility is access waiting to be activated. This flags critical roles with more than 10 eligible principals. The 10 is a pack threshold and not a Microsoft limit.
    Source check: EID-062 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1062
    .LINK
    https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1062',
        Title        = 'Limit how many people are eligible for each role',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = 'Graph:Application:RoleEligibilitySchedule.Read.Directory',
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCData eligible | Group-Object roleDefinitionId | Where-Object { (Get-EIDCConstant 'criticalRoles').Contains($_.Name) -and $_.Count -gt 10 } | ForEach-Object { "$((Get-EIDCConstant 'criticalRoles')[$_.Name])=$($_.Count)" }) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleEligibilitySchedule.Read.Directory."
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
