<#PSScriptInfo
.VERSION 2026.12
.GUID 94fc1f63-941a-4aec-a1b1-dd0b95a0433d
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
License admins for ID Protection and PIM.
url: License admins for ID Protection and PIM - https://learn.microsoft.com/entra/fundamentals/licensing
#>
function Test-MPEIDC1184 {
    <#
    .SYNOPSIS
    License admins for ID Protection and PIM.
    .DESCRIPTION
    Risk detection and just-in-time access need a Microsoft Entra ID P2 license for each user covered. This lists users in the critical admin roles, directly or through groups, who have no license that includes the P2 service plan or whose P2 plan is switched off.
    Source check: EID-184 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1184
    .LINK
    https://learn.microsoft.com/entra/fundamentals/licensing
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1184',
        Title        = 'License admins for ID Protection and PIM',
        Product      = 'entra',
        Feature      = 'licensing-readiness',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Permission   = ('Graph:Application:GroupMember.Read.All', 'Graph:Application:LicenseAssignment.Read.All', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.LicensingReadiness',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $p2 = @(Get-EIDCData skus | ForEach-Object { $sku = $_; $sku.servicePlans | Where-Object { $_.servicePlanName -eq 'AAD_PREMIUM_P2' } | ForEach-Object { @{ SkuId = $sku.skuId; PlanId = $_.servicePlanId } } }); Test-EIDCNone (Get-EIDCRoleUser | Where-Object { $user = $_; -not ($user.assignedLicenses | Where-Object { $license = $_; $p2 | Where-Object { $_.SkuId -eq $license.skuId -and $_.PlanId -notin $license.disabledPlans } }) })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: GroupMember.Read.All, LicenseAssignment.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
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
