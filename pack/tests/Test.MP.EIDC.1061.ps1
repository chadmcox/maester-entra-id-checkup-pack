<#PSScriptInfo
.VERSION 2026.12
.GUID 68b9d66a-9370-4f41-ac60-b8054b437313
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
Use two or more approvers for role activation.
url: Use two or more approvers for role activation - https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
#>
function Test-MPEIDC1061 {
    <#
    .SYNOPSIS
    Use two or more approvers for role activation.
    .DESCRIPTION
    One approver is a bottleneck and a single point of compromise.
    Source check: EID-061 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1061
    .LINK
    https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1061',
        Title        = 'Use two or more approvers for role activation',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = ('Graph:Application:RoleManagementPolicy.Read.Directory', 'Graph:Application:GroupMember.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCPimRule "Approval_EndUser_Assignment" | Where-Object { $_.rule.setting.isApprovalRequired -and (Get-EIDCApproverCount $_.rule.setting.approvalStages.primaryApprovers) -lt 2 }) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleManagementPolicy.Read.Directory, GroupMember.Read.All."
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
