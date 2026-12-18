<#PSScriptInfo
.VERSION 2026.12
.GUID 582f5fd0-5024-4803-80c8-ddda0d110b6f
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
Keep role activations short.
url: Keep role activations short - https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
#>
function Test-MPEIDC1068 {
    <#
    .SYNOPSIS
    Keep role activations short.
    .DESCRIPTION
    Long activations behave like standing access. This flags critical roles that allow more than 2 hours and other admin roles that allow more than 6 hours. PIM allows 1 to 24 hours and the two limits are pack recommendations.
    Source check: EID-068 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1068
    .LINK
    https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1068',
        Title        = 'Keep role activations short',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = ('Graph:Application:RoleManagementPolicy.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory'),
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            # Maximum activation (Expiration_EndUser_Assignment of each role's own policy): critical roles 2 hours, every other directory role 6 hours.
            # Only a duration above the limit fails. A missing or unreadable duration is reported, never passed.
            $critical = Get-EIDCConstant 'criticalRoles'
            $name = @{}
            try { Get-EIDCData roledefs | ForEach-Object { $name[$_.id] = $_.displayName } } catch { }
            # Critical roles first, so they show in the evidence even when every role is over the limit.
            Test-EIDCNone (Get-EIDCData pim | Sort-Object { -not $critical.Contains($_.roleDefinitionId) } | ForEach-Object {
                $role = $_.roleDefinitionId
                $limit = if ($critical.Contains($role)) { 2 } else { 6 }
                $max = ($_.policy.rules | Where-Object { $_.id -eq "Expiration_EndUser_Assignment" }).maximumDuration
                $hours = try { [System.Xml.XmlConvert]::ToTimeSpan($max).TotalHours } catch { $null }
                $label = "$(if ($name[$role]) { $name[$role] } else { $critical[$role] }) (role $role, policy $($_.policyId))"
                if ($null -eq $hours) { "$label`: duration '$max' missing or unreadable, limit ${limit}h" }
                elseif ($hours -gt $limit) { "$label`: $max is ${hours}h, limit ${limit}h" }
            })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleManagementPolicy.Read.Directory, RoleManagement.Read.Directory."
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
