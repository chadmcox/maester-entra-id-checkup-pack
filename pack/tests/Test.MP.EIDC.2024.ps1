<#PSScriptInfo
.VERSION 2026.12
.GUID 3f3c520a-1482-4041-a45f-cccd46edf24b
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
Check multitenant organization members.
url: Check multitenant organization members - https://learn.microsoft.com/entra/identity/multi-tenant-organizations/multi-tenant-organization-overview
#>
function Test-MPEIDC2024 {
    <#
    .SYNOPSIS
    Check multitenant organization members.
    .DESCRIPTION
    Members get closer trust than ordinary partners. Global cloud only.
    Source check: XTAP-24 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC2024
    .LINK
    https://learn.microsoft.com/entra/identity/multi-tenant-organizations/multi-tenant-organization-overview
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.2024',
        Title        = 'Check multitenant organization members',
        Product      = 'entra',
        Feature      = 'cross-tenant-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-3',
        Permission   = ('Graph:Application:MultiTenantOrganization.ReadBasic.All', 'Graph:Application:Organization.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.Cross-TenantAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $false)]
        [MaesterParameter(Setting = 'EIDC.ApprovedPartnerTenantIds')]
        [string[]]$ApprovedPartnerTenantId = @()
    )

    try {
        $Result = @(do {
        $homeTenantId = (Get-EIDCData org | Select-Object -First 1).id
        Test-EIDCUnapproved -Approved $ApprovedPartnerTenantId (Get-EIDCData mto | Where-Object { $_.tenantId -ne $homeTenantId }).tenantId
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: MultiTenantOrganization.ReadBasic.All, Organization.Read.All."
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
