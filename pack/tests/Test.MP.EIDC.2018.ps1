<#PSScriptInfo
.VERSION 2026.12
.GUID a0c9f59a-e4f6-451d-985a-16e069f4467b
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
Limit automatic redemption to your own tenants.
url: Limit automatic redemption to your own tenants - https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview
#>
function Test-MPEIDC2018 {
    <#
    .SYNOPSIS
    Limit automatic redemption to your own tenants.
    .DESCRIPTION
    For third parties it removes an important consent step when both tenants allow it.
    Source check: XTAP-18 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC2018
    .LINK
    https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.2018',
        Title        = 'Limit automatic redemption to your own tenants',
        Product      = 'entra',
        Feature      = 'cross-tenant-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:IA-2',
        Permission   = 'Graph:Application:Policy.Read.All',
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
        Test-EIDCUnapproved -Approved $ApprovedPartnerTenantId (Get-EIDCPartner | Where-Object { $a = Get-EIDCEffective $_ "automaticUserConsentSettings"; $a.inboundAllowed -or $a.outboundAllowed }).tenantId
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Policy.Read.All."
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
