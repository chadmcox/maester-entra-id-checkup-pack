<#PSScriptInfo
.VERSION 2026.12
.GUID 80a5b0ef-4560-472f-8991-2ad21846595c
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
Control personal Microsoft accounts.
url: Control personal Microsoft accounts - https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2
#>
function Test-MPEIDC2031 {
    <#
    .SYNOPSIS
    Control personal Microsoft accounts.
    .DESCRIPTION
    Personal accounts are an easy way to move data out.
    Source check: XTAP-31 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC2031
    .LINK
    https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.2031',
        Title        = 'Control personal Microsoft accounts',
        Product      = 'entra',
        Feature      = 'cross-tenant-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-3',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Cross-TenantAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            $msa = Get-EIDCPartner | Where-Object { $_.tenantId -eq "9188040d-6c67-4c5b-b112-36a304b66dad" } | Select-Object -First 1
            $source = if ($null -ne $msa.tenantRestrictions) { "partner entry" } else { "default" }
            $s = if ($null -ne $msa.tenantRestrictions) { $msa.tenantRestrictions } else { (Get-EIDCXtap).tenantRestrictions }
            $detail = "source=$source; users=$($s.usersAndGroups.accessType) $($s.usersAndGroups.targets.target -join ','); apps=$($s.applications.accessType) $($s.applications.targets.target -join ',')"
            if (Test-EIDCBlocked $s) { New-EIDCResult "Review" "Configured. $detail. Enforcement not verified: needs Global Secure Access, a corporate proxy or a Windows policy." }
            else { New-EIDCResult "Fail" "Not blocked. $detail." }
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Medium'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
