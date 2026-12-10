<#PSScriptInfo
.VERSION 2026.12
.GUID 25a757a1-036e-4b3b-b10e-a12efb744e78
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
Verify federation setting changes.
url: Verify federation setting changes - https://learn.microsoft.com/entra/architecture/security-operations-infrastructure
#>
function Test-MPEIDC1154 {
    <#
    .SYNOPSIS
    Verify federation setting changes.
    .DESCRIPTION
    A changed signing certificate or issuer lets someone else sign in as your users. This lists the last 30 days.
    Source check: EID-154 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1154
    .LINK
    https://learn.microsoft.com/entra/architecture/security-operations-infrastructure
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1154',
        Title        = 'Verify federation setting changes',
        Product      = 'entra',
        Feature      = 'change-monitoring',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Critical',
        Control      = 'nist-800-53-r5:CM-3',
        Permission   = 'Graph:Application:AuditLog.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ChangeMonitoring',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCAuditSummary (Get-EIDCAudit "activityDisplayName eq 'Set federation settings on domain'" 30)) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AuditLog.Read.All."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Critical'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
