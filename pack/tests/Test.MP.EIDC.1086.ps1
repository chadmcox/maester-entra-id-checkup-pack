<#PSScriptInfo
.VERSION 2026.12
.GUID e700e660-d1e7-4616-bdc8-c24a1b0205f9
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
Verify recent consent grants.
url: Verify recent consent grants - https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent
#>
function Test-MPEIDC1086 {
    <#
    .SYNOPSIS
    Verify recent consent grants.
    .DESCRIPTION
    New consents can be the first sign of a consent phishing attack. This lists the last 7 days.
    Source check: EID-086 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1086
    .LINK
    https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1086',
        Title        = 'Verify recent consent grants',
        Product      = 'entra',
        Feature      = 'monitoring',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AU-6',
        Permission   = 'Graph:Application:AuditLog.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Monitoring',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCAuditSummary (Get-EIDCAudit "activityDisplayName eq 'Consent to application'")) "Review"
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'High'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
