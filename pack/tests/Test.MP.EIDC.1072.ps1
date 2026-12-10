<#PSScriptInfo
.VERSION 2026.12
.GUID 16c35d37-3b64-4db6-9ea3-291ae9eaf449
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
Disable apps nobody uses.
url: Disable apps nobody uses - https://learn.microsoft.com/entra/identity/monitoring-health/recommendation-remove-unused-apps
#>
function Test-MPEIDC1072 {
    <#
    .SYNOPSIS
    Disable apps nobody uses.
    .DESCRIPTION
    Unused apps keep credentials and permissions that can be abused.
    Source check: EID-072 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1072
    .LINK
    https://learn.microsoft.com/entra/identity/monitoring-health/recommendation-remove-unused-apps
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1072',
        Title        = 'Disable apps nobody uses',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = ('Graph:Application:Application.Read.All', 'Graph:Application:AuditLog.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $false)]
        [MaesterParameter(Setting = 'EIDC.StaleDays')]
        [int]$StaleDays = 90
    )

    try {
        $Result = @(do {
        $activity = @(Get-EIDCGraphItem "reports/servicePrincipalSignInActivities"); $recent = @($activity | Where-Object { -not (Test-EIDCOld $_.lastSignInActivity.lastSignInDateTime $StaleDays) }).appId; Test-EIDCNone (Get-EIDCThirdPartySp | Where-Object { $_.accountEnabled -and $_.appId -notin $recent }) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Application.Read.All, AuditLog.Read.All."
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
