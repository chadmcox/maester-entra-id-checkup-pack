<#PSScriptInfo
.VERSION 2026.12
.GUID 8dcfb891-eef3-4a9e-83ce-4fd427424d7e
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
Disable synced users who no longer sign in.
url: Disable synced users who no longer sign in - https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts
#>
function Test-MPEIDC1025 {
    <#
    .SYNOPSIS
    Disable synced users who no longer sign in.
    .DESCRIPTION
    Dormant accounts keep their access and are rarely watched.
    Source check: EID-025 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1025
    .LINK
    https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1025',
        Title        = 'Disable synced users who no longer sign in',
        Product      = 'entra',
        Feature      = 'account-lifecycle',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-2(3)',
        Permission   = ('Graph:Application:AuditLog.Read.All', 'Graph:Application:User.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.AccountLifecycle',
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
        Test-EIDCNone (Get-EIDCSignInUser | Where-Object { $_.accountEnabled -and $_.onPremisesSyncEnabled -and (Test-EIDCOld $_.createdDateTime $StaleDays) -and (Test-EIDCOld $_.signInActivity.lastSuccessfulSignInDateTime $StaleDays) })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AuditLog.Read.All, User.Read.All."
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
