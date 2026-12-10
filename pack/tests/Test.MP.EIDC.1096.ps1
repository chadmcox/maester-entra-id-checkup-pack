<#PSScriptInfo
.VERSION 2026.12
.GUID 861da387-c0f0-45de-8d94-d7352ecd5f80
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
Keep directory sync healthy.
url: Keep directory sync healthy - https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-health-sync
#>
function Test-MPEIDC1096 {
    <#
    .SYNOPSIS
    Keep directory sync healthy.
    .DESCRIPTION
    Stale sync means disabled or changed users keep their old state in the cloud. This checks the last run and property conflicts.
    Source check: EID-096 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1096
    .LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-health-sync
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1096',
        Title        = 'Keep directory sync healthy',
        Product      = 'entra',
        Feature      = 'hybrid-identity',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:CM-6',
        Permission   = ('Graph:Application:Organization.Read.All', 'Graph:Application:User.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.HybridIdentity',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }; $t = (Get-EIDCData org).onPremisesLastSyncDateTime; $errors = @(Get-EIDCGraphItem "users?`$filter=$([uri]::EscapeDataString('onPremisesProvisioningErrors/any(p:p/category eq ''PropertyConflict'')'))&`$count=true&`$select=id,userPrincipalName"); Test-EIDCPass (-not (Test-EIDCOld $t 1) -and -not $errors.Count) "lastSync=$t; provisioning conflicts=$($errors.Count)"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Organization.Read.All, User.Read.All."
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
