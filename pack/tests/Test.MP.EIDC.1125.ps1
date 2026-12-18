<#PSScriptInfo
.VERSION 2026.12
.GUID 43f1f97e-1bd2-42a9-9e9a-e3d7967d3d86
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
Keep accidental delete prevention on.
url: Keep accidental delete prevention on - https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-feature-prevent-accidental-deletes
#>
function Test-MPEIDC1125 {
    <#
    .SYNOPSIS
    Keep accidental delete prevention on.
    .DESCRIPTION
    Accidental delete prevention stops a sync mistake, such as an unselected OU, from deleting many cloud objects at once. This fails when the feature is turned off and shows the threshold when it is on.
    Source check: EID-125 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1125
    .LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-feature-prevent-accidental-deletes
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1125',
        Title        = 'Keep accidental delete prevention on',
        Product      = 'entra',
        Feature      = 'hybrid-identity',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:CM-6',
        Permission   = ('Graph:Application:Organization.Read.All', 'Graph:Application:OnPremDirectorySynchronization.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.HybridIdentity',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }; $prevention = @(Get-EIDCData onpremsync | ForEach-Object { $_.configuration.accidentalDeletionPrevention } | Where-Object { $_ } | Select-Object -First 1); if (-not $prevention.Count) { New-EIDCResult "Review" "The tenant did not return an accidental delete prevention setting."; break }; $type = $prevention[0].synchronizationPreventionType; Test-EIDCPass ($type -in 'enabledForCount', 'enabledForPercentage') "type=$type; threshold=$($prevention[0].alertThreshold). Confirm the threshold suits your directory size."
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Organization.Read.All, OnPremDirectorySynchronization.Read.All."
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
