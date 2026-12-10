<#PSScriptInfo
.VERSION 2026.12
.GUID 2e7ef5be-da06-49d7-bdc7-7f72aa124911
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
Assign licenses through groups.
url: Assign licenses through groups - https://learn.microsoft.com/entra/fundamentals/licensing
#>
function Test-MPEIDC1039 {
    <#
    .SYNOPSIS
    Assign licenses through groups.
    .DESCRIPTION
    Group-based licensing is consistent and removes licenses automatically when people leave the group. This only checks that at least one group assigns licenses.
    Source check: EID-039 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1039
    .LINK
    https://learn.microsoft.com/entra/fundamentals/licensing
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1039',
        Title        = 'Assign licenses through groups',
        Product      = 'entra',
        Feature      = 'licensing-readiness',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Info',
        Permission   = 'Graph:Application:Group.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.LicensingReadiness',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCPass ([bool](Get-EIDCData groups | Where-Object { $_.assignedLicenses })) "At least one group assigns licenses."
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Group.Read.All."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Info'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
