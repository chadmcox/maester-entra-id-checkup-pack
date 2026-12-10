<#PSScriptInfo
.VERSION 2026.12
.GUID 3afeb453-a98e-4534-9701-b625651c29e6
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
Review dynamic groups that include everyone.
url: Review dynamic groups that include everyone - https://learn.microsoft.com/entra/identity/users/groups-dynamic-membership
#>
function Test-MPEIDC1032 {
    <#
    .SYNOPSIS
    Review dynamic groups that include everyone.
    .DESCRIPTION
    A rule that matches every user also matches new, guest and service accounts, so any access on the group goes to all of them.
    Source check: EID-032 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1032
    .LINK
    https://learn.microsoft.com/entra/identity/users/groups-dynamic-membership
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1032',
        Title        = 'Review dynamic groups that include everyone',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = 'Graph:Application:Group.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCData groups | Where-Object { $_.membershipRule -match "user\.objectId\s+-ne\s+null" }) "Review"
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Medium'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
