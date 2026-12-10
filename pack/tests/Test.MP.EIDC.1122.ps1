<#PSScriptInfo
.VERSION 2026.12
.GUID 4d4826f7-0c25-464e-93fb-f734bfe9bba2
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
Match app policies to app assignments.
url: Match app policies to app assignments - https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps
#>
function Test-MPEIDC1122 {
    <#
    .SYNOPSIS
    Match app policies to app assignments.
    .DESCRIPTION
    If policy groups differ from app assignment groups, some users reach an app without its controls. Review by hand.
    Source check: EID-122 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1122
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1122',
        Title        = 'Match app policies to app assignments',
        Product      = 'entra',
        Feature      = 'conditional-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:AC-3',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ConditionalAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        New-EIDCResult "Review" "Compare app assignment groups with policy include groups for $(@(Get-EIDCPolicy | Where-Object { -not (Test-EIDCAllApps $_) }).Count) app-scoped policies."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Low'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
