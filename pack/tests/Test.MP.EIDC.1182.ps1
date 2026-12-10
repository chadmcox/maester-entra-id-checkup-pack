<#PSScriptInfo
.VERSION 2026.12
.GUID 2093016c-3f78-4cb0-958b-73ac706bfd2e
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
Block risky sign-ins to admin portals.
url: Block risky sign-ins to admin portals - https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in
#>
function Test-MPEIDC1182 {
    <#
    .SYNOPSIS
    Block risky sign-ins to admin portals.
    .DESCRIPTION
    Admin portals shouldn't accept doubtful sign-ins.
    Source check: EID-182 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1182
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1182',
        Title        = 'Block risky sign-ins to admin portals',
        Product      = 'entra',
        Feature      = 'identity-risk',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(12)',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.IdentityRisk',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCPolicy { (Test-EIDCAllUsers $_) -and (Test-EIDCGrant $_ "block") -and $_.conditions.applications.includeApplications -match "^(All|MicrosoftAdminPortals)$" -and $_.conditions.signInRiskLevels -contains "high" -and $_.conditions.signInRiskLevels -contains "medium" }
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'High'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
