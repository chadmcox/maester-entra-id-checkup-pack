<#PSScriptInfo
.VERSION 2026.12
.GUID a8714aa7-5440-415e-8edb-0a3ca0892e4e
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
Block risky sign-ins by admins.
url: Block risky sign-ins by admins - https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in
#>
function Test-MPEIDC1171 {
    <#
    .SYNOPSIS
    Block risky sign-ins by admins.
    .DESCRIPTION
    Any sign-in risk on an admin account deserves a stop.
    Source check: EID-171 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1171
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1171',
        Title        = 'Block risky sign-ins by admins',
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
        Test-EIDCRoleCoverage { (Test-EIDCAllApps $_) -and (Test-EIDCGrant $_ "block") -and $_.conditions.signInRiskLevels -contains "high" -and $_.conditions.signInRiskLevels -contains "medium" -and $_.conditions.signInRiskLevels -contains "low" }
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
