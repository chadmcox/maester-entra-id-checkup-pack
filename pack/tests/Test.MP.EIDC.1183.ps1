<#PSScriptInfo
.VERSION 2026.12
.GUID 5a08f7a6-b828-4690-aab8-6d75e7632eb0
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
Stop risky sign-ins registering MFA methods.
url: Stop risky sign-ins registering MFA methods - https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration
#>
function Test-MPEIDC1183 {
    <#
    .SYNOPSIS
    Stop risky sign-ins registering MFA methods.
    .DESCRIPTION
    Attackers register their own methods to keep access.
    Source check: EID-183 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1183
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1183',
        Title        = 'Stop risky sign-ins registering MFA methods',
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
        Test-EIDCPolicy { (Test-EIDCAllUsers $_) -and (Test-EIDCGrant $_ "block") -and $_.conditions.applications.includeUserActions -contains "urn:user:registersecurityinfo" -and $_.conditions.signInRiskLevels -contains "high" }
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
