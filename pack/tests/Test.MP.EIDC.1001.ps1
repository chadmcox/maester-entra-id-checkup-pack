<#PSScriptInfo
.VERSION 2026.12
.GUID 055937ff-2646-4ec1-9b10-967a7cd56db9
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
Require phishing-resistant MFA for admins.
url: Require phishing-resistant MFA for admins - https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa
#>
function Test-MPEIDC1001 {
    <#
    .SYNOPSIS
    Require phishing-resistant MFA for admins.
    .DESCRIPTION
    Admin accounts are the most valuable phishing target. This looks for an enabled policy that requires the phishing-resistant strength for every critical role on all resources, with no risk condition or location exclusion.
    Source check: EID-001 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1001
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1001',
        Title        = 'Require phishing-resistant MFA for admins',
        Product      = 'entra',
        Feature      = 'authentication',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Critical',
        Control      = 'nist-800-53-r5:IA-2(1)',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Authentication',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCRoleCoverage { (Test-EIDCAllApps $_) -and (Test-EIDCStrong $_) -and (Test-EIDCNoRisk $_) -and (Test-EIDCNoLocationExclusion $_) }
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Critical'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
