<#PSScriptInfo
.VERSION 2026.12
.GUID fb15f93c-329f-4850-a7eb-3caa2ff142e4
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
Reduce high-impact delegated permissions.
url: Reduce high-impact delegated permissions - https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions
#>
function Test-MPEIDC1043 {
    <#
    .SYNOPSIS
    Reduce high-impact delegated permissions.
    .DESCRIPTION
    Permissions that change directory, role, app or mail data can be used for takeover or data theft.
    Source check: EID-043 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1043
    .LINK
    https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1043',
        Title        = 'Reduce high-impact delegated permissions',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Critical',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = ('Graph:Application:Application.Read.All', 'Graph:Application:Directory.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCSpName (Get-EIDCGrant -Scope "AppRoleAssignment\.ReadWrite\.All|RoleManagement\.ReadWrite|Directory\.ReadWrite\.All|Directory\.AccessAsUser\.All|Application\.ReadWrite\.All|Mail\.(Read|Send)").clientId) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Application.Read.All, Directory.Read.All."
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
