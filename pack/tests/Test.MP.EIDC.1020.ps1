<#PSScriptInfo
.VERSION 2026.12
.GUID 7c924a43-fb5f-48eb-8d15-417e1df6bd7e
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
Retire legacy service principals.
url: Retire legacy service principals - https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration
#>
function Test-MPEIDC1020 {
    <#
    .SYNOPSIS
    Retire legacy service principals.
    .DESCRIPTION
    Legacy service principals have no app registration to manage them properly.
    Source check: EID-020 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1020
    .LINK
    https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1020',
        Title        = 'Retire legacy service principals',
        Product      = 'entra',
        Feature      = 'workload-credentials',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:IA-5',
        Permission   = 'Graph:Application:Application.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.WorkloadCredentials',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCData sps | Where-Object { $_.servicePrincipalType -eq "Legacy" })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Application.Read.All."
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
