<#PSScriptInfo
.VERSION 2026.12
.GUID 8f46cf5a-6004-48c2-ae82-d9445dcae6d8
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
Replace personal accounts that use your domain.
url: Replace personal accounts that use your domain - https://learn.microsoft.com/entra/external-id/add-users-administrator
#>
function Test-MPEIDC1037 {
    <#
    .SYNOPSIS
    Replace personal accounts that use your domain.
    .DESCRIPTION
    A personal Microsoft account on your company domain looks like a work account but isn't under your control.
    Source check: EID-037 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1037
    .LINK
    https://learn.microsoft.com/entra/external-id/add-users-administrator
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1037',
        Title        = 'Replace personal accounts that use your domain',
        Product      = 'entra',
        Feature      = 'external-identities',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-2',
        Permission   = ('Graph:Application:Domain.Read.All', 'Graph:Application:User.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.ExternalIdentities',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCData usersbasic | Where-Object { $_.identities.issuer -contains "MicrosoftAccount" -and (@(Get-EIDCData domains).id -contains ($_.mail -split "@")[-1]) })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Domain.Read.All, User.Read.All."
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
