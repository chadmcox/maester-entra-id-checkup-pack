<#PSScriptInfo
.VERSION 2026.12
.GUID bd4864f4-1c59-4764-a506-5a47a443cf92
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
Check synced users with no password change date.
url: Check synced users with no password change date - https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization
#>
function Test-MPEIDC1070 {
    <#
    .SYNOPSIS
    Check synced users with no password change date.
    .DESCRIPTION
    A missing date suggests password data isn't flowing correctly from Active Directory.
    Source check: EID-070 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1070
    .LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1070',
        Title        = 'Check synced users with no password change date',
        Product      = 'entra',
        Feature      = 'hybrid-identity',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:CM-6',
        Permission   = 'Graph:Application:User.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.HybridIdentity',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCMemberUser | Where-Object { $_.onPremisesSyncEnabled -and -not $_.lastPasswordChangeDateTime })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: User.Read.All."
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
