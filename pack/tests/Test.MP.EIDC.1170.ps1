<#PSScriptInfo
.VERSION 2026.12
.GUID a7730d78-9e00-4dc7-83cf-b615b5018641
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
Protect synced users with no MFA and old passwords.
url: Protect synced users with no MFA and old passwords - https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign
#>
function Test-MPEIDC1170 {
    <#
    .SYNOPSIS
    Protect synced users with no MFA and old passwords.
    .DESCRIPTION
    Old passwords without MFA are easy to take over.
    Source check: EID-170 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1170
    .LINK
    https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1170',
        Title        = 'Protect synced users with no MFA and old passwords',
        Product      = 'entra',
        Feature      = 'authentication',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:IA-2(1)',
        Permission   = ('Graph:Application:AuditLog.Read.All', 'Graph:Application:Organization.Read.All', 'Graph:Application:User.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.Authentication',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }; $no = @(Get-EIDCData registration | Where-Object { -not $_.isMfaRegistered }).id; Test-EIDCNone (Get-EIDCMemberUser | Where-Object { $_.accountEnabled -and $_.onPremisesSyncEnabled -and $_.id -in $no -and (Test-EIDCOld $_.lastPasswordChangeDateTime 365) })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AuditLog.Read.All, Organization.Read.All, User.Read.All."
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
