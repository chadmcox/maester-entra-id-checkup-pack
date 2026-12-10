<#PSScriptInfo
.VERSION 2026.12
.GUID e46a8021-aec7-45c8-8b37-844bf7974d90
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
Remove app consents from admin accounts.
url: Remove app consents from admin accounts - https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions
#>
function Test-MPEIDC1048 {
    <#
    .SYNOPSIS
    Remove app consents from admin accounts.
    .DESCRIPTION
    An app consented by an admin acts with that admin's access.
    Source check: EID-048 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1048
    .LINK
    https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1048',
        Title        = 'Remove app consents from admin accounts',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = ('Graph:Application:Application.Read.All', 'Graph:Application:Directory.Read.All', 'Graph:Application:GroupMember.Read.All', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $admins = @(Get-EIDCRoleUser).id; Test-EIDCNone (Get-EIDCSpName (Get-EIDCGrant -ConsentType "Principal" | Where-Object { $_.principalId -in $admins }).clientId) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Application.Read.All, Directory.Read.All, GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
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
