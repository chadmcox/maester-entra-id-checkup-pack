<#PSScriptInfo
.VERSION 2026.12
.GUID f58dbfc6-9f5f-48c0-8222-ff687a713d2a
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
Check what sync accounts are accessing.
url: Check what sync accounts are accessing - https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions
#>
function Test-MPEIDC1144 {
    <#
    .SYNOPSIS
    Check what sync accounts are accessing.
    .DESCRIPTION
    Directory sync accounts should only talk to sync services. Review their sign-ins.
    Source check: EID-144 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1144
    .LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1144',
        Title        = 'Check what sync accounts are accessing',
        Product      = 'entra',
        Feature      = 'monitoring',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Critical',
        Control      = 'nist-800-53-r5:AU-6',
        Permission   = ('Graph:Application:GroupMember.Read.All', 'Graph:Application:Organization.Read.All', 'Graph:Application:RoleEligibilitySchedule.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:User.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.Monitoring',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Test-EIDCHybrid)) { Skip-EIDCCloud; break }; New-EIDCResult "Review" "Review sign-ins for: $(Format-EIDCItem @(Get-EIDCSyncUser))"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All."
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
