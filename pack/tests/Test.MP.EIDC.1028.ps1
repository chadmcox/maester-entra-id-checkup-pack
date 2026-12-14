<#PSScriptInfo
.VERSION 2026.12
.GUID 306ed7e5-8393-463d-905f-1593899f77d6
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
Review empty cloud security groups.
url: Review empty cloud security groups - https://learn.microsoft.com/entra/identity/users/groups-self-service-management
#>
function Test-MPEIDC1028 {
    <#
    .SYNOPSIS
    Review empty cloud security groups.
    .DESCRIPTION
    Empty groups clutter reviews and can later gain members who inherit forgotten access.
    Source check: EID-028 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1028
    .LINK
    https://learn.microsoft.com/entra/identity/users/groups-self-service-management
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1028',
        Title        = 'Review empty cloud security groups',
        Product      = 'entra',
        Feature      = 'directory-hygiene',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:CM-2',
        Permission   = ('Graph:Application:Group.Read.All', 'Graph:Application:Policy.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.DirectoryHygiene',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            $empty = @(Get-EIDCData groupmembers | Where-Object { -not $_.members }).id
            $caGroup = @(Get-EIDCPolicy | ForEach-Object { $_.conditions.users.includeGroups; $_.conditions.users.excludeGroups })
            # Empty is not proof of unused: Conditional Access, role-assignable and licence groups are kept. App role, access package, PIM and Copilot use are not checked.
            Test-EIDCNone (Get-EIDCData groups | Where-Object { $_.id -in $empty -and $_.securityEnabled -and -not $_.onPremisesSyncEnabled -and $_.groupTypes -notcontains "Unified" -and -not $_.isAssignableToRole -and -not @($_.assignedLicenses).Count -and $_.id -notin $caGroup }) "Review"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Group.Read.All, Policy.Read.All."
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
