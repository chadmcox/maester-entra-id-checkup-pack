<#PSScriptInfo
.VERSION 2026.12
.GUID c6c854c7-4589-41aa-9e41-94e8f1048bd9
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
Set a usage location for every user.
url: Set a usage location for every user - https://learn.microsoft.com/microsoft-365/admin/manage/assign-licenses-to-users
#>
function Test-MPEIDC1057 {
    <#
    .SYNOPSIS
    Set a usage location for every user.
    .DESCRIPTION
    Licenses can't be assigned to users without a usage location.
    Source check: EID-057 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1057
    .LINK
    https://learn.microsoft.com/microsoft-365/admin/manage/assign-licenses-to-users
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1057',
        Title        = 'Set a usage location for every user',
        Product      = 'entra',
        Feature      = 'licensing-readiness',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Permission   = 'Graph:Application:User.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.LicensingReadiness',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            Test-EIDCNone (Get-EIDCMemberUser | Where-Object { $_.accountEnabled -and -not $_.usageLocation -and (@($_.assignedLicenses).Count -or @($_.licenseAssignmentStates | Where-Object { $_.error -and $_.error -ne "None" }).Count) })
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
