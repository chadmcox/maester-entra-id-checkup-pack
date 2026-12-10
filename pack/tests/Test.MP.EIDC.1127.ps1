<#PSScriptInfo
.VERSION 2026.12
.GUID b6c0edd7-4ff5-4cbc-9454-534ce1595a2b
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
Review guests using personal email.
url: Review guests using personal email - https://learn.microsoft.com/entra/external-id/add-users-administrator
#>
function Test-MPEIDC1127 {
    <#
    .SYNOPSIS
    Review guests using personal email.
    .DESCRIPTION
    Personal mailboxes aren't controlled by a partner organization.
    Source check: EID-127 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1127
    .LINK
    https://learn.microsoft.com/entra/external-id/add-users-administrator
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1127',
        Title        = 'Review guests using personal email',
        Product      = 'entra',
        Feature      = 'external-identities',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:AC-2',
        Permission   = 'Graph:Application:User.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ExternalIdentities',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCData usersbasic | Where-Object { $_.userType -eq "Guest" -and $_.mail -match "@$(Get-EIDCConstant 'personalMail')" }) "Review"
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
