<#PSScriptInfo
.VERSION 2026.12
.GUID cbce6ba5-f07e-4013-8c9a-401c5530c3b7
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
Limit apps that can change group membership.
url: Limit apps that can change group membership - https://learn.microsoft.com/entra/architecture/security-operations-applications
#>
function Test-MPEIDC1212 {
    <#
    .SYNOPSIS
    Limit apps that can change group membership.
    .DESCRIPTION
    Group changes can grant access and roles.
    Source check: EID-212 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1212
    .LINK
    https://learn.microsoft.com/entra/architecture/security-operations-applications
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1212',
        Title        = 'Limit apps that can change group membership',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = 'Graph:Application:Application.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCSpName (Get-EIDCGraphAppRole "^(Group|GroupMember)\.ReadWrite\.All$").principalId) "Review"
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'High'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
