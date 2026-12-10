<#PSScriptInfo
.VERSION 2026.12
.GUID 9d4d0245-d880-4ba9-a57d-fe8599c706ba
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
Expire unused Microsoft 365 groups.
url: Expire unused Microsoft 365 groups - https://learn.microsoft.com/entra/identity/users/groups-lifecycle
#>
function Test-MPEIDC1030 {
    <#
    .SYNOPSIS
    Expire unused Microsoft 365 groups.
    .DESCRIPTION
    Without expiry, abandoned teams and sites keep their data and members indefinitely.
    Source check: EID-030 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1030
    .LINK
    https://learn.microsoft.com/entra/identity/users/groups-lifecycle
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1030',
        Title        = 'Expire unused Microsoft 365 groups',
        Product      = 'entra',
        Feature      = 'directory-hygiene',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:CM-2',
        Permission   = 'Graph:Application:Directory.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.DirectoryHygiene',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $p = Get-EIDCData lifecycle | Select-Object -First 1; Test-EIDCPass ($p.managedGroupTypes -eq "All" -and $p.alternateNotificationEmails) "managedGroupTypes=$($p.managedGroupTypes)"
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Directory.Read.All."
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
