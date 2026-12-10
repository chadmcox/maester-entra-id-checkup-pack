<#PSScriptInfo
.VERSION 2026.12
.GUID c287840e-ded7-42f3-b656-746e374d6b3e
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
Limit Domain Services administrators.
url: Limit Domain Services administrators - https://learn.microsoft.com/entra/identity/domain-services/tutorial-create-instance-advanced
#>
function Test-MPEIDC1100 {
    <#
    .SYNOPSIS
    Limit Domain Services administrators.
    .DESCRIPTION
    Members administer the managed domain. This flags more than 5.
    Source check: EID-100 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1100
    .LINK
    https://learn.microsoft.com/entra/identity/domain-services/tutorial-create-instance-advanced
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1100',
        Title        = 'Limit Domain Services administrators',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = ('Graph:Application:Group.Read.All', 'Graph:Application:GroupMember.Read.All', 'Graph:Application:User.ReadBasic.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $g = Get-EIDCData groups | Where-Object { $_.displayName -eq "AAD DC Administrators" }; if (-not $g) { New-EIDCResult "Skipped" "No Domain Services administrator group."; break }; $m = @(Get-EIDCGraphItem "groups/$($g.id)/members?`$select=id,userPrincipalName"); Test-EIDCPass ($m.Count -le 5) "$($m.Count) members."
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Group.Read.All, GroupMember.Read.All, User.ReadBasic.All."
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
