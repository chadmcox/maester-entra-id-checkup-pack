<#PSScriptInfo
.VERSION 2026.12
.GUID 19d72b64-c9bb-46ca-b9e9-d7f242aa3c8c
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
Review members of exclusion groups regularly.
url: Review members of exclusion groups regularly - https://learn.microsoft.com/entra/id-governance/access-reviews-overview
#>
function Test-MPEIDC1197 {
    <#
    .SYNOPSIS
    Review members of exclusion groups regularly.
    .DESCRIPTION
    Exclusion groups bypass controls and tend to grow.
    Source check: EID-197 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1197
    .LINK
    https://learn.microsoft.com/entra/id-governance/access-reviews-overview
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1197',
        Title        = 'Review members of exclusion groups regularly',
        Product      = 'entra',
        Feature      = 'access-governance',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2',
        Permission   = ('Graph:Application:AccessReview.Read.All', 'Graph:Application:Group.Read.All', 'Graph:Application:Policy.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.AccessGovernance',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            $groups = @(Get-EIDCExclusionGroup)
            # Only recurring, unfinished reviews of the full membership count: /groups/{id}/members or /transitiveMembers,
            # or ./members under an instance scope of that one group. A guest-only filter adds text after members, so it does not match.
            # An inactive-users review uses the same query with inactiveDuration, so it is left out by type.
            $review = @(Get-EIDCData reviews | Where-Object { $_.settings.recurrence.pattern.type -and $_.status -ne "Completed" -and -not $_.scope.inactiveDuration -and $_.scope.'@odata.type' -notmatch "InactiveUsers" })
            Test-EIDCNone ($groups | Where-Object {
                $id = $_.id
                -not ($review | Where-Object { $_.scope.query -match "^/groups/$id/(members|transitiveMembers)$" -or ($_.scope.query -match "^\./(members|transitiveMembers)$" -and $_.instanceEnumerationScope.query -eq "/groups/$id") })
            })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AccessReview.Read.All, Group.Read.All, Policy.Read.All."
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
