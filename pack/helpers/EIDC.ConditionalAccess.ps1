<#PSScriptInfo
.VERSION 2026.12
.GUID 77007859-1733-40c1-8185-e80e294c9e28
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
Helper functions shared by the Entra ID Checkup pack tests.
url: Microsoft Graph beta overview - https://learn.microsoft.com/graph/api/overview?view=graph-rest-beta
#>

function Get-EIDCExclusionGroup {
    $ids = Get-EIDCPolicy | ForEach-Object { $_.conditions.users.excludeGroups } | Sort-Object -Unique
    Get-EIDCData groups | Where-Object { $_.id -in $ids }
}

function Get-EIDCPolicy { Get-EIDCData ca | Where-Object { $_.state -eq "enabled" } }

function Test-EIDCAllApps { param($p) $p.conditions.applications.includeApplications -contains "All" }

function Test-EIDCAllUsers { param($p) $p.conditions.users.includeUsers -contains "All" }

function Test-EIDCGrant { param($p, $c) $p.grantControls.builtInControls -contains $c }

function Test-EIDCGuest { param($p) (Test-EIDCAllUsers $p) -or $p.conditions.users.includeGuestsOrExternalUsers -or ($p.conditions.users.includeUsers -contains "GuestsOrExternalUsers") }

function Test-EIDCMfa { param($p) (Test-EIDCGrant $p "mfa") -or $p.grantControls.authenticationStrength }

function Test-EIDCNoLocationExclusion { param($p) -not $p.conditions.locations.excludeLocations }

function Test-EIDCNoRisk { param($p) -not $p.conditions.signInRiskLevels -and -not $p.conditions.userRiskLevels }

# On a Fail, name report-only policies that would have matched, so the fix is to turn one on rather than build a new one.
function Get-EIDCReportOnlyNote {
    param([scriptblock]$Match)
    $ro = @(Get-EIDCData ca | Where-Object { $_.state -eq "enabledForReportingButNotEnforced" } | Where-Object $Match)
    if ($ro.Count) { " Exists but report-only: $(@($ro | ForEach-Object { "$($_.displayName) ($($_.id))" }) -join '; ')." }
}

function Test-EIDCPolicy {
    param([scriptblock]$Match, [string]$Missing = "No enabled policy matches.")
    $found = @(Get-EIDCPolicy | Where-Object $Match)
    if ($found.Count) { New-EIDCResult "Pass" "Matched $(Format-EIDCItem $found). Review exclusions." } else { New-EIDCResult "Fail" "$Missing$(Get-EIDCReportOnlyNote $Match)" }
}

function Test-EIDCRoleCoverage {
    param([scriptblock]$Match)
    $found = @(Get-EIDCPolicy | Where-Object $Match)
    $uncovered = (Get-EIDCConstant 'criticalRoles').Keys | Where-Object {
        $role = $_
        -not ($found | Where-Object { (Test-EIDCAllUsers $_) -or $_.conditions.users.includeRoles -contains $role })
    } | ForEach-Object { (Get-EIDCConstant 'criticalRoles')[$_] }
    if (@($uncovered).Count) { New-EIDCResult "Fail" "Roles not covered $(Format-EIDCItem @($uncovered)).$(Get-EIDCReportOnlyNote $Match)" } else { New-EIDCResult "Pass" "All critical roles covered. Review exclusions." }
}

function Test-EIDCStrong { param($p) $p.grantControls.authenticationStrength.id -eq (Get-EIDCConstant 'phishResistant') }
