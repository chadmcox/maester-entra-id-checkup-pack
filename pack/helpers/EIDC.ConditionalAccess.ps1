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

# Guests count as covered only for the B2B collaboration types the policy includes and doesn't exclude.
# A type list limited to some external tenants is partial, and so is an exclusion limited to some tenants.
function Get-EIDCGuestType {
    param($p)
    $u = $p.conditions.users
    $all = "b2bCollaborationGuest", "b2bCollaborationMember"
    $in = if ((Test-EIDCAllUsers $p) -or $u.includeUsers -contains "GuestsOrExternalUsers") { $all }
          elseif ($u.includeGuestsOrExternalUsers.externalTenants.membershipKind -ne "enumerated") { @($u.includeGuestsOrExternalUsers.guestOrExternalUserTypes -split "\s*,\s*") }
    $out = if ($u.excludeUsers -contains "GuestsOrExternalUsers") { $all } else { @($u.excludeGuestsOrExternalUsers.guestOrExternalUserTypes -split "\s*,\s*") }
    @($all | Where-Object { $_ -in $in -and $_ -notin $out })
}

function Test-EIDCGuest {
    param($p)
    @(Get-EIDCGuestType $p).Count -eq 2 -and $p.conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind -ne "enumerated"
}

function Test-EIDCGuestPartial {
    param($p)
    $u = $p.conditions.users
    "enumerated" -in $u.includeGuestsOrExternalUsers.externalTenants.membershipKind, $u.excludeGuestsOrExternalUsers.externalTenants.membershipKind -or @(Get-EIDCGuestType $p).Count -gt 0
}

# Pass on full guest coverage, Review when the matching policies cover only some guest types or tenants.
function Test-EIDCGuestPolicy {
    param([scriptblock]$Match)
    $found = @(Get-EIDCPolicy | Where-Object $Match)
    $full = @($found | Where-Object { Test-EIDCGuest $_ })
    $partial = @($found | Where-Object { Test-EIDCGuestPartial $_ })
    if ($full.Count) { New-EIDCResult "Pass" "Matched $(Format-EIDCItem $full). Review exclusions." }
    elseif ($partial.Count) { New-EIDCResult "Review" "Covers only some guests (needs B2B collaboration guests and members from every tenant): $(Format-EIDCItem $partial)." }
    else { New-EIDCResult "Fail" "No enabled policy covers guests.$(Get-EIDCReportOnlyNote $Match { Test-EIDCGuestPartial $_ })" }
}

function Test-EIDCMfa { param($p) (Test-EIDCGrant $p "mfa") -or $p.grantControls.authenticationStrength }

function Test-EIDCNoLocationExclusion { param($p) -not $p.conditions.locations.excludeLocations }

function Test-EIDCNoRisk { param($p) -not $p.conditions.signInRiskLevels -and -not $p.conditions.userRiskLevels }

# On a Fail, name report-only policies that would have matched, so the fix is to turn one on rather than build a new one.
function Get-EIDCReportOnlyNote {
    param([scriptblock]$Match, [scriptblock]$And = { $true })
    $ro = @(Get-EIDCData ca | Where-Object { $_.state -eq "enabledForReportingButNotEnforced" } | Where-Object $Match | Where-Object $And)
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
        # A role excluded from a policy isn't covered by it, even when the policy targets All users.
        -not ($found | Where-Object { ((Test-EIDCAllUsers $_) -or $_.conditions.users.includeRoles -contains $role) -and $_.conditions.users.excludeRoles -notcontains $role })
    } | ForEach-Object { (Get-EIDCConstant 'criticalRoles')[$_] }
    if (@($uncovered).Count) { New-EIDCResult "Fail" "Roles not covered $(Format-EIDCItem @($uncovered)).$(Get-EIDCReportOnlyNote $Match)" } else { New-EIDCResult "Pass" "All critical roles covered. Review exclusions." }
}

function Test-EIDCStrong { param($p) $p.grantControls.authenticationStrength.id -eq (Get-EIDCConstant 'phishResistant') }

# Medium and high sign-in risk, every user-facing app, reauthentication every time, and nothing else that narrows the policy.
function Test-EIDCRiskEveryTime {
    param($p)
    $c = $p.conditions
    (Test-EIDCAllApps $p) -and -not $c.applications.excludeApplications -and
    $c.signInRiskLevels -contains "medium" -and $c.signInRiskLevels -contains "high" -and -not $c.userRiskLevels -and
    -not $c.locations -and -not $c.platforms -and -not $c.devices -and ($c.clientAppTypes.Count -eq 0 -or $c.clientAppTypes -contains "all") -and
    $p.sessionControls.signInFrequency.isEnabled -and $p.sessionControls.signInFrequency.frequencyInterval -eq "everyTime"
}

# The strength must be required (not one OR choice) and allow only phishing-resistant methods.
function Test-EIDCPhishingResistantGrant {
    param($p)
    $g = $p.grantControls
    $allowed = @($g.authenticationStrength.allowedCombinations)
    if ($g.operator -eq "OR" -and $g.builtInControls) { return $false }
    (Test-EIDCStrong $p) -or ($allowed.Count -gt 0 -and -not @($allowed | Where-Object { $_ -notin "windowsHelloForBusiness", "fido2", "x509CertificateMultiFactor" }).Count)
}

function Test-EIDCMfaGrant {
    param($p)
    -not ($p.grantControls.operator -eq "OR" -and @($p.grantControls.builtInControls | Where-Object { $_ -ne "mfa" }).Count) -and (Test-EIDCMfa $p)
}

# Users a policy excludes by ID or group membership.
function Get-EIDCExcludedUserId {
    param($p)
    @($p.conditions.users.excludeUsers | Where-Object { $_ -and $_ -ne "GuestsOrExternalUsers" })
    $p.conditions.users.excludeGroups | Where-Object { $_ } | ForEach-Object { Get-EIDCGroupUserId $_ }
}

function Test-EIDCExcludesGuest {
    param($p)
    $p.conditions.users.excludeUsers -contains "GuestsOrExternalUsers" -or $p.conditions.users.excludeGuestsOrExternalUsers
}
