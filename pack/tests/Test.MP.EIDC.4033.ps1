<#PSScriptInfo
.VERSION 2026.12
.GUID 19e1b495-cd9e-423e-879d-b5b5a39eb149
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
Require phishing-resistant MFA every time for risky sign-ins.
url: Configure risk policies - https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies
#>
function Test-MPEIDC4033 {
    <#
    .SYNOPSIS
    Require phishing-resistant MFA every time for risky sign-ins.
    .DESCRIPTION
    CISA SCuBA MS.AAD.2.3v2 and MS.AAD.2.4v1. Users excluded from the phishing-resistant policy need a second policy that requires MFA every time.
    .EXAMPLE
    Test-MPEIDC4033
    .LINK
    https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.4033',
        Title        = 'Require phishing-resistant MFA every time for risky sign-ins',
        Product      = 'entra',
        Feature      = 'identity-risk',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(12)',
        License      = 'AAD_PREMIUM_P2',
        Permission   = ('Graph:Application:Policy.Read.All', 'Graph:Application:GroupMember.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.IdentityRisk',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $false)]
        [MaesterParameter(Setting = 'EIDC.EmergencyAccountIds')]
        [string[]]$EmergencyAccountId = @()
    )

    try {
        $Result = @(do {
            $match = { (Test-EIDCRiskEveryTime $_) -and (Test-EIDCPhishingResistantGrant $_) -and (Test-EIDCAllUsers $_) }
            $strong = @(Get-EIDCPolicy | Where-Object $match)
            if (-not $strong.Count) { New-EIDCResult "Fail" "No enabled policy requires phishing-resistant MFA every time for medium and high sign-in risk for all users.$(Get-EIDCReportOnlyNote $match)"; continue }
            $mfa = @(Get-EIDCPolicy | Where-Object { (Test-EIDCRiskEveryTime $_) -and (Test-EIDCMfaGrant $_) })
            try {
                # Excluded means excluded by every phishing-resistant policy.
                $user = @($strong | ForEach-Object { Get-EIDCExcludedUserId $_ | Sort-Object -Unique } | Group-Object | Where-Object Count -eq $strong.Count | ForEach-Object Name | Where-Object { $_ -notin $EmergencyAccountId })
                $reach = @($mfa | ForEach-Object {
                    $u = $_.conditions.users
                    @{ all = Test-EIDCAllUsers $_; in = @($u.includeUsers) + @($u.includeGroups | Where-Object { $_ } | ForEach-Object { Get-EIDCGroupUserId $_ }); out = @(Get-EIDCExcludedUserId $_) }
                })
                $gap = @($user | Where-Object { $id = $_; -not ($reach | Where-Object { ($_.all -or $id -in $_.in) -and $id -notin $_.out }) })
            } catch {
                New-EIDCResult "Review" "Couldn't read the members of an excluded or targeted group ($($_.Exception.Message))."; continue
            }
            $role = @($strong[0].conditions.users.excludeRoles | Where-Object { $id = $_; $id -and @($strong | Where-Object { $_.conditions.users.excludeRoles -contains $id }).Count -eq $strong.Count })
            $roleGap = @($role | Where-Object { $id = $_; -not ($mfa | Where-Object { ((Test-EIDCAllUsers $_) -or $_.conditions.users.includeRoles -contains $id) -and $_.conditions.users.excludeRoles -notcontains $id }) })
            $guestGap = @($strong | Where-Object { Test-EIDCExcludesGuest $_ }).Count -eq $strong.Count -and -not ($mfa | Where-Object { (Test-EIDCAllUsers $_) -and -not (Test-EIDCExcludesGuest $_) })
            $uncovered = @($gap | ForEach-Object { "user $_" }) + @($roleGap | ForEach-Object { "role $_" }) + @(if ($guestGap) { "excluded guest or external users" })
            if ($uncovered.Count) { New-EIDCResult "Fail" "Excluded from phishing-resistant MFA with no every-time MFA policy: $(Format-EIDCItem $uncovered)." }
            else { New-EIDCResult "Pass" "Matched $(Format-EIDCItem $strong). Excluded users are covered by an every-time MFA policy or are emergency accounts." }
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Policy.Read.All, GroupMember.Read.All."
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
