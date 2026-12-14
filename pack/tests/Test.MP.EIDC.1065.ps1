<#PSScriptInfo
.VERSION 2026.12
.GUID d316bf3a-1557-4c82-a0b1-206ffe9331ea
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
Require MFA to activate admin roles.
url: Require MFA to activate admin roles - https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
#>
function Test-MPEIDC1065 {
    <#
    .SYNOPSIS
    Require MFA to activate admin roles.
    .DESCRIPTION
    Activation is the moment to prove it's really the admin.
    Source check: EID-065 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1065
    .LINK
    https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1065',
        Title        = 'Require MFA to activate admin roles',
        Product      = 'entra',
        Feature      = 'privileged-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-2(7)',
        Permission   = ('Graph:Application:RoleManagementPolicy.Read.Directory', 'Graph:Application:RoleManagement.Read.Directory', 'Graph:Application:GroupMember.Read.All', 'Graph:Application:Policy.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.PrivilegedAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            # Per role: MFA on activation, or an authentication context that an enabled Conditional Access policy enforces with MFA.
            # PIM falls back to MFA only when no Conditional Access policy targets the context; a disabled or report-only policy turns the fallback off.
            # The context policy must reach the people who activate: a policy scoped to directory roles doesn't apply (the user has no role yet),
            # and a policy that excludes an eligible user leaves that user without MFA and also stops the PIM fallback.
            $name = Get-EIDCRoleName
            $roleId = @(@((Get-EIDCConstant 'criticalRoles').Keys) + @($name.Keys | Where-Object { $name[$_] -match "Administrator$" }) | Sort-Object -Unique)
            $noMfa = @(Get-EIDCPimRule "Enablement_EndUser_Assignment" $roleId | Where-Object { $_.rule.enabledRules -notcontains "MultiFactorAuthentication" })
            $context = @(Get-EIDCPimRule "AuthenticationContext_EndUser_Assignment" $roleId | Where-Object { $_.rule.isEnabled -and $_.rule.claimValue })
            $result = @($noMfa | ForEach-Object {
                $role = $_.roleDefinitionId; $label = "$($_.displayName) ($role)"
                $claim = ($context | Where-Object { $_.roleDefinitionId -eq $role }).rule.claimValue
                if (-not $claim) { return "Fail|$label`: no MFA and no authentication context" }
                $target = @(Get-EIDCData ca | Where-Object { $_.conditions.applications.includeAuthenticationContextClassReferences -contains $claim })
                if (-not $target.Count) { return }
                $mfa = @($target | Where-Object { $_.state -eq "enabled" -and (Test-EIDCMfa $_) })
                if (-not $mfa.Count) { return "Fail|$label`: context $claim has no enabled policy that requires MFA" }
                $reach = @($mfa | Where-Object { (Test-EIDCAllUsers $_) -or $_.conditions.users.includeUsers -or $_.conditions.users.includeGroups })
                if (-not $reach.Count) { return "Fail|$label`: the policy for context $claim targets directory roles only, which doesn't apply at activation" }
                try {
                    $eligible = @(Get-EIDCData eligible | Where-Object { $_.roleDefinitionId -eq $role })
                    $eligibleUser = @($eligible | ForEach-Object { if ($_.principal.'@odata.type' -match "group$") { Get-EIDCGroupUserId $_.principalId } else { $_.principalId } } | Where-Object { $_ })
                    $eligibleGroup = @($eligible | Where-Object { $_.principal.'@odata.type' -match "group$" } | ForEach-Object { $_.principalId })
                    $clean = @($reach | Where-Object {
                        $u = $_.conditions.users
                        $exGroup = @($u.excludeGroups | Where-Object { $_ })
                        $excluded = @(@($u.excludeUsers | Where-Object { $_ }) + @($exGroup | ForEach-Object { Get-EIDCGroupUserId $_ }))
                        -not (@($eligibleUser | Where-Object { $_ -in $excluded }).Count -or @($eligibleGroup | Where-Object { $_ -in $exGroup }).Count)
                    })
                    if (-not $clean.Count) { "Fail|$label`: the policy for context $claim excludes an eligible user" }
                }
                catch { "Review|$label`: couldn't compare the exclusions of the policy for context $claim with eligible users ($($_.Exception.Message))" }
            })
            $fail = @($result | Where-Object { $_ -like "Fail|*" } | ForEach-Object { $_.Substring(5) })
            $review = @($result | Where-Object { $_ -like "Review|*" } | ForEach-Object { $_.Substring(7) })
            if ($fail.Count) { New-EIDCResult "Fail" "$(Format-EIDCItem $fail)$(if ($review.Count) { " Also review $(Format-EIDCItem $review)" })" }
            elseif ($review.Count) { New-EIDCResult "Review" (Format-EIDCItem $review) }
            else { New-EIDCResult "Pass" "None found." }
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleManagementPolicy.Read.Directory, RoleManagement.Read.Directory, GroupMember.Read.All, Policy.Read.All."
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
