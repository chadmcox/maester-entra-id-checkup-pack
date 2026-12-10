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
        Permission   = ('Graph:Application:RoleManagementPolicy.Read.Directory', 'Graph:Application:Policy.Read.All'),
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
            $noMfa = @(Get-EIDCPimRule "Enablement_EndUser_Assignment" | Where-Object { $_.rule.enabledRules -notcontains "MultiFactorAuthentication" })
            $context = @(Get-EIDCPimRule "AuthenticationContext_EndUser_Assignment" | Where-Object { $_.rule.isEnabled -and $_.rule.claimValue })
            $gap = @($noMfa | Where-Object {
                $role = $_.roleDefinitionId
                $claim = ($context | Where-Object { $_.roleDefinitionId -eq $role }).rule.claimValue
                if (-not $claim) { return $true }
                $target = @(Get-EIDCData ca | Where-Object { $_.conditions.applications.includeAuthenticationContextClassReferences -contains $claim })
                $target.Count -and -not ($target | Where-Object { $_.state -eq "enabled" -and (Test-EIDCMfa $_) })
            })
            Test-EIDCNone $gap
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: RoleManagementPolicy.Read.Directory, Policy.Read.All."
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
