<#PSScriptInfo
.VERSION 2026.12
.GUID fd6214c8-3917-45ea-aadb-b17da96e17ff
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
Keep foreign service principal credential blocking enforced.
url: Restrictions on service principal credentials - https://learn.microsoft.com/entra/identity-platform/service-principal-credential-restrictions
#>
function Test-MPEIDC4034 {
    <#
    .SYNOPSIS
    Keep foreign service principal credential blocking enforced.
    .DESCRIPTION
    Adding a credential to another tenant's service principal is a way to persist. The default app management policy can block it.
    Graph beta is used because Microsoft documents this setting on the beta endpoint only.
    .EXAMPLE
    Test-MPEIDC4034
    .LINK
    https://learn.microsoft.com/entra/identity-platform/service-principal-credential-restrictions
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.4034',
        Title        = 'Keep foreign service principal credential blocking enforced',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
            $policy = Get-EIDCData appmgmt | Select-Object -First 1
            # A policy that wasn't returned must never look like a pass or a fail.
            if (-not $policy.id) { throw "Couldn't read the default app management policy." }
            $block = $policy.servicePrincipalRestrictions.credentials.foreignServicePrincipalCredentialAddition
            if (-not $block) { New-EIDCResult "Review" "The policy returned no foreignServicePrincipalCredentialAddition setting. Check Entra ID > Enterprise apps > Application policies."; continue }
            $state = "policy isEnabled=$($policy.isEnabled); restriction state=$($block.state)"
            if (-not $policy.isEnabled -or $block.state -in "disabled", "audit") { New-EIDCResult "Fail" "Not enforced: $state." }
            elseif ($block.state -ne "enabled") { New-EIDCResult "Review" "Unrecognized state: $state." }
            elseif ($block.restrictForServicePrincipalsCreatedAfterDateTime -or @($block.excludeActors.PSObject.Properties.Value | Where-Object { $_ }).Count) {
                New-EIDCResult "Review" "Enforced with a limit: $state; created after '$($block.restrictForServicePrincipalsCreatedAfterDateTime)'; review excluded callers."
            }
            else { New-EIDCResult "Pass" "Enforced: $state. Exceptions set by custom app management policies are not checked." }
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Policy.Read.All."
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
