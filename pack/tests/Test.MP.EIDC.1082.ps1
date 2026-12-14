<#PSScriptInfo
.VERSION 2026.12
.GUID 2bda2ba3-f27c-4f8d-83e5-2c5db7a56b26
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
Secure emergency accounts with passkeys or certificates.
url: Secure emergency accounts with passkeys or certificates - https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access
#>
function Test-MPEIDC1082 {
    <#
    .SYNOPSIS
    Secure emergency accounts with passkeys or certificates.
    .DESCRIPTION
    Emergency accounts bypass many policies, so their sign-in method must be the strongest you have.
    Source check: EID-082 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1082
    .LINK
    https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1082',
        Title        = 'Secure emergency accounts with passkeys or certificates',
        Product      = 'entra',
        Feature      = 'authentication',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Critical',
        Control      = 'nist-800-53-r5:IA-2(1)',
        Permission   = 'Graph:Application:AuditLog.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Authentication',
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
        if (-not $EmergencyAccountId.Count) { New-EIDCResult "Skipped" "Provide -EmergencyAccountId."; break }
            $found = @(Get-EIDCRegistration $EmergencyAccountId)
            $weak = @($found | Where-Object { -not ($_.methodsRegistered -match "fido2|passKey|x509") })
            $unknown = @($EmergencyAccountId | Where-Object { $_ -notin $found.id })
            # An ID with no registration record (typo, disabled or deleted account) was not checked, so it can't pass.
            if (-not $weak.Count -and $unknown.Count) { New-EIDCResult "Review" "No registration record for $(Format-EIDCItem $unknown)." }
            else { Test-EIDCNone $weak }
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: AuditLog.Read.All."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Critical'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
