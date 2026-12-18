<#PSScriptInfo
.VERSION 2026.12
.GUID 33e17bdf-5cd3-4ba3-9730-827f63de09c3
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
Keep the Conditional Access policy set manageable.
url: Keep the Conditional Access policy set manageable - https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access
#>
function Test-MPEIDC1130 {
    <#
    .SYNOPSIS
    Keep the Conditional Access policy set manageable.
    .DESCRIPTION
    Very large policy sets are hard to reason about, and Microsoft Entra allows at most 240 policies per tenant in any state. This fails above 150 enabled policies or at 200 or more in total.
    Source check: EID-130 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1130
    .LINK
    https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1130',
        Title        = 'Keep the Conditional Access policy set manageable',
        Product      = 'entra',
        Feature      = 'conditional-access',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Low',
        Control      = 'nist-800-53-r5:AC-3',
        Permission   = 'Graph:Application:Policy.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ConditionalAccess',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $all = @(Get-EIDCData ca); $enabled = @($all | Where-Object { $_.state -eq "enabled" }); Test-EIDCPass ($enabled.Count -le 150 -and $all.Count -lt 200) "$($enabled.Count) enabled policies, $($all.Count) in total (any state). The tenant limit is 240 policies in any state."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Low'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
