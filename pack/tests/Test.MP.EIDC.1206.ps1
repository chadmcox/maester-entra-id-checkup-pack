<#PSScriptInfo
.VERSION 2026.12
.GUID 68de533a-2176-4147-9ac7-05ce24cbf785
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
Turn off cloud password validation in federated tenants.
url: Turn off cloud password validation in federated tenants - https://learn.microsoft.com/entra/identity/enterprise-apps/home-realm-discovery-policy
#>
function Test-MPEIDC1206 {
    <#
    .SYNOPSIS
    Turn off cloud password validation in federated tenants.
    .DESCRIPTION
    It lets cloud password checks bypass your federation controls.
    Source check: EID-206 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1206
    .LINK
    https://learn.microsoft.com/entra/identity/enterprise-apps/home-realm-discovery-policy
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1206',
        Title        = 'Turn off cloud password validation in federated tenants',
        Product      = 'entra',
        Feature      = 'hybrid-identity',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:CM-6',
        Permission   = ('Graph:Application:Domain.Read.All', 'Graph:Application:Policy.Read.All'),
        Service      = 'Graph',
        Tag          = 'EIDC.HybridIdentity',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        if (-not (Get-EIDCData domains | Where-Object { $_.authenticationType -eq "Federated" })) { New-EIDCResult "Skipped" "No federated domains."; break }
            Test-EIDCNone (Get-EIDCData hrd | Where-Object { ($_.definition -join "") -match '"AllowCloudPasswordValidation"\s*:\s*true' })
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Domain.Read.All, Policy.Read.All."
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Medium'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
