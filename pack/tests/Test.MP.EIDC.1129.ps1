<#PSScriptInfo
.VERSION 2026.12
.GUID ea527b67-9e9c-4779-91b1-5275b671c726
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
Investigate disabled devices that still sign in.
url: Investigate disabled devices that still sign in - https://learn.microsoft.com/entra/identity/devices/manage-stale-devices
#>
function Test-MPEIDC1129 {
    <#
    .SYNOPSIS
    Investigate disabled devices that still sign in.
    .DESCRIPTION
    Sign-ins from disabled devices fail with error 135011 and may mean a lost or misconfigured device.
    Source check: EID-129 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1129
    .LINK
    https://learn.microsoft.com/entra/identity/devices/manage-stale-devices
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1129',
        Title        = 'Investigate disabled devices that still sign in',
        Product      = 'entra',
        Feature      = 'devices',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Medium',
        Control      = 'nist-800-53-r5:AC-19',
        Permission   = 'Graph:Application:AuditLog.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Devices',
        Lifecycle    = 'Preview',
        LongRunning
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        Test-EIDCNone (Get-EIDCSignIn "status/errorCode eq 135011" | ForEach-Object { $_.deviceDetail.displayName } | Sort-Object -Unique)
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
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Medium'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
