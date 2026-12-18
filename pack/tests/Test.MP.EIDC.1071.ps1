<#PSScriptInfo
.VERSION 2026.12
.GUID 4d54ad77-96d8-4b92-ba1d-a93a0edb4107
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
Retire unsupported operating systems.
url: Retire unsupported operating systems - https://learn.microsoft.com/windows/release-health/supported-versions-windows-client
#>
function Test-MPEIDC1071 {
    <#
    .SYNOPSIS
    Retire unsupported operating systems.
    .DESCRIPTION
    Unsupported systems get no security updates. This lists enabled Windows devices seen in the last 180 days that run Windows 8.1 or older, Windows Server 2012 R2 or older, or Windows 10 (support ended Oct 14, 2025). Windows 10 builds 14393, 17763 and 19044 are skipped because they can be Long-Term Servicing releases that are still supported. Windows 10 devices enrolled in paid Extended Security Updates still appear.
    Source check: EID-071 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1071
    .LINK
    https://learn.microsoft.com/windows/release-health/supported-versions-windows-client
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1071',
        Title        = 'Retire unsupported operating systems',
        Product      = 'entra',
        Feature      = 'devices',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'High',
        Control      = 'nist-800-53-r5:AC-19',
        Permission   = 'Graph:Application:Device.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.Devices',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        $unsupported = @(Get-EIDCData devices | Where-Object {
            $_.accountEnabled -and -not (Test-EIDCOld $_.approximateLastSignInDateTime 180) -and $_.operatingSystem -match '^Windows' -and (
                $_.operatingSystem -match 'Windows Server (2003|2008|2012)' -or
                ($_.operatingSystemVersion -match '^(\d+)\.(\d+)\.(\d+)' -and ([int]$Matches[1] -lt 10 -or ($_.operatingSystem -eq 'Windows' -and [int]$Matches[1] -eq 10 -and [int]$Matches[3] -lt 22000 -and $Matches[3] -notin '14393', '17763', '19044')))
            )
        })
        Test-EIDCNone $unsupported
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Device.Read.All."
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
