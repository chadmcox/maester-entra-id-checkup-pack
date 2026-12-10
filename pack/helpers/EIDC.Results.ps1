<#PSScriptInfo
.VERSION 2026.12
.GUID cf85673d-f747-458a-a41c-0da6fa3fa31a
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

function Format-EIDCItem {
    param([object[]]$Item)
    $names = $Item | Select-Object -First 15 | ForEach-Object {
        if ($_ -is [string]) { $_ } elseif ($_.userPrincipalName) { $_.userPrincipalName } elseif ($_.displayName -and $_.id) { "$($_.displayName) ($($_.id)$(if ($_.appId) { ", appId $($_.appId)" }))" } elseif ($_.displayName) { $_.displayName } else { $_.id }
    }
    "$($Item.Count): $($names -join '; ')"
}

function Test-EIDCNone {
    param([object[]]$Item, [string]$Found = "Fail")
    $Item = @($Item | Where-Object { $null -ne $_ })
    if ($Item.Count) { New-EIDCResult $Found (Format-EIDCItem $Item) } else { New-EIDCResult "Pass" "None found." }
}

function Test-EIDCOld { param($Date, [int]$Days) (-not $Date) -or ([datetime]$Date -lt (Get-Date).AddDays(-$Days)) }

function Test-EIDCPass { param([bool]$Condition, $Evidence) New-EIDCResult $(if ($Condition) { "Pass" } else { "Fail" }) $Evidence }
