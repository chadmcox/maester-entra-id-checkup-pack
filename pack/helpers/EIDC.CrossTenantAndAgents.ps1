<#PSScriptInfo
.VERSION 2026.12
.GUID dbc14370-24ee-47a5-bf86-c480e21b2333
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

function Get-EIDCEffective { param($Partner, $Name) if ($null -ne $Partner.$Name) { $Partner.$Name } else { (Get-EIDCXtap).$Name } }

function Get-EIDCPartner { Get-EIDCData xtappartners }

function Get-EIDCXtap { Get-EIDCData xtapdefault | Select-Object -First 1 }

function Test-EIDCBlocked { param($Setting) $Setting.usersAndGroups.accessType -eq "blocked" -and $Setting.applications.accessType -eq "blocked" }

function Test-EIDCUnapproved {
    param([object[]]$TenantId, [string[]]$Approved = @())
    $other = @($TenantId | Where-Object { $_ -and $_ -notin $Approved })
    Test-EIDCNone $other $(if ($Approved.Count) { "Fail" } else { "Review" })
}
