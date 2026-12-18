<#PSScriptInfo
.VERSION 2026.12
.GUID 589447a4-da2d-4a4c-9bbb-a7df429b3a1b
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

function Get-EIDCAudit { param([string]$Filter, [int]$Days = 7) Get-EIDCGraphItem "auditLogs/directoryAudits?`$filter=$([uri]::EscapeDataString("activityDateTime ge $(Get-EIDCSince $Days) and $Filter"))" }

function Get-EIDCAuditSummary { param($Event) $Event | ForEach-Object { "$($_.activityDisplayName) by $($_.initiatedBy.user.userPrincipalName)$($_.initiatedBy.app.displayName)" } }

function Get-EIDCSignIn { param([string]$Filter, [int]$Days = 3) Get-EIDCGraphItem "auditLogs/signIns?`$filter=$([uri]::EscapeDataString("createdDateTime ge $(Get-EIDCSince $Days) and $Filter"))&`$top=999" }

function Get-EIDCSince { param([int]$Days) (Get-Date).ToUniversalTime().AddDays(-$Days).ToString("yyyy-MM-ddTHH:mm:ssZ") }

function Get-EIDCSyncUser { Get-EIDCRoleUser "d29b2b05-8046-44ba-8758-1e26182fcf32" }

function Skip-EIDCCloud { New-EIDCResult "Skipped" "Tenant does not synchronize from on-premises." }

function Get-EIDCTargetUserId {
    param($Target)
    @($Target | Where-Object { $_.id -and $_.id -ne "all_users" } | ForEach-Object { $_.id; Get-EIDCGraphItem "groups/$($_.id)/transitiveMembers/microsoft.graph.user?`$select=id" | ForEach-Object { $_.id } })
}

function Test-EIDCHybrid { [bool](Get-EIDCData org).onPremisesSyncEnabled }
