<#PSScriptInfo
.VERSION 2026.12
.GUID dab390cb-096a-4879-9c89-bd8cf81688a8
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

function Get-EIDCGrant {
    param([string]$Scope, [string]$ConsentType)
    $ids = @(Get-EIDCThirdPartySp).id
    Get-EIDCData grants | Where-Object { $_.clientId -in $ids -and (-not $Scope -or $_.scope -match $Scope) -and (-not $ConsentType -or $_.consentType -eq $ConsentType) }
}

function Get-EIDCMemberUser { Get-EIDCData usersbasic | Where-Object { $_.userType -eq "Member" } }

function Get-EIDCSignInUser { Get-EIDCData users }

function Get-EIDCSpName { param($Ids) Get-EIDCData sps | Where-Object { $_.id -in $Ids } }

function Get-EIDCThirdPartySp { Get-EIDCData sps | Where-Object { $_.appOwnerOrganizationId -notin (Get-EIDCConstant 'microsoftTenants') -and $_.servicePrincipalType -eq "Application" } }
