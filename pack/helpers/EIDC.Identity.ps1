<#PSScriptInfo
.VERSION 2026.12
.GUID 66a904e4-f6e5-4f9f-adc8-b7c7d2dc3b48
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

function Get-EIDCMethod { param($Id) (Get-EIDCData methods).authenticationMethodConfigurations | Where-Object { $_.id -eq $Id } }

function Get-EIDCPimRule {
    param($RuleId, [string[]]$RoleId = @((Get-EIDCConstant 'criticalRoles').Keys))
    Get-EIDCData pim | Where-Object { $_.roleDefinitionId -in $RoleId } |
        Select-Object @{ n = "displayName"; e = { $critical = Get-EIDCConstant 'criticalRoles'; if ($critical.Contains($_.roleDefinitionId)) { $critical[$_.roleDefinitionId] } else { (Get-EIDCRoleName)[$_.roleDefinitionId] } } }, roleDefinitionId, policyId,
                      @{ n = "rule"; e = { $_.policy.rules | Where-Object { $_.id -eq $RuleId } } }
}

# Role display names by role definition ID.
function Get-EIDCRoleName {
    $name = @{}
    Get-EIDCData roledefs | ForEach-Object { $name[$_.id] = $_.displayName }
    $name
}

# User IDs in a group, nested groups included.
function Get-EIDCGroupUserId { param($GroupId) (Get-EIDCGraphItem "groups/$GroupId/transitiveMembers/microsoft.graph.user?`$select=id").id }

function Get-EIDCRegistration { param($Ids) Get-EIDCData registration | Where-Object { $_.id -in $Ids } }

function Get-EIDCRoleMember {
    param([string[]]$RoleId = @((Get-EIDCConstant 'criticalRoles').Keys))
    @(Get-EIDCData assignments) + @(Get-EIDCData eligible) | Where-Object { $_.roleDefinitionId -in $RoleId }
}

function Get-EIDCRoleUser {
    param([string[]]$RoleId = @((Get-EIDCConstant 'criticalRoles').Keys))
    $ids = (Get-EIDCRoleMember $RoleId | Where-Object { $_.principal.'@odata.type' -match "user$" }).principalId | Sort-Object -Unique
    $direct = @(Get-EIDCData usersbasic | Where-Object { $_.id -in $ids })
    $groupIds = (Get-EIDCRoleMember $RoleId | Where-Object { $_.principal.'@odata.type' -match "group$" }).principalId | Sort-Object -Unique
    $nested = @($groupIds | ForEach-Object { Get-EIDCGraphItem "groups/$_/transitiveMembers/microsoft.graph.user?`$select=id" }).id
    @($direct) + @(Get-EIDCData usersbasic | Where-Object { $_.id -in $nested }) | Sort-Object id -Unique
}

function Get-EIDCApproverCount {
    param($Approver)
    # Distinct users who can approve: single users plus the direct user members of approver groups.
    # Service principals and nested groups can't approve, and a user listed twice is one approver.
    # The groupmembers dataset returns up to 20 members per group, enough to tell if there are two.
    $group = @(Get-EIDCData groupmembers)
    @($Approver | ForEach-Object {
        $id = $_.groupId
        if ($_.userId) { $_.userId }
        elseif ($id) { ($group | Where-Object { $_.id -eq $id }).members | Where-Object { -not $_.'@odata.type' -or $_.'@odata.type' -match "user$" } | ForEach-Object { $_.id } }
    } | Sort-Object -Unique).Count
}
function Test-EIDCLicense { param($Plan) [bool](Get-EIDCData skus | ForEach-Object { $_.servicePlans } | Where-Object { $_.servicePlanName -match $Plan }) }
