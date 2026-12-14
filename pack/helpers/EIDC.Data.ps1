<#PSScriptInfo
.VERSION 2026.12
.GUID 6aa7ca15-57cc-495d-962d-169ff55cff72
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
Reads Microsoft Graph data for the Entra ID Checkup pack tests.
url: Microsoft Graph beta overview - https://learn.microsoft.com/graph/api/overview?view=graph-rest-beta
#>

# Reads one Graph path and its query string through Invoke-MtGraphRequest (beta, paged, cached by Maester).
function Invoke-EIDCGraph {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri)

    $path, $query = $Uri -split '\?', 2
    $extra = @{}
    $select = $null
    $filter = $null
    foreach ($pair in @($query -split '&' | Where-Object { $_ })) {
        $key, $value = $pair -split '=', 2
        $key = [uri]::UnescapeDataString($key)
        $value = [uri]::UnescapeDataString($value)
        switch ($key) {
            '$select' { $select = $value -split ',' }
            '$filter' { $filter = $value }
            default { $extra[$key] = $value }
        }
    }
    if ($select -and $filter) { Invoke-MtGraphRequest -RelativeUri $path -ApiVersion 'beta' -Select $select -Filter $filter -QueryParameters $extra }
    elseif ($select) { Invoke-MtGraphRequest -RelativeUri $path -ApiVersion 'beta' -Select $select -QueryParameters $extra }
    elseif ($filter) { Invoke-MtGraphRequest -RelativeUri $path -ApiVersion 'beta' -Filter $filter -QueryParameters $extra }
    else { Invoke-MtGraphRequest -RelativeUri $path -ApiVersion 'beta' -QueryParameters $extra }
}

function Get-EIDCGraphItem {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri)
    Invoke-EIDCGraph -Uri $Uri
}

function Get-EIDCSource {
    @{
        ca          = 'identity/conditionalAccess/policies'
        locations   = 'identity/conditionalAccess/namedLocations'
        authz       = 'policies/authorizationPolicy'
        methods     = 'policies/authenticationMethodsPolicy'
        secdefaults = 'policies/identitySecurityDefaultsEnforcementPolicy'
        adminconsent= 'policies/adminConsentRequestPolicy'
        appmgmt     = 'policies/defaultAppManagementPolicy'
        devicepolicy= 'policies/deviceRegistrationPolicy'
        selfsignup  = 'policies/authenticationFlowsPolicy'
        claims      = 'policies/claimsMappingPolicies'
        hrd         = 'policies/homeRealmDiscoveryPolicies'
        settings    = 'settings'
        org         = 'organization'
        domains     = 'domains'
        skus        = 'subscribedSkus'
        lifecycle   = 'groupLifecyclePolicies'
        users       = 'users?$select=id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled,lastPasswordChangeDateTime,usageLocation,externalUserState,createdDateTime,otherMails,mail,assignedLicenses,identities,signInActivity&$top=500'
        usersbasic  = 'users?$select=id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled,lastPasswordChangeDateTime,usageLocation,externalUserState,createdDateTime,otherMails,mail,assignedLicenses,licenseAssignmentStates,identities&$top=999'
        registration= 'reports/authenticationMethods/userRegistrationDetails'
        groups      = 'groups?$select=id,displayName,securityEnabled,mailEnabled,groupTypes,onPremisesSyncEnabled,isAssignableToRole,isManagementRestricted,membershipRule,membershipRuleProcessingState,assignedLicenses&$top=999'
        groupowners = 'groups?$select=id&$expand=owners($select=id)&$top=999'
        groupmembers= 'groups?$select=id&$expand=members($select=id)&$top=999'
        devices     = 'devices?$select=id,displayName,accountEnabled,approximateLastSignInDateTime,trustType,isCompliant,isManaged,operatingSystem&$top=999'
        apps        = 'applications?$select=id,appId,displayName,passwordCredentials,keyCredentials,web,spa,publicClient,requiredResourceAccess&$top=999'
        appowners   = 'applications?$select=id,appId,displayName&$expand=owners($select=id)&$top=999'
        appfic      = 'applications?$select=id,displayName&$expand=federatedIdentityCredentials&$top=999'
        sps         = 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,passwordCredentials,keyCredentials,replyUrls,appRoleAssignmentRequired,accountEnabled,tags,preferredSingleSignOnMode&$top=999'
        grants      = 'oauth2PermissionGrants?$top=999'
        assignments = 'roleManagement/directory/roleAssignments?$expand=principal'
        eligible    = 'roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal'
        active      = 'roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal'
        pim         = 'policies/roleManagementPolicyAssignments?$filter=scopeId eq ''/'' and scopeType eq ''DirectoryRole''&$expand=policy($expand=rules)'
        reviews     = 'identityGovernance/accessReviews/definitions'
        roledefs    = 'roleManagement/directory/roleDefinitions?$select=id,displayName'
        riskyusers  = 'identityProtection/riskyUsers?$filter=riskState eq ''atRisk'''
        detections  = 'identityProtection/riskDetections?$filter=riskState eq ''atRisk'''
        riskysps    = 'identityProtection/riskyServicePrincipals?$filter=riskState eq ''atRisk'''
        recommend   = 'directory/recommendations'
        onpremsync  = 'directory/onPremisesSynchronization'
        xtap        = 'policies/crossTenantAccessPolicy'
        xtapdefault = 'policies/crossTenantAccessPolicy/default'
        xtappartners= 'policies/crossTenantAccessPolicy/partners'
        xtapsync    = 'policies/crossTenantAccessPolicy/partners?$select=tenantId&$expand=identitySynchronization'
        mto         = 'tenantRelationships/multiTenantOrganization/tenants'
        blueprints  = 'applications/microsoft.graph.agentIdentityBlueprint'
        bpprincipals= 'servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal'
        agents      = 'servicePrincipals/microsoft.graph.agentIdentity'
        agentusers  = 'users/microsoft.graph.agentUser'
    }
}

# Named datasets used by the checks. Empty results that should never be empty throw, so a read problem is never a Pass.
function Get-EIDCData {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    $sources = Get-EIDCSource
    if (-not $sources.ContainsKey($Name)) { throw "Unknown dataset '$Name'." }
    $data = @(Invoke-EIDCGraph -Uri $sources[$Name])
    $mustHaveData = 'org', 'authz', 'methods', 'domains', 'skus', 'users', 'usersbasic', 'registration', 'assignments', 'pim'
    if ($Name -in $mustHaveData -and -not $data.Count) { throw "Dataset '$Name' returned no data. Check permissions and licensing." }
    $data
}

function New-EIDCResult {
    param($Status, $Evidence)
    $Status | Select-Object @{ n = 'Status'; e = { $_ } }, @{ n = 'Evidence'; e = { $Evidence } }
}

# Application permissions granted on one resource API (Microsoft Graph by default), by permission name.
function Get-EIDCGraphAppRole {
    [CmdletBinding()]
    param([string]$Permission, [string]$ResourceAppId = (Get-EIDCConstant 'graphAppId'))
    $sp = Invoke-EIDCGraph -Uri "servicePrincipals(appId='$ResourceAppId')?`$select=id,appRoles"
    # An unread resource must never look like "no app holds this permission".
    if (-not $sp.id) { throw "Couldn't read the service principal for resource appId $ResourceAppId." }
    $ids = @($sp.appRoles | Where-Object { $_.value -match $Permission }).id
    Get-EIDCGraphItem "servicePrincipals/$($sp.id)/appRoleAssignedTo?`$top=999" | Where-Object { $_.appRoleId -in $ids }
}

# Values that never change. Microsoft's published IDs and this pack's own lists.
function Get-EIDCConstant {
    param([Parameter(Mandatory)][string]$Name)
    $values = @{
        phishResistant   = '00000000-0000-0000-0000-000000000004'
        globalAdmin      = '62e90394-69f5-4237-9190-012177145e10'
        microsoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
        graphAppId       = '00000003-0000-0000-c000-000000000000'
        sharePointAppId  = '00000003-0000-0ff1-ce00-000000000000'
        personalMail     = '(gmail|outlook|hotmail|yahoo|live|icloud|aol|proton)\.'
        criticalRoles    = [ordered]@{
            '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
            'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
            '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
            '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
            '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
            '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
            'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
            '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
            'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
            'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
            '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2' = 'Hybrid Identity Administrator'
            'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
            '966707d0-3269-4727-9be2-8c3a10f19b9d' = 'Password Administrator'
            '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
        }
    }
    $values[$Name]
}
