# Regression tests for the P1 items in issue #7 (role coverage, critical roles, guest coverage,
# authentication context reach, SharePoint app roles, own tenant in the multitenant organization).
# All IDs are placeholders, except Microsoft's built-in role template IDs and application IDs.
BeforeAll {
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    Get-ChildItem "$PSScriptRoot/../pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { . $_.FullName }
    . "$PSScriptRoot/Support/Set-EIDCGraphRoute.ps1"

    $script:ga = '62e90394-69f5-4237-9190-012177145e10'

    function New-Ca {
        param([hashtable]$Users = @{ includeUsers = @('All') }, [hashtable]$Apps = @{ includeApplications = @('All') }, $Grant = 'mfa', $State = 'enabled', $Strength)
        $g = @{ builtInControls = @($Grant | Where-Object { $_ }) }
        if ($Strength) { $g.authenticationStrength = @{ id = $Strength } }
        [pscustomobject]@{ id = 'ca1'; displayName = 'Policy'; state = $State
            conditions = [pscustomobject]@{ users = [pscustomobject]$Users; applications = [pscustomobject]$Apps }
            grantControls = [pscustomobject]$g }
    }
    function New-Pim {
        param($RoleId, [string[]]$Enabled = @(), $Claim)
        $rules = @([pscustomobject]@{ id = 'Enablement_EndUser_Assignment'; enabledRules = $Enabled })
        if ($Claim) { $rules += [pscustomobject]@{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $true; claimValue = $Claim } }
        [pscustomobject]@{ roleDefinitionId = $RoleId; policyId = "p-$RoleId"; policy = [pscustomobject]@{ rules = $rules } }
    }
}

Describe 'Critical role coverage (MP.EIDC.1001)' {
    BeforeEach { Mock Add-MtTestResultDetail {} }
    It 'passes when All users has phishing-resistant MFA' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(New-Ca -Strength '00000000-0000-0000-0000-000000000004' -Grant $null)))
        Test-MPEIDC1001 | Should -Be $true
    }
    It 'fails when the All users policy excludes Global Administrator' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(New-Ca -Users @{ includeUsers = @('All'); excludeRoles = @($ga) } -Strength '00000000-0000-0000-0000-000000000004' -Grant $null)))
        Test-MPEIDC1001 | Should -Be $false
    }
    It 'treats <name> as a critical role' -ForEach @(
        @{ name = 'Authentication Administrator'; id = 'c4e39bd9-1100-46d3-8c65-fb160da0071f' }
        @{ name = 'Password Administrator'; id = '966707d0-3269-4727-9be2-8c3a10f19b9d' }
        @{ name = 'Helpdesk Administrator'; id = '729827e3-9c14-49f7-bb1b-9608f156bbb8' }
    ) {
        (Get-EIDCConstant 'criticalRoles')[$id] | Should -Be $name
    }
}

Describe 'Guest coverage (MP.EIDC.2015)' {
    BeforeEach { Mock Add-MtTestResultDetail {} }
    It 'passes for All users with no guest exclusion' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(New-Ca)))
        Test-MPEIDC2015 | Should -Be $true
    }
    It 'fails when All users excludes all guests' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(New-Ca -Users @{ includeUsers = @('All'); excludeUsers = @('GuestsOrExternalUsers') })))
        Test-MPEIDC2015 | Should -Be $false
    }
    It 'is a Review when only one B2B collaboration type is covered' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(New-Ca -Users @{ includeGuestsOrExternalUsers = [pscustomobject]@{ guestOrExternalUserTypes = 'b2bCollaborationGuest' } })))
        Test-MPEIDC2015 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*' }
    }
}

Describe 'Authentication context on activation (MP.EIDC.1065)' {
    BeforeEach { Mock Add-MtTestResultDetail {} }
    It '<title>' -ForEach @(
        @{ title = 'fails when the context policy targets directory roles only'; users = @{ includeRoles = @('62e90394-69f5-4237-9190-012177145e10') }; expected = $false }
        @{ title = 'fails when the context policy excludes an eligible user'; users = @{ includeUsers = @('All'); excludeUsers = @('user-1') }; expected = $false }
        @{ title = 'fails when the context policy excludes the group of an eligible user'; users = @{ includeUsers = @('All'); excludeGroups = @('grp-x') }; expected = $false }
        @{ title = 'passes when the context policy reaches every eligible user'; users = @{ includeUsers = @('All'); excludeUsers = @('breakglass') }; expected = $true }
    ) {
        $claimApps = @{ includeApplications = @(); includeAuthenticationContextClassReferences = @('c1') }
        Set-EIDCGraphRoute @(
            @('^policies/roleManagementPolicyAssignments', @(New-Pim $ga -Claim 'c1')),
            @('^identity/conditionalAccess/policies$', @(New-Ca -Users $users -Apps $claimApps)),
            @('^roleManagement/directory/roleEligibilityScheduleInstances', @([pscustomobject]@{ roleDefinitionId = $ga; principalId = 'user-1'; principal = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user' } })),
            @('^groups/grp-x/transitiveMembers', @([pscustomobject]@{ id = 'user-1' }))
        )
        Test-MPEIDC1065 | Should -Be $expected
    }
    It 'checks Administrator roles outside the critical list' {
        Set-EIDCGraphRoute @(
            @('^policies/roleManagementPolicyAssignments', @(New-Pim 'role-teams')),
            @('^roleManagement/directory/roleDefinitions', @([pscustomobject]@{ id = 'role-teams'; displayName = 'Teams Administrator' }))
        )
        Test-MPEIDC1065 | Should -Be $false
    }
}

Describe 'File and site permissions (MP.EIDC.1142)' {
    BeforeEach { Mock Add-MtTestResultDetail {} }
    It '<title>' -ForEach @(
        @{ title = 'lists a SharePoint Online application role for review'; graph = 'none'; spo = 'r-spo'; reviewed = $true }
        @{ title = 'lists a Graph Files application role for review'; graph = 'r-files'; spo = 'none'; reviewed = $true }
        @{ title = 'ignores Sites.Selected'; graph = 'r-selected'; spo = 'none'; reviewed = $false }
    ) {
        $roles = @([pscustomobject]@{ id = 'r-selected'; value = 'Sites.Selected' }, [pscustomobject]@{ id = 'r-files'; value = 'Files.Read.All' })
        Set-EIDCGraphRoute @(
            @("appId='00000003-0000-0000-c000-000000000000'", [pscustomobject]@{ id = 'graph-sp'; appRoles = $roles }),
            @("appId='00000003-0000-0ff1-ce00-000000000000'", [pscustomobject]@{ id = 'spo-sp'; appRoles = @([pscustomobject]@{ id = 'r-spo'; value = 'Sites.FullControl.All' }) }),
            @('^servicePrincipals/graph-sp/appRoleAssignedTo', @([pscustomobject]@{ principalId = 'app-1'; appRoleId = $graph })),
            @('^servicePrincipals/spo-sp/appRoleAssignedTo', @([pscustomobject]@{ principalId = 'app-1'; appRoleId = $spo })),
            @('^servicePrincipals$', @([pscustomobject]@{ id = 'app-1'; displayName = 'Backup app' }))
        )
        if ($reviewed) {
            Test-MPEIDC1142 | Should -BeNullOrEmpty
            Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*Backup app*' }
        }
        else { Test-MPEIDC1142 | Should -Be $true }
    }
    It 'does not pass when the Graph service principal cannot be read' {
        Set-EIDCGraphRoute @(, @('^nothing$', @()))
        Test-MPEIDC1142 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'Error' }
    }
}

Describe 'Own tenant in the multitenant organization (MP.EIDC.2024)' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        Set-EIDCGraphRoute @(
            @('^organization$', @([pscustomobject]@{ id = 'tenant-home' })),
            @('^tenantRelationships/multiTenantOrganization/tenants', @([pscustomobject]@{ tenantId = 'tenant-home' }, [pscustomobject]@{ tenantId = 'tenant-b' }))
        )
    }
    It 'does not list the home tenant' {
        Test-MPEIDC2024 -ApprovedPartnerTenantId 'tenant-b' | Should -Be $true
    }
    It 'still fails for an unapproved member' {
        Test-MPEIDC2024 -ApprovedPartnerTenantId 'tenant-c' | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -like '*tenant-b*' -and $Result -notlike '*tenant-home*' }
    }
}
