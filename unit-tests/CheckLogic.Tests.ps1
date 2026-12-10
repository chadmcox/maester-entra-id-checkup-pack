# Scenario tests for the checks changed to match the module's fix-check-logic work:
# MP.EIDC.1065, 1068, 1061, 1197, 2031 and the report-only note on Conditional Access checks.
# Mirrors tests/Test-CheckLogic.ps1 in the Entra ID Checkup module. EID-066 has no pack test, so it is not here.
# All IDs are placeholders, except Microsoft's built-in role template IDs and the Microsoft accounts tenant ID.
BeforeAll {
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    Get-ChildItem "$PSScriptRoot/../pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { . $_.FullName }

    $script:ga = '62e90394-69f5-4237-9190-012177145e10'
    $script:pra = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
    $script:msa = '9188040d-6c67-4c5b-b112-36a304b66dad'

    # Mocks Invoke-MtGraphRequest. Each key is a regex matched against "<relative URI>|<$expand>", so groups and
    # groups with members can be told apart. Values go through JSON so the tests see objects shaped like Graph output.
    function Set-EIDCScenario {
        param([hashtable]$Data)
        $script:Scenario = $Data
        Mock Invoke-MtGraphRequest {
            $Key = "$([string]$RelativeUri[0])|$($QueryParameters['$expand'])"
            $Hit = $script:Scenario.Keys | Where-Object { $Key -match $_ } | Select-Object -First 1
            if ($Hit) { ConvertTo-Json -Depth 12 -InputObject @($script:Scenario[$Hit]) | ConvertFrom-Json }
        }
    }

    function New-PimPolicy {
        param($RoleId, [string[]]$Enabled = @(), $ContextClaim, $Approvers, $Max)
        $Rules = @(@{ id = 'Enablement_EndUser_Assignment'; enabledRules = $Enabled }
            if ($Max) { @{ id = 'Expiration_EndUser_Assignment'; isExpirationRequired = $true; maximumDuration = $Max } }
            if ($ContextClaim) { @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $true; claimValue = $ContextClaim } }
            if ($Approvers) { @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = $true; approvalStages = @(@{ primaryApprovers = $Approvers }) } } })
        @{ roleDefinitionId = $RoleId; policyId = "policy-$RoleId"; policy = @{ rules = $Rules } }
    }

    function New-CaPolicy {
        param($State = 'enabled', $Claim, $ExcludeGroup)
        @{ id = 'ca1'; displayName = 'Policy'; state = $State
            conditions = @{ users = @{ includeUsers = @('All'); excludeGroups = @($ExcludeGroup | Where-Object { $_ }) }; applications = @{ includeApplications = @(); includeAuthenticationContextClassReferences = @($Claim | Where-Object { $_ }) } }
            grantControls = @{ builtInControls = @('mfa') } }
    }

    $script:pim = '^policies/roleManagementPolicyAssignments\|'
}

Describe 'MP.EIDC.1065 MFA on role activation' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'passes with MFA on activation' {
        Set-EIDCScenario @{ $pim = @((New-PimPolicy $ga 'MultiFactorAuthentication'), (New-PimPolicy $pra 'MultiFactorAuthentication')) }
        Test-MPEIDC1065 | Should -Be $true
    }
    It 'fails when one role has no MFA or context' {
        Set-EIDCScenario @{ $pim = @((New-PimPolicy $ga 'MultiFactorAuthentication'), (New-PimPolicy $pra 'Justification')) }
        Test-MPEIDC1065 | Should -Be $false
    }
    It 'fails when the context is on another role only' {
        Set-EIDCScenario @{ $pim = @((New-PimPolicy $ga -ContextClaim 'c1'), (New-PimPolicy $pra)); '^identity/conditionalAccess/policies\|' = @(New-CaPolicy -Claim 'c1') }
        Test-MPEIDC1065 | Should -Be $false
    }
    It 'passes with a context that an enabled MFA policy enforces' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -ContextClaim 'c1'); '^identity/conditionalAccess/policies\|' = @(New-CaPolicy -Claim 'c1') }
        Test-MPEIDC1065 | Should -Be $true
    }
    It 'fails with a context whose policy is report-only' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -ContextClaim 'c1'); '^identity/conditionalAccess/policies\|' = @(New-CaPolicy -State 'enabledForReportingButNotEnforced' -Claim 'c1') }
        Test-MPEIDC1065 | Should -Be $false
    }
    It 'passes with a context and no policy, because PIM falls back to MFA' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -ContextClaim 'c1') }
        Test-MPEIDC1065 | Should -Be $true
    }
}

Describe 'MP.EIDC.1068 short role activations' {
    BeforeAll {
        $script:other = '00000000-0000-0000-0000-0000000000aa'
        function Set-Duration {
            param($GaMax, $OtherMax)
            Set-EIDCScenario @{
                '^roleManagement/directory/roleDefinitions\|' = @(@{ id = $other; displayName = 'Other admin role' }, @{ id = $ga; displayName = 'Global Administrator' })
                $pim = @((New-PimPolicy $ga -Max $GaMax), (New-PimPolicy $other -Max $OtherMax))
            }
        }
    }
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'passes at the limits (2h and 6h)' { Set-Duration 'PT2H' 'PT6H'; Test-MPEIDC1068 | Should -Be $true }
    It 'passes for a critical role at 90 minutes' { Set-Duration 'PT1H30M' 'PT1H'; Test-MPEIDC1068 | Should -Be $true }
    It 'fails for a critical role at 3 hours' {
        Set-Duration 'PT3H' 'PT6H'
        Test-MPEIDC1068 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match "Global Administrator \(role $ga, policy policy-$ga\): PT3H is 3h, limit 2h" }
    }
    It 'fails for another role at 8 hours' {
        Set-Duration 'PT2H' 'PT8H'
        Test-MPEIDC1068 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'Other admin role .*limit 6h' }
    }
    It 'fails when the duration is missing' {
        Set-Duration $null 'PT6H'
        Test-MPEIDC1068 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'missing or unreadable' }
    }
    It 'fails when the duration is unreadable' {
        Set-Duration '8 hours' 'PT6H'
        Test-MPEIDC1068 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match "'8 hours' missing or unreadable" }
    }
}

Describe 'Report-only note on Conditional Access checks' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1135 names a matching report-only policy' {
        Set-EIDCScenario @{ '^identity/conditionalAccess/policies\|' = @(@{ id = 'ca-ro'; displayName = 'Admin portals phishing-resistant'; state = 'enabledForReportingButNotEnforced'
                    conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('MicrosoftAdminPortals') } }
                    grantControls = @{ authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } } }) }
        Test-MPEIDC1135 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'Exists but report-only: Admin portals phishing-resistant \(ca-ro\)' }
    }
    It 'MP.EIDC.1001 names a report-only policy that would cover the roles' {
        Set-EIDCScenario @{ '^identity/conditionalAccess/policies\|' = @(@{ id = 'ca-ro2'; displayName = 'Admins phishing-resistant'; state = 'enabledForReportingButNotEnforced'
                    conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
                    grantControls = @{ authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } } }) }
        Test-MPEIDC1001 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'Exists but report-only: Admins phishing-resistant' }
    }
}

Describe 'MP.EIDC.1061 distinct approvers' {
    BeforeAll {
        $script:members = '^groups\|members'
        $script:twoUsers = @(@{ id = 'g1'; members = @(@{ '@odata.type' = '#microsoft.graph.user'; id = 'u1' }, @{ '@odata.type' = '#microsoft.graph.user'; id = 'u2' }) })
        $script:userAndApp = @(@{ id = 'g1'; members = @(@{ '@odata.type' = '#microsoft.graph.user'; id = 'u1' }, @{ '@odata.type' = '#microsoft.graph.servicePrincipal'; id = 's1' }) })
    }
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'passes with a group of two users' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -Approvers @(@{ groupId = 'g1' })); $members = $twoUsers }
        Test-MPEIDC1061 | Should -Be $true
    }
    It 'asks for review with a group of one user and one app' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -Approvers @(@{ groupId = 'g1' })); $members = $userAndApp }
        Test-MPEIDC1061 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review' }
    }
    It 'counts the same user direct and in a group once' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -Approvers @(@{ userId = 'u1' }, @{ groupId = 'g1' })); $members = $userAndApp }
        Test-MPEIDC1061 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review' }
    }
    It 'passes with two single users' {
        Set-EIDCScenario @{ $pim = @(New-PimPolicy $ga -Approvers @(@{ userId = 'u1' }, @{ userId = 'u2' })) }
        Test-MPEIDC1061 | Should -Be $true
    }
}

Describe 'MP.EIDC.1197 reviews of exclusion groups' {
    BeforeAll {
        $script:weekly = @{ pattern = @{ type = 'weekly'; interval = 1 }; range = @{ type = 'noEnd'; startDate = '2026-01-01' } }
        $script:once = @{ pattern = $null; range = @{ type = 'numbered'; numberOfOccurrences = 0; startDate = '2026-01-01' } }
    }
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It '<Name>' -ForEach @(
        @{ Name = 'passes with a recurring review of transitive members'; Expected = $true; Review = @{ status = 'InProgress'; scope = @{ '@odata.type' = '#microsoft.graph.accessReviewQueryScope'; query = '/groups/g1/transitiveMembers' }; settings = @{ recurrence = 'weekly' } } }
        @{ Name = 'passes with a recurring relative scope on the group'; Expected = $true; Review = @{ status = 'InProgress'; instanceEnumerationScope = @{ query = '/groups/g1' }; scope = @{ query = './members' }; settings = @{ recurrence = 'weekly' } } }
        @{ Name = 'fails with an inactive-users review'; Expected = $false; Review = @{ status = 'InProgress'; scope = @{ '@odata.type' = '#microsoft.graph.accessReviewInactiveUsersQueryScope'; inactiveDuration = 'P30D'; query = '/groups/g1/transitiveMembers' }; settings = @{ recurrence = 'weekly' } } }
        @{ Name = 'fails with a guests-only review'; Expected = $false; Review = @{ status = 'InProgress'; scope = @{ query = "/groups/g1/transitiveMembers/?`$filter=(userType eq 'Guest')" }; settings = @{ recurrence = 'weekly' } } }
        @{ Name = 'fails with a one-time review'; Expected = $false; Review = @{ status = 'InProgress'; scope = @{ query = '/groups/g1/transitiveMembers' }; settings = @{ recurrence = 'once' } } }
        @{ Name = 'fails with a completed recurring review'; Expected = $false; Review = @{ status = 'Completed'; scope = @{ query = '/groups/g1/transitiveMembers' }; settings = @{ recurrence = 'weekly' } } }
    ) {
        $Review.settings.recurrence = if ($Review.settings.recurrence -eq 'weekly') { $weekly } else { $once }
        Set-EIDCScenario @{
            '^identity/conditionalAccess/policies\|' = @(New-CaPolicy -ExcludeGroup 'g1')
            '^groups\|$' = @(@{ id = 'g1'; displayName = 'CA exclusions'; securityEnabled = $true; groupTypes = @() })
            '^identityGovernance/accessReviews/definitions\|' = @($Review)
        }
        Test-MPEIDC1197 | Should -Be $Expected
    }
}

Describe 'MP.EIDC.2031 tenant restrictions for personal Microsoft accounts' {
    BeforeAll {
        $script:allApps = @(@{ target = 'AllApplications'; targetType = 'application' })
        $script:someApps = @(@{ target = '00000000-0000-0000-0000-000000000001'; targetType = 'application' })
        function New-Tr { param($User, $App, $AppTarget) @{ usersAndGroups = @{ accessType = $User; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = $App; targets = $AppTarget } } }
        $script:default = '^policies/crossTenantAccessPolicy/default\|'
        $script:partners = '^policies/crossTenantAccessPolicy/partners\|'
    }
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'asks for review when the inherited default blocks all apps' {
        Set-EIDCScenario @{ $default = @{ tenantRestrictions = New-Tr blocked blocked $allApps }; $partners = @(@{ tenantId = $msa; tenantRestrictions = $null }) }
        Test-MPEIDC2031 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review: Blocked for all apps\. source=default' }
    }
    It 'fails with no entry and a default that allows all' {
        Set-EIDCScenario @{ $default = @{ tenantRestrictions = New-Tr allowed allowed $allApps } }
        Test-MPEIDC2031 | Should -Be $false
    }
    It 'fails when the entry blocks only listed apps' {
        Set-EIDCScenario @{ $default = @{ tenantRestrictions = New-Tr blocked blocked $allApps }; $partners = @(@{ tenantId = $msa; tenantRestrictions = New-Tr blocked blocked $someApps }) }
        Test-MPEIDC2031 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -match 'Only the listed apps are blocked' }
    }
    It 'asks for review when the entry allows only listed apps' {
        Set-EIDCScenario @{ $default = @{ tenantRestrictions = New-Tr allowed allowed $allApps }; $partners = @(@{ tenantId = $msa; tenantRestrictions = New-Tr allowed allowed $someApps }) }
        Test-MPEIDC2031 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review: Blocked except the listed apps' }
    }
}

Describe 'Personal email checks' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1127 asks for review of a guest with a personal mail domain' {
        Set-EIDCScenario @{ '^users\|' = @(@{ id = 'u1'; userType = 'Guest'; mail = 'guest1@gmail.example' }, @{ id = 'u2'; userType = 'Guest'; mail = 'guest2@contoso.example' }) }
        Test-MPEIDC1127 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review: 1:' }
    }
    It 'MP.EIDC.1127 passes when no guest uses a personal mail domain' {
        Set-EIDCScenario @{ '^users\|' = @(@{ id = 'u2'; userType = 'Guest'; mail = 'guest2@contoso.example' }) }
        Test-MPEIDC1127 | Should -Be $true
    }
    It 'MP.EIDC.1173 asks for review of a member with a personal other mail' {
        Set-EIDCScenario @{ '^users\|' = @(@{ id = 'u3'; userType = 'Member'; otherMails = @('member3@outlook.example') }, @{ id = 'u4'; userType = 'Member'; otherMails = @('member4@contoso.example') }) }
        Test-MPEIDC1173 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -match '^Review: 1:' }
    }
}
