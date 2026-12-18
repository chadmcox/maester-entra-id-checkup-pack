# Runs the pack's tests against mocked Graph data.
BeforeAll {
    . "$PSScriptRoot/Support/Set-EIDCGraphRoute.ps1"
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    Get-ChildItem "$PSScriptRoot/../pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { . $_.FullName }
}

BeforeDiscovery {
    $script:AllTests = @(Get-ChildItem "$PSScriptRoot/../pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { @{ Function = 'Test-MPEIDC' + [regex]::Match($_.Name, '\d{4}').Value } })
}

Describe 'Every test' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It '<Function> returns without throwing when Graph returns nothing' -ForEach $AllTests {
        Set-EIDCGraphRoute @()
        { & $Function } | Should -Not -Throw
    }

    It '<Function> skips instead of passing when Graph returns an error' -ForEach $AllTests {
        Set-EIDCGraphRoute @(, @('.', 'throw:500 Internal Server Error'))
        $Value = & $Function
        $Value | Should -Not -Be $true
    }
}

Describe 'Conditional Access tests' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1120 fails when an enabled policy blocks everyone' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(@{
                        id = 'p1'; displayName = 'Block all'; state = 'enabled'
                        conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all') }
                        grantControls = @{ builtInControls = @('block') }
                    })))
        Test-MPEIDC1120 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Severity -eq 'Critical' }
    }

    It 'MP.EIDC.1120 passes when a block policy is limited to some users' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(@{
                        id = 'p1'; displayName = 'Block guests'; state = 'enabled'
                        conditions = @{ users = @{ includeUsers = @('GuestsOrExternalUsers') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all') }
                        grantControls = @{ builtInControls = @('block') }
                    })))
        Test-MPEIDC1120 | Should -Be $true
    }

    It 'MP.EIDC.1120 ignores report-only policies' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(@{
                        id = 'p1'; displayName = 'Block all'; state = 'enabledForReportingButNotEnforced'
                        conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all') }
                        grantControls = @{ builtInControls = @('block') }
                    })))
        Test-MPEIDC1120 | Should -Be $true
    }

    It 'MP.EIDC.1001 fails when no policy requires phishing-resistant MFA for admin roles' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @()))
        Test-MPEIDC1001 | Should -Be $false
    }

    It 'MP.EIDC.1001 passes when one policy covers all users with the phishing-resistant strength' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', @(@{
                        id = 'p2'; displayName = 'Admins MFA'; state = 'enabled'
                        conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; locations = $null }
                        grantControls = @{ authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }
                    })))
        Test-MPEIDC1001 | Should -Be $true
    }
}

Describe 'Application tests' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1018 fails for an app registration with no owner' {
        Set-EIDCGraphRoute @(, @('^applications$', @(@{ id = 'a1'; displayName = 'Orphan app'; owners = @() }, @{ id = 'a2'; displayName = 'Owned app'; owners = @(@{ id = 'u1' }) })))
        Test-MPEIDC1018 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Orphan app' -and $Result -notmatch 'Owned app' }
    }

    It 'MP.EIDC.1161 fails for an app that requires Azure AD Graph' {
        Set-EIDCGraphRoute @(, @('^applications$', @(@{ id = 'a1'; displayName = 'Old app'; requiredResourceAccess = @(@{ resourceAppId = '00000002-0000-0000-c000-000000000000' }) })))
        Test-MPEIDC1161 | Should -Be $false
    }

    It 'MP.EIDC.1161 passes when no app requires Azure AD Graph' {
        Set-EIDCGraphRoute @(, @('^applications$', @(@{ id = 'a1'; displayName = 'New app'; requiredResourceAccess = @(@{ resourceAppId = '00000003-0000-0000-c000-000000000000' }) })))
        Test-MPEIDC1161 | Should -Be $true
    }
}

Describe 'Hybrid tests' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1125 skips when the tenant does not sync from on-premises' {
        Set-EIDCGraphRoute @(, @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $null })))
        Test-MPEIDC1125 | Should -BeNullOrEmpty
    }

    It 'MP.EIDC.1125 fails when accidental delete prevention is disabled' {
        Set-EIDCGraphRoute @(
            @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $true })),
            @('^directory/onPremisesSynchronization$', @(@{ configuration = @{ accidentalDeletionPrevention = @{ synchronizationPreventionType = 'disabled'; alertThreshold = 500 } } }))
        )
        Test-MPEIDC1125 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Severity -eq 'Medium' }
    }

    It 'MP.EIDC.1125 passes and shows the threshold when the feature is on' {
        Set-EIDCGraphRoute @(
            @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $true })),
            @('^directory/onPremisesSynchronization$', @(@{ configuration = @{ accidentalDeletionPrevention = @{ synchronizationPreventionType = 'enabledForCount'; alertThreshold = 500 } } }))
        )
        Test-MPEIDC1125 | Should -Be $true
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'threshold=500' }
    }

    It 'MP.EIDC.1125 skips when the tenant returns no setting' {
        Set-EIDCGraphRoute @(, @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $true })))
        Test-MPEIDC1125 | Should -BeNullOrEmpty
    }
}

Describe 'Licensing tests' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    BeforeAll {
        $script:Role = '62e90394-69f5-4237-9190-012177145e10'
        $script:Skus = @(@{ skuId = 'sku-e5'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; servicePlanId = 'plan-p2' }) }, @{ skuId = 'sku-f3'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; servicePlanId = 'plan-p1' }) })
    }

    It 'MP.EIDC.1184 fails for an admin with no P2 license and passes for one with P2' {
        Set-EIDCGraphRoute @(
            @('^subscribedSkus$', $Skus),
            @('^roleManagement/directory/roleAssignments$', @(@{ roleDefinitionId = $Role; principalId = 'u1'; principal = @{ '@odata.type' = '#microsoft.graph.user' } }, @{ roleDefinitionId = $Role; principalId = 'u2'; principal = @{ '@odata.type' = '#microsoft.graph.user' } })),
            @('^users$', @(@{ id = 'u1'; userPrincipalName = 'licensed.admin'; assignedLicenses = @(@{ skuId = 'sku-e5'; disabledPlans = @() }) }, @{ id = 'u2'; userPrincipalName = 'unlicensed.admin'; assignedLicenses = @(@{ skuId = 'sku-f3'; disabledPlans = @() }) }))
        )
        Test-MPEIDC1184 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -eq '1: unlicensed.admin' }
    }

    It 'MP.EIDC.1184 fails when the P2 plan is switched off on the license' {
        Set-EIDCGraphRoute @(
            @('^subscribedSkus$', $Skus),
            @('^roleManagement/directory/roleAssignments$', @(@{ roleDefinitionId = $Role; principalId = 'u1'; principal = @{ '@odata.type' = '#microsoft.graph.user' } })),
            @('^users$', @(@{ id = 'u1'; userPrincipalName = 'admin'; assignedLicenses = @(@{ skuId = 'sku-e5'; disabledPlans = @('plan-p2') }) }))
        )
        Test-MPEIDC1184 | Should -Be $false
    }

    It 'MP.EIDC.1184 passes when every admin has P2' {
        Set-EIDCGraphRoute @(
            @('^subscribedSkus$', $Skus),
            @('^roleManagement/directory/roleAssignments$', @(@{ roleDefinitionId = $Role; principalId = 'u1'; principal = @{ '@odata.type' = '#microsoft.graph.user' } })),
            @('^users$', @(@{ id = 'u1'; userPrincipalName = 'admin'; assignedLicenses = @(@{ skuId = 'sku-e5'; disabledPlans = @() }) }))
        )
        Test-MPEIDC1184 | Should -Be $true
    }
}

Describe 'Hardened tests' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'MP.EIDC.1071 fails for Windows 10 and passes for Windows 11 and Server 2022' {
        $recent = (Get-Date).AddDays(-3).ToString('o')
        Set-EIDCGraphRoute @(, @('^devices', @(@{ id = '1'; accountEnabled = $true; approximateLastSignInDateTime = $recent; operatingSystem = 'Windows'; operatingSystemVersion = '10.0.19045.5000' })))
        Test-MPEIDC1071 | Should -Be $false
        Set-EIDCGraphRoute @(, @('^devices', @(@{ id = '3'; accountEnabled = $true; approximateLastSignInDateTime = $recent; operatingSystem = 'Windows'; operatingSystemVersion = '10.0.26100.1' }, @{ id = '4'; accountEnabled = $true; approximateLastSignInDateTime = $recent; operatingSystem = 'Windows Server'; operatingSystemVersion = '10.0.20348.1' })))
        Test-MPEIDC1071 | Should -Be $true
    }

    It 'MP.EIDC.1130 fails above 150 enabled policies and passes below' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies', @(1..160 | ForEach-Object { @{ id = "p$_"; displayName = "p$_"; state = 'enabled' } })))
        Test-MPEIDC1130 | Should -Be $false
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies', @(1..10 | ForEach-Object { @{ id = "p$_"; displayName = "p$_"; state = 'enabled' } })))
        Test-MPEIDC1130 | Should -Be $true
    }

    It 'MP.EIDC.1146 fails without a location block for sync accounts and passes with one' {
        $org = @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $true }))
        Set-EIDCGraphRoute @($org, @('^identity/conditionalAccess/policies', @()))
        Test-MPEIDC1146 | Should -Be $false
        $block = @(@{ id = 'b'; displayName = 'b'; state = 'enabled'; conditions = @{ users = @{ includeRoles = @('d29b2b05-8046-44ba-8758-1e26182fcf32') }; locations = @{ includeLocations = @('All'); excludeLocations = @('loc1') } }; grantControls = @{ builtInControls = @('block') } })
        Set-EIDCGraphRoute @($org, @('^identity/conditionalAccess/policies', $block))
        Test-MPEIDC1146 | Should -Be $true
    }

    It 'MP.EIDC.1196 fails when a sync account is not excluded from TAP and passes when excluded' {
        $org = @('^organization$', @(@{ id = 'o1'; onPremisesSyncEnabled = $true }))
        $assign = @('^roleManagement/directory/roleAssignments$', @(@{ roleDefinitionId = 'd29b2b05-8046-44ba-8758-1e26182fcf32'; principalId = 's1'; principal = @{ '@odata.type' = '#microsoft.graph.user' } }))
        $users = @('^users$', @(@{ id = 's1'; userPrincipalName = 'sync_x'; assignedLicenses = @() }))
        Set-EIDCGraphRoute @($org, $assign, $users, @('^policies/authenticationMethodsPolicy$', @{ authenticationMethodConfigurations = @(@{ id = 'TemporaryAccessPass'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @() }) }))
        Test-MPEIDC1196 | Should -Be $false
        Set-EIDCGraphRoute @($org, $assign, $users, @('^policies/authenticationMethodsPolicy$', @{ authenticationMethodConfigurations = @(@{ id = 'TemporaryAccessPass'; state = 'enabled'; includeTargets = @(@{ id = 'all_users' }); excludeTargets = @(@{ id = 's1' }) }) }))
        Test-MPEIDC1196 | Should -Be $true
    }
}
