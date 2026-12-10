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
