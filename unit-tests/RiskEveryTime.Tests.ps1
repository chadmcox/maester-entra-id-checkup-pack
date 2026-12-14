# MP.EIDC.4033: phishing-resistant MFA every time for medium and high sign-in risk (CISA MS.AAD.2.3v2 and 2.4v1).
BeforeAll {
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    . "$PSScriptRoot/../pack/tests/Test.MP.EIDC.4033.ps1"
    . "$PSScriptRoot/Support/Set-EIDCGraphRoute.ps1"

    function New-Risk {
        param([hashtable]$Users = @{ includeUsers = @('All') }, [string[]]$Risk = @('medium', 'high'), $State = 'enabled', [switch]$MfaOnly, [string]$Interval = 'everyTime', [hashtable]$Extra = @{})
        $grant = if ($MfaOnly) { @{ operator = 'OR'; builtInControls = @('mfa') } } else { @{ operator = 'OR'; builtInControls = @(); authenticationStrength = [pscustomobject]@{ id = '00000000-0000-0000-0000-000000000004' } } }
        $cond = @{ users = [pscustomobject]$Users; applications = [pscustomobject]@{ includeApplications = @('All') }; signInRiskLevels = $Risk; clientAppTypes = @('all') } + $Extra
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; displayName = 'Risk policy'; state = $State; conditions = [pscustomobject]$cond
            grantControls = [pscustomobject]$grant; sessionControls = [pscustomobject]@{ signInFrequency = [pscustomobject]@{ isEnabled = $true; frequencyInterval = $Interval } } }
    }
    function Set-Tenant {
        param([object[]]$Policy, $Member = @([pscustomobject]@{ id = 'user-1' }))
        Set-EIDCGraphRoute @(
            @('^identity/conditionalAccess/policies$', @($Policy)),
            @('^groups/grp-pw/transitiveMembers', $Member)
        )
    }
    $script:excluded = @{ includeUsers = @('All'); excludeGroups = @('grp-pw') }
}

Describe 'MP.EIDC.4033 risky sign-ins' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'fails with no risk policy' {
        Set-Tenant @()
        Test-MPEIDC4033 | Should -Be $false
    }
    It 'fails when <title>' -ForEach @(
        @{ title = 'only high risk is covered'; policy = @{ Risk = @('high') } }
        @{ title = 'the grant is MFA only'; policy = @{ MfaOnly = $true } }
        @{ title = 'reauthentication is not every time'; policy = @{ Interval = 'timeBased' } }
        @{ title = 'the policy is limited by location'; policy = @{ Extra = @{ locations = @{ includeLocations = @('loc-1') } } } }
    ) {
        Set-Tenant @(New-Risk @policy)
        Test-MPEIDC4033 | Should -Be $false
    }
    It 'passes with a qualifying policy and no exclusions' {
        Set-Tenant @(New-Risk)
        Test-MPEIDC4033 | Should -Be $true
    }
    It 'fails and notes report-only' {
        Set-Tenant @(New-Risk -State 'enabledForReportingButNotEnforced')
        Test-MPEIDC4033 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -like '*Exists but report-only*' }
    }
    It 'fails and names the user when an exclusion has no second policy' {
        Set-Tenant @(New-Risk -Users $excluded)
        Test-MPEIDC4033 | Should -Be $false
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $Result -like '*user user-1*' }
    }
    It 'passes when the excluded group has an every-time MFA policy' {
        Set-Tenant @((New-Risk -Users $excluded), (New-Risk -Users @{ includeGroups = @('grp-pw') } -MfaOnly))
        Test-MPEIDC4033 | Should -Be $true
    }
    It 'ignores an excluded emergency account' {
        Set-Tenant @(New-Risk -Users $excluded)
        Test-MPEIDC4033 -EmergencyAccountId 'user-1' | Should -Be $true
    }
    It 'fails when an excluded role has no second policy' {
        Set-Tenant @(New-Risk -Users @{ includeUsers = @('All'); excludeRoles = @('role-1') })
        Test-MPEIDC4033 | Should -Be $false
    }
    It 'fails when guests are excluded with no second policy' {
        Set-Tenant @(New-Risk -Users @{ includeUsers = @('All'); excludeUsers = @('GuestsOrExternalUsers') })
        Test-MPEIDC4033 | Should -Be $false
    }
    It 'is a Review when group membership cannot be read' {
        Set-Tenant @(New-Risk -Users $excluded) -Member 'throw:403 Forbidden'
        Test-MPEIDC4033 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*' }
    }
    It 'skips as NotAuthorized when policies cannot be read' {
        Set-EIDCGraphRoute @(, @('^identity/conditionalAccess/policies$', 'throw:403 Forbidden'))
        Test-MPEIDC4033 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }
}
