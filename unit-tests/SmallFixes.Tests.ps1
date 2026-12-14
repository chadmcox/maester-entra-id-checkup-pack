# Regression tests for items 7, 11 and 17 (MP.EIDC.1082) in issue #7.
BeforeAll {
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    Get-ChildItem "$PSScriptRoot/../pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { . $_.FullName }
    . "$PSScriptRoot/Support/Set-EIDCGraphRoute.ps1"
}

Describe 'MP.EIDC.1205 role-assignable exclusion groups' {
    BeforeEach { Mock Add-MtTestResultDetail {} }
    It '<title>' -ForEach @(
        @{ title = 'passes for a plain cloud exclusion group'; assignable = $false }
        @{ title = 'is a Review for a role-assignable exclusion group'; assignable = $true }
    ) {
        Set-EIDCGraphRoute @(
            @('^identity/conditionalAccess/policies$', @([pscustomobject]@{ state = 'enabled'; conditions = [pscustomobject]@{ users = [pscustomobject]@{ excludeGroups = @('g1') } } })),
            @('^groups$', @([pscustomobject]@{ id = 'g1'; displayName = 'Excluded'; isAssignableToRole = $assignable }))
        )
        if ($assignable) {
            Test-MPEIDC1205 | Should -BeNullOrEmpty
            Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*Excluded*' }
        }
        else { Test-MPEIDC1205 | Should -Be $true }
    }
}

Describe 'MP.EIDC.1082 emergency account methods' {
    BeforeEach {
        Mock Add-MtTestResultDetail {}
        Set-EIDCGraphRoute @(, @('^reports/authenticationMethods/userRegistrationDetails', @([pscustomobject]@{ id = 'bg-1'; methodsRegistered = @('fido2SecurityKey') })))
    }
    It 'passes when every account is found with a phishing-resistant method' {
        Test-MPEIDC1082 -EmergencyAccountId 'bg-1' | Should -Be $true
    }
    It 'does not pass when a configured account is not found' {
        Test-MPEIDC1082 -EmergencyAccountId 'bg-1', 'typo' | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*typo*' }
    }
}

Describe 'Declared permissions cover the data read' {
    It 'MP.EIDC.<id> declares <permission>' -ForEach @(
        @{ id = '1061'; permission = 'GroupMember.Read.All' }
        @{ id = '1028'; permission = 'Policy.Read.All' }
    ) {
        Get-Content "$PSScriptRoot/../pack/tests/Test.MP.EIDC.$id.ps1" -Raw | Should -Match "Permission\s*=.*$([regex]::Escape($permission))"
    }
}
