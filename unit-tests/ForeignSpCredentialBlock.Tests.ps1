# MP.EIDC.4034: default app management policy blocks credentials on foreign service principals.
BeforeAll {
    Get-ChildItem "$PSScriptRoot/../pack/helpers" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    . "$PSScriptRoot/../pack/tests/Test.MP.EIDC.4034.ps1"
    . "$PSScriptRoot/Support/Set-EIDCGraphRoute.ps1"

    function New-Policy {
        param([bool]$Enabled = $true, [hashtable]$Block = @{ state = 'enabled' }, [switch]$NoSetting)
        $sp = @{ passwordCredentials = @(); keyCredentials = @() }
        if (-not $NoSetting) { $sp.credentials = [pscustomobject]@{ foreignServicePrincipalCredentialAddition = [pscustomobject]$Block } }
        [pscustomobject]@{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $Enabled; servicePrincipalRestrictions = [pscustomobject]$sp }
    }
    function Set-Policy { param($Value) Set-EIDCGraphRoute @(, @('^policies/defaultAppManagementPolicy$', $Value)) }
}

Describe 'MP.EIDC.4034 foreign service principal credential block' {
    BeforeEach { Mock Add-MtTestResultDetail {} }

    It 'passes when enforced for every service principal' {
        Set-Policy (New-Policy)
        Test-MPEIDC4034 | Should -Be $true
    }
    It 'fails when <title>' -ForEach @(
        @{ title = 'the policy is disabled'; enabled = $false; state = 'enabled' }
        @{ title = 'the restriction is disabled'; enabled = $true; state = 'disabled' }
        @{ title = 'the restriction is in audit mode'; enabled = $true; state = 'audit' }
    ) {
        Set-Policy (New-Policy -Enabled $enabled -Block @{ state = $state })
        Test-MPEIDC4034 | Should -Be $false
    }
    It 'is a Review when <title>' -ForEach @(
        @{ title = 'the setting is missing'; policy = @{ NoSetting = $true } }
        @{ title = 'the state is unknown'; policy = @{ Block = @{ state = 'somethingNew' } } }
        @{ title = 'only newer service principals are restricted'; policy = @{ Block = @{ state = 'enabled'; restrictForServicePrincipalsCreatedAfterDateTime = '2027-01-01T00:00:00Z' } } }
        @{ title = 'callers are excluded'; policy = @{ Block = @{ state = 'enabled'; excludeActors = [pscustomobject]@{ actors = @('caller-1') } } } }
    ) {
        Set-Policy (New-Policy @policy)
        Test-MPEIDC4034 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedCustomReason -like 'Review:*' }
    }
    It 'skips as NotAuthorized on a 403' {
        Set-Policy 'throw:403 Forbidden'
        Test-MPEIDC4034 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }
    It 'skips, and does not pass, when no policy is returned' {
        Set-Policy @()
        Test-MPEIDC4034 | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ParameterFilter { $SkippedBecause -eq 'Error' }
    }
}
