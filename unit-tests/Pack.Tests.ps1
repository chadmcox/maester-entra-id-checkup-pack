# Static checks on the pack's files. They read text only, so they run without Maester loaded.
BeforeDiscovery {
    $script:Root = Resolve-Path "$PSScriptRoot/.."
    $script:TestFiles = @(Get-ChildItem "$Root/pack/tests" -Filter 'Test.MP.EIDC.*.ps1' | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

Describe 'Pack files' {
    BeforeAll {
        $Root = Resolve-Path "$PSScriptRoot/.."
        $Catalog = @(Import-Csv "$Root/catalog.csv")
        $Manifest = Get-Content "$Root/pack/maester-pack.json" -Raw | ConvertFrom-Json
    }

    It 'has a markdown page beside every test' {
        foreach ($File in $TestFiles) { Test-Path ($File.Path -replace '\.ps1$', '.md') | Should -BeTrue -Because $File.Name }
    }

    It 'uses the file name as the test ID and function name' -ForEach $TestFiles {
        $Text = Get-Content $Path -Raw
        $Number = [regex]::Match($Name, 'EIDC\.(\d{4})').Groups[1].Value
        $Text | Should -Match "Id\s*=\s*'MP\.EIDC\.$Number'"
        $Text | Should -Match "function Test-MPEIDC$Number "
    }

    It 'lists every test in catalog.csv, and every catalog test exists' {
        $Ids = @($TestFiles | ForEach-Object { [regex]::Match($_.Name, 'MP\.EIDC\.\d{4}').Value })
        $InCatalog = @($Catalog | Where-Object TestId | ForEach-Object TestId)
        @($Ids | Where-Object { $_ -notin $InCatalog }) | Should -BeNullOrEmpty
        @($InCatalog | Where-Object { $_ -notin $Ids }) | Should -BeNullOrEmpty
    }

    It 'has unique catalog IDs and a Learn link on every row' {
        @($Catalog | Group-Object Id | Where-Object Count -gt 1) | Should -BeNullOrEmpty
        @($Catalog | Where-Object { $_.Reference -notmatch '^https://learn\.microsoft\.com/' }) | Should -BeNullOrEmpty
    }

    It 'follows the repo rules in every script' {
        $Scripts = @(Get-ChildItem "$Root/pack" -Recurse -Filter *.ps1)
        foreach ($Script in $Scripts) {
            $Text = Get-Content $Script.FullName -Raw
            $Text | Should -Not -Match '\+=' -Because "$($Script.Name) uses +="
            $Text | Should -Not -Match 'pscustomobject|New-Object PSObject' -Because $Script.Name
            $Text | Should -Not -Match '\b(Get|New|Update|Set|Remove)-Mg[A-Z]' -Because $Script.Name
            $Text | Should -Not -Match '[\w.+-]+@[\w-]+\.(com|org|net|onmicrosoft)' -Because "$($Script.Name) has an email address"
            $Text | Should -Match '<#PSScriptInfo' -Because "$($Script.Name) has no PSScriptInfo header"
        }
    }

    It 'declares every setting the tests read' {
        $Used = @(Get-ChildItem "$Root/pack/tests" -Filter *.ps1 | Select-String -Pattern "Setting = '(EIDC\.\w+)'" | ForEach-Object { $_.Matches.Groups[1].Value } | Sort-Object -Unique)
        foreach ($Setting in $Used) { $Manifest.Settings.PSObject.Properties.Name | Should -Contain $Setting }
    }
}
