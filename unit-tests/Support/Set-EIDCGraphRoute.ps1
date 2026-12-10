# Shared helper for unit tests. Not a *.Tests.ps1 file, so Invoke-Pester doesn't run it directly.
#
# Set-EIDCGraphRoute mocks Invoke-MtGraphRequest from an ordered list of routes. Each route is
# @('<regex matched against the relative URI>', <value>). The first matching route wins. A route
# with no match returns nothing, like a Graph 404. A string value starting with 'throw:' throws.
# Call it inside an It or BeforeEach block so the mock is scoped to that test.
function Set-EIDCGraphRoute {
    param([object[]]$Routes)

    $script:EIDCRoutes = $Routes
    Mock Invoke-MtGraphRequest {
        $Uri = [string]$RelativeUri[0]
        foreach ($Route in $script:EIDCRoutes) {
            if ($Uri -match $Route[0]) {
                $Value = $Route[1]
                if ($Value -is [string] -and $Value.StartsWith('throw:')) { throw [System.Exception]::new($Value.Substring(6)) }
                return $Value
            }
        }
        return @()
    }
}
