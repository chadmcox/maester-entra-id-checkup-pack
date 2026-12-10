<#PSScriptInfo
.VERSION 2026.12
.GUID d11d59bc-77e6-4679-b585-59590a032a9d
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
Use gallery apps for single sign-on where possible.
url: Use gallery apps for single sign-on where possible - https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-portal
#>
function Test-MPEIDC1109 {
    <#
    .SYNOPSIS
    Use gallery apps for single sign-on where possible.
    .DESCRIPTION
    Gallery integrations are easier to configure correctly and often support provisioning. This counts non-gallery apps.
    Source check: EID-109 in the Entra ID Checkup module.
    .EXAMPLE
    Test-MPEIDC1109
    .LINK
    https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-portal
    #>
    [MaesterTest(
        Id           = 'MP.EIDC.1109',
        Title        = 'Use gallery apps for single sign-on where possible',
        Product      = 'entra',
        Feature      = 'applications-and-consent',
        Area         = 'identity',
        ResourceType = 'Tenant',
        Severity     = 'Info',
        Control      = 'nist-800-53-r5:AC-6',
        Permission   = 'Graph:Application:Application.Read.All',
        Service      = 'Graph',
        Tag          = 'EIDC.ApplicationsAndConsent',
        Lifecycle    = 'Preview'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $Result = @(do {
        New-EIDCResult "Review" "$(@(Get-EIDCThirdPartySp | Where-Object { $_.preferredSingleSignOnMode -and $_.tags -match 'CustomAppSingleSignOn|NonGallery' }).Count) non-gallery single sign-on apps."
        } while ($false)) | Select-Object -Last 1
    } catch {
        if ($_.Exception.Message -match '(?i)403|forbidden|authorization') {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized -Result "Couldn't read what this check needs (403). Confirm these permissions: Application.Read.All."
        } else {
            Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_
        }
        return $null
    }

    switch ($Result.Status) {
        'Pass' {
            Add-MtTestResultDetail -Result "Well done. $($Result.Evidence)"
            return $true
        }
        'Fail' {
            Add-MtTestResultDetail -Result "$($Result.Evidence)" -Severity 'Info'
            return $false
        }
        default {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "$($Result.Status): $($Result.Evidence)"
            return $null
        }
    }
}
