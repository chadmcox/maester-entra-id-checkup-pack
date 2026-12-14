CISA SCuBA MS.AAD.2.3v2 asks for phishing-resistant MFA, every time, on medium and high risk sign-ins. Users excluded because they still use passwords must be covered by a second policy that requires MFA every time (MS.AAD.2.4v1). Both are on the ScubaGear main branch and not yet in a tagged release (read December 13, 2026).

Fail: no qualifying policy, or an excluded user, role or guest has no second policy. Review: group membership can't be read. Emergency access accounts (setting EIDC.EmergencyAccountIds) are accepted exclusions.

#### Remediation action

Create the two Conditional Access policies, start in report-only, then enable them. Confirm users have phishing-resistant methods registered before enabling.

#### Related links

- [Microsoft Learn](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies)
- [CISA ScubaGear baseline](https://github.com/cisagov/ScubaGear/blob/a5310da/PowerShell/ScubaGear/baselines/aad.md)

<!--- Results --->
%TestResult%
