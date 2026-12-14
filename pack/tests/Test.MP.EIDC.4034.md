Adding a credential to a foreign service principal (one whose app is registered in another tenant) lets an attacker sign in as that app and use its access. Microsoft began turning on a default block on December 7, 2026, and administrators can turn it off.

Pass: the restriction is enforced with no creation-date limit and no caller exceptions. Fail: the policy or restriction is off, or in report (audit) mode. Review: the setting is missing from the response, has another state, or is limited. Exceptions set by custom app management policies on single apps are not checked.

#### Remediation action

In Entra ID > Enterprise apps > Application policies, set **Block foreign service principal credentials** to On for all service principals, in enforce mode. Give a single app an exception instead of turning the block off.

#### Related links

- [Microsoft Learn](https://learn.microsoft.com/entra/identity-platform/service-principal-credential-restrictions)

<!--- Results --->
%TestResult%
