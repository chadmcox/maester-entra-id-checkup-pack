Admin accounts are the most valuable phishing target. This looks for an enabled policy that requires the phishing-resistant strength for every critical role on all resources, with no risk condition or location exclusion.

#### Remediation action

Create a Conditional Access policy for the critical admin roles, on all resources, that grants access only with the phishing-resistant authentication strength. Exclude emergency access accounts only.

#### Related links

- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)

A role listed under excluded roles does not count as covered. Critical roles include Authentication, Password and Helpdesk Administrator.

<!--- Results --->
%TestResult%
