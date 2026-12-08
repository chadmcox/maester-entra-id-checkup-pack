# Checks to build

111 checks that Maester 3.0 doesn't cover, or covers only in part. No test is written yet. Baseline mappings are a recommendation, not a compliance attestation.

| Area | Checks | Critical or High |
| --- | --- | --- |
| [Access governance](#access-governance) | 1 | 1 |
| [Account lifecycle](#account-lifecycle) | 4 | 1 |
| [Admin account separation](#admin-account-separation) | 2 | 1 |
| [Applications and consent](#applications-and-consent) | 11 | 6 |
| [Authentication](#authentication) | 6 | 4 |
| [Change monitoring](#change-monitoring) | 2 | 2 |
| [Conditional Access](#conditional-access) | 10 | 4 |
| [Cross-tenant access](#cross-tenant-access) | 30 | 18 |
| [Devices](#devices) | 3 | 1 |
| [Directory hygiene](#directory-hygiene) | 9 | 0 |
| [External identities](#external-identities) | 3 | 0 |
| [Hybrid identity](#hybrid-identity) | 9 | 3 |
| [Identity risk](#identity-risk) | 3 | 3 |
| [Licensing readiness](#licensing-readiness) | 4 | 0 |
| [Monitoring](#monitoring) | 4 | 3 |
| [Privileged access](#privileged-access) | 8 | 4 |
| [Workload credentials](#workload-credentials) | 2 | 0 |

## Access governance

### EID-197: Review members of exclusion groups regularly

**High** · Automated test

Exclusion groups bypass controls and tend to grow.

- **Action:** Create recurring access reviews for each.
- **Graph permission:** AccessReview.Read.All, Group.Read.All, Policy.Read.All
- **Baselines:** NIST 800-53: AC-2; AC-6(7)
- [Microsoft Learn](https://learn.microsoft.com/entra/id-governance/access-reviews-overview)

## Account lifecycle

### EID-147: Remove sync accounts from retired servers

**High** · Automated test

Unused sync accounts keep privileged directory access.

- **Action:** Confirm the server is gone, then delete the account.
- **Graph permission:** AuditLog.Read.All, GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-2(3); IA-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions)

### EID-025: Disable synced users who no longer sign in

**Medium** · Automated test

Dormant accounts keep their access and are rarely watched.

- **Action:** Disable them in Active Directory through your leaver process.
- **Graph permission:** AuditLog.Read.All, User.Read.All
- **Baselines:** DISA STIG: V-270204; NIST 800-53: AC-2(3); IA-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts)

### EID-026: Disable cloud users who no longer sign in

**Medium** · Automated test

Dormant accounts keep their access and are rarely watched.

- **Action:** Disable them, then delete after your retention period.
- **Graph permission:** AuditLog.Read.All, User.Read.All
- **Baselines:** DISA STIG: V-270204; NIST 800-53: AC-2(3); IA-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts)

### EID-090: Review users that stopped syncing

**Low** · Needs an approved list or a human decision

These accounts were synced before and are now managed only in the cloud, where your leaver process may not reach them.

- **Action:** Confirm each is intended, or disable and delete it.
- **Graph permission:** User.Read.All
- **Baselines:** NIST 800-53: AC-2(3); IA-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-configure-filtering)

## Admin account separation

### EID-101: Separate Domain Services and Global Administrators

**High** · Automated test

One compromised account shouldn't control both the tenant and the managed domain.

- **Action:** Use separate accounts for the two jobs.
- **Graph permission:** Group.Read.All, GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-5; AC-6(2)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning)

### EID-108: Keep everyday apps off admin accounts

**Medium** · Automated test

Apps assigned to an admin account widen the ways it can be attacked.

- **Action:** Remove the assignments and use a standard account for daily work.
- **Graph permission:** Directory.Read.All, GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-5; AC-6(2)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning)

## Applications and consent

### EID-043: Reduce high-impact delegated permissions

**Critical** · Needs an approved list or a human decision

Permissions that change directory, role, app or mail data can be used for takeover or data theft.

- **Action:** Confirm each app needs the permission. Replace it with a narrower one, or remove it.
- **Graph permission:** Application.Read.All, Directory.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions)

### EID-142: Limit apps with access to every file and site

**Critical** · Needs an approved list or a human decision

Application file permissions reach all content without a signed-in user.

- **Action:** Replace with Sites.Selected or another selected permission.
- **Graph permission:** Application.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/graph/permissions-selected-overview)

### EID-040: Review apps with tenant-wide delegated consent

**High** · Needs an approved list or a human decision

An admin consent applies to every user, so one bad app reaches everyone's data.

- **Action:** Check publisher, permissions and use for each app, and revoke grants nobody needs.
- **Graph permission:** Application.Read.All, Directory.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions)

### EID-048: Remove app consents from admin accounts

**High** · Automated test

An app consented by an admin acts with that admin's access.

- **Action:** Revoke the grants and use a separate non-admin account for everyday apps.
- **Graph permission:** Application.Read.All, Directory.Read.All, GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions)

### EID-137: Review apps that can read or send mail for users

**High** · Needs an approved list or a human decision

Mail access is a main target for data theft and fraud.

- **Action:** Remove mail permissions that aren't needed.
- **Graph permission:** Application.Read.All, Directory.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions)

### EID-138: Review apps that can read files and sites for users

**High** · Needs an approved list or a human decision

Broad file access can expose large amounts of data.

- **Action:** Revoke, or narrow to selected permissions such as Sites.Selected.
- **Graph permission:** Application.Read.All, Directory.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/graph/permissions-selected-overview)

### EID-018: Give every app registration an owner

**Medium** · Automated test

Apps without an owner don't get secrets rotated or permissions reviewed.

- **Action:** Assign at least two owners and record what the app is for.
- **Graph permission:** Application.Read.All
- **Maester covers part of this:** ZTA.21867 All enterprise applications have owners; ZTA.24518 Enterprise applications have owners
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/overview-assign-app-owners)

### EID-032: Review dynamic groups that include everyone

**Medium** · Needs an approved list or a human decision

A rule that matches every user also matches new, guest and service accounts, so any access on the group goes to all of them.

- **Action:** Confirm that each listed group should contain everyone, or tighten its rule.
- **Graph permission:** Group.Read.All
- **Maester covers part of this:** ZTA.21869 Enterprise applications must require explicit assignment or scoped provisioning
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-dynamic-membership)

### EID-072: Disable apps nobody uses

**Medium** · Automated test

Unused apps keep credentials and permissions that can be abused.

- **Action:** Confirm with the owner, disable, wait, then delete.
- **Graph permission:** Application.Read.All, AuditLog.Read.All
- **Maester covers part of this:** ZTA.21770 Inactive applications don’t have highly privileged Microsoft Graph API permissions; ZTA.21771 Inactive applications don’t have highly privileged built-in roles
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/monitoring-health/recommendation-remove-unused-apps)

### EID-161: Move apps off Azure AD Graph

**Medium** · Automated test

Azure AD Graph is retired, and its permissions are leftovers.

- **Action:** Move the app to Microsoft Graph and remove the old permissions.
- **Graph permission:** Application.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/graph/migrate-azure-ad-graph-overview)

### EID-109: Use gallery apps for single sign-on where possible

**Info** · Automated test

Gallery integrations are easier to configure correctly and often support provisioning. This counts non-gallery apps.

- **Action:** Move to a gallery integration where the vendor offers one.
- **Graph permission:** Application.Read.All
- **Baselines:** NIST 800-53: AC-6; CM-7
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-portal)

## Authentication

### EID-001: Require phishing-resistant MFA for admins

**Critical** · Automated test

Admin accounts are the most valuable phishing target. This looks for an enabled policy that requires the phishing-resistant strength for every critical role on all resources, with no risk condition or location exclusion.

- **Action:** Create a Conditional Access policy for the critical admin roles, on all resources, that grants access only with the phishing-resistant authentication strength. Exclude emergency access accounts only.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21804 SMS and Voice Call authentication methods are disabled
- **Baselines:** CISA SCuBA: MS.AAD.3.6; CIS M365: 5.2.2.5; NIST 800-53: IA-2(1); IA-2(2); IA-5; IA-5c; IA-5g; IA-2(8)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)

### EID-082: Secure emergency accounts with passkeys or certificates

**Critical** · Automated test

Emergency accounts bypass many policies, so their sign-in method must be the strongest you have.

- **Action:** Register a passkey (FIDO2) or certificate on each emergency account. Needs -EmergencyAccountId.
- **Graph permission:** AuditLog.Read.All
- **Maester covers part of this:** ZTA.21835 Emergency account exists
- **Baselines:** NIST 800-53: IA-2(1); IA-2(2); IA-5
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)

### EID-135: Require phishing-resistant MFA for admin portals

**High** · Automated test

Portal access is where stolen sessions do the most damage.

- **Action:** Require the phishing-resistant strength for Microsoft Admin Portals.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21783 Privileged Microsoft Entra built-in roles are targeted with Conditional Access policies to enforce phishing-resistant methods
- **Baselines:** NIST 800-53: IA-2(1); IA-2(2); IA-5
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)

### EID-170: Protect synced users with no MFA and old passwords

**High** · Automated test

Old passwords without MFA are easy to take over.

- **Action:** Register MFA. Reset passwords where there's evidence of compromise.
- **Graph permission:** AuditLog.Read.All, Organization.Read.All, User.Read.All
- **Maester covers part of this:** ZTA.21800 All user sign-in activity uses strong authentication methods; ZTA.21801 Users have strong authentication methods configured
- **Baselines:** NIST 800-53: IA-2(1); IA-2(2); IA-5
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign)

### EID-091: Get users registered for password reset

**Low** · Automated test

Users enabled for self-service reset but not registered still need the helpdesk.

- **Action:** Use combined registration and follow up on the listed users.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: IA-2(1); IA-2(2); IA-5
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/authentication/concept-sspr-howitworks)

### EID-099: Enable Windows Hello PIN reset

**Low** · Automated test

Without it, a forgotten PIN can force users back to passwords. Check this by hand.

- **Action:** Enable the Microsoft PIN reset service and its device policy.
- **Baselines:** NIST 800-53: IA-2(1); IA-2(2); IA-5
- [Microsoft Learn](https://learn.microsoft.com/windows/security/identity-protection/hello-for-business/pin-reset)

## Change monitoring

### EID-153: Verify domain authentication changes

**Critical** · Needs an approved list or a human decision

Switching a domain to federation is a known persistence technique. This lists the last 30 days.

- **Action:** Match each change to an approval; treat unapproved ones as an incident.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: CM-3; AU-6
- [Microsoft Learn](https://learn.microsoft.com/entra/architecture/security-operations-infrastructure)

### EID-154: Verify federation setting changes

**Critical** · Needs an approved list or a human decision

A changed signing certificate or issuer lets someone else sign in as your users. This lists the last 30 days.

- **Action:** Check certificate and issuer; treat unapproved changes as an incident.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: CM-3; AU-6
- [Microsoft Learn](https://learn.microsoft.com/entra/architecture/security-operations-infrastructure)

## Conditional Access

### EID-120: Remove any policy that blocks everyone

**Critical** · Automated test

A policy blocking all users from all resources locks the tenant out.

- **Action:** Narrow or disable the listed policy now.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access)

### EID-134: Block guests from admin portals

**High** · Automated test

Guests rarely need Microsoft admin portals.

- **Action:** Block guest and external users from Microsoft Admin Portals, with exceptions for approved service providers.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)

### EID-174: Limit location exclusions from MFA

**High** · Automated test

Skipping MFA from "trusted" networks helps an attacker already inside. This flags policies excluding more than two locations.

- **Action:** Remove location exclusions from MFA policies.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network)

### EID-213: Keep exclusion groups small

**High** · Automated test

A large exclusion group leaves many users unprotected. This flags groups over 10 percent of members.

- **Action:** Reduce membership to what's documented and needed.
- **Graph permission:** Group.Read.All, GroupMember.Read.All, Policy.Read.All, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups)

### EID-110: Use public IP ranges in named locations

**Low** · Automated test

Entra sees your public egress address, so private ranges never match.

- **Action:** Replace private ranges with your public egress addresses.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21865 Named locations are configured
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network)

### EID-112: Justify each trusted location

**Low** · Needs an approved list or a human decision

Trusted locations can relax controls and lower risk scores.

- **Action:** Confirm an owner and need for each range and keep ranges small.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21865 Named locations are configured
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network)

### EID-117: Exclude with groups instead of individual users

**Low** · Automated test

Individual exclusions are hard to track and review.

- **Action:** Move exclusions into governed groups with owners and reviews.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-users-groups)

### EID-122: Match app policies to app assignments

**Low** · Automated test

If policy groups differ from app assignment groups, some users reach an app without its controls. Review by hand.

- **Action:** Use the same governed groups for assignment and policy.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)

### EID-130: Keep the Conditional Access policy set manageable

**Low** · Needs an approved list or a human decision

Very large policy sets are hard to reason about. This flags more than 150 enabled policies.

- **Action:** Consolidate by persona and document each policy.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access)

### EID-205: Decide how exclusion groups are protected

**Info** · Needs an approved list or a human decision

Restricted management units and role-assignable groups both limit who can change membership.

- **Action:** Choose one method for each listed group and record it.
- **Graph permission:** Group.Read.All, Policy.Read.All
- **Maester covers part of this:** ZTA.21832 All groups in Conditional Access policies belong to a restricted management administrative unit
- **Baselines:** NIST 800-53: AC-3; AC-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/admin-units-restricted-management)

## Cross-tenant access

### XTAP-15: Require MFA for external users

**Critical** · Contribute to Maester

Inbound trust only decides whose MFA counts; a policy still has to require it.

- **Action:** Require MFA or an authentication strength for external users.
- **Passes when:** An enabled policy covers all guest and external user types, including direct connect
- **Data source:** GET /beta/identity/conditionalAccess/policies
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Maester covers part of this:** ZTA.21851 Guest access is protected by strong authentication methods
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-guests-mfa-strength)

### XTAP-19: Allow inbound user sync only from intended tenants

**Critical** · Contribute to Maester

A source tenant can create users in yours.

- **Action:** Remove sync from tenants you haven't approved.
- **Passes when:** isSyncAllowed true only for approved tenants
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners/{tenantId}/identitySynchronization
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 per synced user; Governance or Suite for group or cross-cloud sync
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-20: Control inbound group sync

**Critical** · Needs an approved list or a human decision

Synced role-assignable groups can bring privileged access. Check this by hand.

- **Action:** Turn group sync off unless approved per source.
- **Passes when:** No unapproved group or role-enabled group sync
- **Data source:** Portal: Cross-tenant sync tab
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 per synced user; Governance or Suite for group or cross-cloud sync
- **Baselines:** NIST 800-53: AC-6(1) AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-21: Keep synced external members out of admin roles

**Critical** · Contribute to Maester

These accounts are managed in another tenant but look like members.

- **Action:** Remove their privileged roles.
- **Passes when:** No external identity of type Member has privileged roles or role-assignable group membership without approval
- **Data source:** GET /beta/users filtered to external identities, joined to role assignments
- **Graph permission:** GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **License:** Entra ID P1 per synced user; Governance or Suite for group or cross-cloud sync
- **Baselines:** NIST 800-53: AC-6(1) AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-04: Block inbound direct connect by default

**High** · Contribute to Maester

Direct connect gives access without a guest account.

- **Action:** Keep it blocked and enable per partner for Teams shared channels.
- **Passes when:** accessType blocked
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (b2bDirectConnectInbound)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-direct-connect)

### XTAP-05: Block outbound direct connect by default

**High** · Contribute to Maester

Your users could otherwise join any organization's shared channels.

- **Action:** Keep it blocked and enable per partner.
- **Passes when:** accessType blocked
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (b2bDirectConnectOutbound)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-direct-connect)

### XTAP-06: Don't trust outside MFA or devices by default

**High** · Contribute to Maester

Default trust accepts claims from any organization.

- **Action:** Turn default trust off and grant it per vetted partner.
- **Passes when:** All three inboundTrust values are false
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (inboundTrust)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)

### XTAP-07: Keep automatic redemption off by default

**High** · Contribute to Maester

It removes the consent prompt for every organization.

- **Action:** Use it only for tenants you control.
- **Passes when:** inboundAllowed and outboundAllowed are false
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (automaticUserConsentSettings)
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-11: Don't give a partner all users and all apps by default

**High** · Needs an approved list or a human decision

Broad inbound access exposes everything to that organization.

- **Action:** Scope to specific users, groups and apps.
- **Passes when:** Effective scope is limited to needed groups and apps, or approved
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)

### XTAP-12: Allow direct connect only for approved partners

**High** · Needs an approved list or a human decision

Direct connect users don't appear as guests.

- **Action:** Disable it for others and scope to shared channel users.
- **Passes when:** No unapproved partner with direct connect allowed in either direction
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-direct-connect)

### XTAP-13: Trust partner MFA only for vetted partners

**High** · Needs an approved list or a human decision

You rely on the partner's sign-in strength.

- **Action:** Confirm their MFA strength and incident contact.
- **Passes when:** Each partner with isMfaAccepted true is approved
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners (inboundTrust)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)

### XTAP-14: Trust partner devices only for vetted partners

**High** · Needs an approved list or a human decision

You rely on the partner's device policy.

- **Action:** Record that you accept it, or turn trust off.
- **Passes when:** Compliant or hybrid joined trust is approved per partner
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners (inboundTrust)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)

### XTAP-18: Limit automatic redemption to your own tenants

**High** · Needs an approved list or a human decision

For third parties it removes an important consent step.

- **Action:** Turn it off for outside organizations.
- **Passes when:** Only owned or multitenant organization tenants have it on
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners (automaticUserConsentSettings)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-22: Inventory outbound sync jobs

**High** · Contribute to Maester

Old jobs keep pushing accounts to other tenants. Check this by hand.

- **Action:** Remove unused jobs and scope the rest tightly.
- **Passes when:** Each job targets an approved tenant, syncs only assigned users and groups, and is not in quarantine
- **Data source:** GET /beta/servicePrincipals/{id}/synchronization/jobs
- **Graph permission:** Synchronization.Read.All, Application.Read.All
- **License:** Entra ID P1 per synced user; Governance or Suite for group or cross-cloud sync
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/cross-tenant-synchronization-overview)

### XTAP-23: Approve every service provider entry

**High** · Needs an approved list or a human decision

Providers can hold admin access to your tenant.

- **Action:** Compare with your granular delegated admin (GDAP) relationships.
- **Passes when:** Each entry with isServiceProvider true is a current provider
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners (isServiceProvider)
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Maester covers part of this:** ZTA.21859 GDAP admin least privilege
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/partner-center/customers/gdap-introduction)

### XTAP-24: Check multitenant organization members

**High** · Needs an approved list or a human decision

Members get closer trust than ordinary partners. Global cloud only.

- **Action:** Remove tenants you don't own or expect.
- **Passes when:** Every member tenant is expected
- **Data source:** GET /beta/tenantRelationships/multiTenantOrganization/tenants
- **Graph permission:** MultiTenantOrganization.ReadBasic.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/multi-tenant-organization-overview)

### XTAP-26: Enable cross-cloud collaboration only where needed

**High** · Needs an approved list or a human decision

It opens collaboration with other Microsoft clouds.

- **Action:** Turn off clouds you don't work with.
- **Passes when:** allowedCloudEndpoints lists only approved clouds
- **Data source:** GET /beta/policies/crossTenantAccessPolicy?$select=allowedCloudEndpoints
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-cloud-settings)

### XTAP-33: Protect cross-tenant changes with protected actions

**High** · Contribute to Maester

One policy edit can open your tenant to another organization. Check this by hand.

- **Action:** Require stronger access for these actions and test emergency access.
- **Passes when:** Cross-tenant access update and delete actions need an authentication context with strong controls
- **Data source:** GET /beta/roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions
- **Graph permission:** RoleManagement.Read.Directory, Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: CM-3 CM-5
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/protected-actions-overview)

### XTAP-01: Decide your cross-tenant default settings

**Medium** · Needs an approved list or a human decision

Untouched service defaults are rarely a deliberate choice.

- **Action:** Review each default and keep an exported copy.
- **Passes when:** isServiceDefault is false, or accepting service defaults is documented
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

### XTAP-02: Check default inbound B2B collaboration

**Medium** · Needs an approved list or a human decision

This controls which outside users can be invited in by default.

- **Action:** Review sign-in logs for current use before restricting.
- **Passes when:** Allow-all is an approved decision, or default is scoped or blocked with partner exceptions
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (b2bCollaborationInbound)
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Maester covers part of this:** ZTA.21822 Guest access is limited to approved tenants
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)

### XTAP-08: Approve and document every partner entry

**Medium** · Needs an approved list or a human decision

Each entry changes how you treat an organization. Pass your approved list with -ApprovedPartnerTenantId.

- **Action:** Give each an owner, purpose and review date.
- **Passes when:** Each partner tenant ID appears in an approved register
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

### XTAP-10: Make a decision for your busiest external tenants

**Medium** · Needs an approved list or a human decision

High-volume partners shouldn't be left on defaults by accident. Check this by hand.

- **Action:** Add partner settings or record that defaults apply.
- **Passes when:** Top external tenants by sign-in are in the register
- **Data source:** Sign-in logs ([KQL query](#cross-tenant-sign-in-query))
- **Graph permission:** AuditLog.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

### XTAP-16: Make sure direct connect partners can meet MFA

**Medium** · Contribute to Maester

Without MFA trust, their access fails. Check this by hand.

- **Action:** Enable inbound MFA trust for approved direct connect partners.
- **Passes when:** Where Conditional Access requires MFA, MFA trust is enabled for that direct connect partner
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners and Conditional Access policies
- **Graph permission:** Policy.Read.All
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-direct-connect)

### XTAP-25: Review multitenant organization templates

**Medium** · Needs an approved list or a human decision

Templates set the defaults for tenants added later. Check this by hand.

- **Action:** Review them before adding tenants.
- **Passes when:** Template trust, redemption and sync values are approved
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/templates
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/multi-tenant-organizations/multi-tenant-organization-templates)

### XTAP-27: Keep required Microsoft services working

**Medium** · Contribute to Maester

Tight restrictions can break encrypted mail and sign-in prompts. Check this by hand.

- **Action:** Add the documented exceptions.
- **Passes when:** Rights Management and MFA or terms of use apps are allowed where needed
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default and partners
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

### XTAP-31: Control personal Microsoft accounts

**Medium** · Needs an approved list or a human decision

Personal accounts are an easy way to move data out.

- **Action:** Add the Microsoft accounts entry to tenant restrictions.
- **Passes when:** Microsoft accounts organization has a block or approved-app policy
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/partners
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2)

### XTAP-35: Limit who manages cross-tenant access

**Medium** · Contribute to Maester

Few people should be able to change external trust. Check this by hand.

- **Action:** Use the least privileged role with just-in-time activation.
- **Passes when:** No broader role than Security Administrator or an approved custom role is used for routine changes
- **Data source:** GET /beta/roleManagement/directory/roleAssignments
- **Graph permission:** RoleManagement.Read.Directory
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-6(1) AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)

### XTAP-09: Remove unused partner entries

**Low** · Contribute to Maester

Old entries keep their trust. Check this by hand.

- **Action:** Remove them.
- **Passes when:** Each partner has cross-tenant sign-ins in the review window or an exception
- **Data source:** Partners compared with sign-in logs ([KQL query](#cross-tenant-sign-in-query))
- **Graph permission:** Policy.Read.All, AuditLog.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: AC-3 AC-4 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

### XTAP-17: Account for trusted external users in MFA registration

**Low** · Needs an approved list or a human decision

The registration policy can prompt users whose MFA you already trust. Check this by hand.

- **Action:** Review its exclusions.
- **Passes when:** External users from trusted-MFA partners are not forced to register again without reason
- **Data source:** Portal review
- **Graph permission:** Security Reader
- **License:** Entra ID P1 for scoping, trust or Conditional Access
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-mfa-policy)

### XTAP-28: Choose how guests redeem invitations

**Low** · Needs an approved list or a human decision

The order decides which identity a guest signs in with.

- **Action:** Disable providers you don't accept.
- **Passes when:** Enabled providers and fallback match the standard
- **Data source:** GET /beta/policies/crossTenantAccessPolicy/default (invitationRedemptionIdentityProviderConfiguration)
- **Graph permission:** Policy.Read.All
- **License:** Read: none identified
- **Baselines:** NIST 800-53: IA-2 IA-8 AC-20
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/cross-tenant-access-overview)

## Devices

### EID-071: Retire unsupported operating systems

**High** · Automated test

Unsupported systems get no security updates. The report lists versions in use for you to judge.

- **Action:** Upgrade old devices or block them from company data.
- **Graph permission:** Device.Read.All
- **Baselines:** NIST 800-53: AC-19; CM-8
- [Microsoft Learn](https://learn.microsoft.com/windows/release-health/supported-versions-windows-client)

### EID-129: Investigate disabled devices that still sign in

**Medium** · Automated test

Sign-ins from disabled devices fail with error 135011 and may mean a lost or misconfigured device.

- **Action:** Rejoin the device or retire it.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: AC-19; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/devices/manage-stale-devices)

### EID-038: Remove devices not seen in 180 days

**Low** · Automated test

Stale device records distort inventory and compliance reporting.

- **Action:** Disable first, wait, then delete using a documented process.
- **Graph permission:** Device.Read.All
- **Baselines:** NIST 800-53: AC-19; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/devices/manage-stale-devices)

## Directory hygiene

### EID-028: Delete empty cloud security groups

**Low** · Automated test

Empty groups clutter reviews and can later gain members who inherit forgotten access.

- **Action:** Confirm no policy, app or role uses the group, then delete it.
- **Graph permission:** Group.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-self-service-management)

### EID-029: Delete empty synced groups in Active Directory

**Low** · Automated test

Empty groups clutter reviews and can later gain members who inherit forgotten access.

- **Action:** Confirm nothing uses the group, then delete it in Active Directory.
- **Graph permission:** Group.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-self-service-management)

### EID-030: Expire unused Microsoft 365 groups

**Low** · Automated test

Without expiry, abandoned teams and sites keep their data and members indefinitely.

- **Action:** Turn on group expiration for all Microsoft 365 groups and set a notification mailbox for ownerless groups.
- **Graph permission:** Directory.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-lifecycle)

### EID-031: Give every cloud group an owner

**Low** · Automated test

Nobody reviews membership of a group with no owner.

- **Action:** Assign two owners.
- **Graph permission:** Group.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-self-service-management)

### EID-074: Review claims mapping policies

**Low** · Automated test

These policies change what goes into tokens and are easy to forget.

- **Action:** Confirm each is assigned and needed, and delete the rest.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity-platform/reference-claims-customization)

### EID-075: Review home realm discovery policies

**Low** · Automated test

These policies change how users are sent to sign in and are easy to forget.

- **Action:** Confirm each is assigned and needed, and delete the rest.
- **Graph permission:** Policy.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/home-realm-discovery-policy)

### EID-097: Verify or remove unverified domains

**Low** · Needs an approved list or a human decision

Unverified domains are leftovers that cause confusion.

- **Action:** Complete verification or delete the domain.
- **Graph permission:** Domain.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/domains-manage)

### EID-143: Give security groups unique names

**Low** · Automated test

Duplicate names lead admins to grant access to the wrong group.

- **Action:** Rename or remove the duplicates.
- **Graph permission:** Group.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/users/groups-self-service-management)

### EID-173: Remove personal alternate email addresses

**Low** · Automated test

Personal addresses on work accounts may be usable for recovery or notices.

- **Action:** Confirm they aren't used for recovery, then remove them.
- **Graph permission:** User.Read.All
- **Baselines:** NIST 800-53: CM-2; CM-8
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/authentication/concept-sspr-howitworks)

## External identities

### EID-037: Replace personal accounts that use your domain

**Medium** · Automated test

A personal Microsoft account on your company domain looks like a work account but isn't under your control.

- **Action:** Confirm with the user, remove the guest and give them a managed identity.
- **Graph permission:** Domain.Read.All, User.Read.All
- **Baselines:** NIST 800-53: AC-2; AC-3
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/add-users-administrator)

### EID-115: Approve every external identity provider

**Medium** · Needs an approved list or a human decision

Each provider is another way into your tenant.

- **Action:** Remove providers you haven't approved.
- **Graph permission:** IdentityProvider.Read.All
- **Baselines:** NIST 800-53: AC-2; AC-3
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/identity-providers)

### EID-127: Review guests using personal email

**Low** · Needs an approved list or a human decision

Personal mailboxes aren't controlled by a partner organization.

- **Action:** Confirm the business need and remove the rest.
- **Graph permission:** User.Read.All
- **Baselines:** NIST 800-53: AC-2; AC-3
- [Microsoft Learn](https://learn.microsoft.com/entra/external-id/add-users-administrator)

## Hybrid identity

### EID-098: Upgrade Entra Connect Sync before April 7, 2027

**Critical** · Automated test

Sync stops on April 7, 2027 for servers below version 2.6.84.0 or without application-based authentication. Check this by hand.

- **Action:** Upgrade to 2.6.84.0 or later and configure application-based authentication.
- **Maester covers part of this:** ZTA.24570 Entra Connect Sync is configured with Service Principal Credentials
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/harden-update-ad-fs-pingfederate)

### EID-084: Confirm password hashes synced today

**High** · Automated test

Stale password hashes mean old passwords still work in the cloud.

- **Action:** Check the sync server and agent health.
- **Graph permission:** Organization.Read.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization)

### EID-096: Keep directory sync healthy

**High** · Automated test

Stale sync means disabled or changed users keep their old state in the cloud. This checks the last run and property conflicts.

- **Action:** Check the sync server and service, and fix the conflicting objects.
- **Graph permission:** Organization.Read.All, User.Read.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-health-sync)

### EID-024: Sync only the objects you need

**Medium** · Needs an approved list or a human decision

Every synced object adds attack surface, and synced privileged AD accounts can carry an on-premises compromise to the cloud. Check this by hand.

- **Action:** Filter by OU or attribute, and keep privileged AD accounts out of sync scope.
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-configure-filtering)

### EID-125: Set the accidental delete threshold deliberately

**Medium** · Needs an approved list or a human decision

The threshold stops a sync mistake from deleting many objects. Check this on the sync server.

- **Action:** Confirm the feature is on with a threshold that suits your size.
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sync-feature-prevent-accidental-deletes)

### EID-196: Exclude sync accounts from Temporary Access Pass

**Medium** · Automated test

A pass issued to a sync account is an easy way to take it over.

- **Action:** Exclude sync accounts from the Temporary Access Pass method.
- **Graph permission:** GroupMember.Read.All, Organization.Read.All, Policy.Read.AuthenticationMethod, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-temporary-access-pass)

### EID-206: Turn off cloud password validation in federated tenants

**Medium** · Automated test

It lets cloud password checks bypass your federation controls.

- **Action:** Disable it unless a specific app needs it.
- **Graph permission:** Domain.Read.All, Policy.Read.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/enterprise-apps/home-realm-discovery-policy)

### EID-070: Check synced users with no password change date

**Low** · Automated test

A missing date suggests password data isn't flowing correctly from Active Directory.

- **Action:** Check password hash sync and attribute flow for the listed users.
- **Graph permission:** User.Read.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization)

### EID-126: Investigate "resource not found" sign-in errors

**Low** · Automated test

Many error 500011 sign-ins suggest a missing service principal name or a broken client. This flags over 100 in 3 days.

- **Action:** Find the requested resource in the sign-in logs and fix the app or service principal name.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: CM-6; SI-2
- [Microsoft Learn](https://learn.microsoft.com/entra/identity-platform/reference-error-codes)

## Identity risk

### EID-171: Block risky sign-ins by admins

**High** · Automated test

Any sign-in risk on an admin account deserves a stop.

- **Action:** Block low, medium and high sign-in risk for all critical roles.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21799 Restrict high risk sign-ins
- **Baselines:** NIST 800-53: AC-2(12); SI-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in)

### EID-182: Block risky sign-ins to admin portals

**High** · Automated test

Admin portals shouldn't accept doubtful sign-ins.

- **Action:** Block high and medium sign-in risk for admin portals.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21799 Restrict high risk sign-ins
- **Baselines:** NIST 800-53: AC-2(12); SI-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in)

### EID-183: Stop risky sign-ins registering MFA methods

**High** · Automated test

Attackers register their own methods to keep access.

- **Action:** Block high sign-in risk on the "Register security information" action.
- **Graph permission:** Policy.Read.All
- **Maester covers part of this:** ZTA.21806 Secure the MFA registration (My Security Info) page; ZTA.21799 Restrict high risk sign-ins
- **Baselines:** NIST 800-53: AC-2(12); SI-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration)

## Licensing readiness

### EID-184: License admins for ID Protection and PIM

**Medium** · Automated test

Risk detection and just-in-time access need licensing for the users covered.

- **Action:** Confirm every admin has the needed license.
- **Graph permission:** GroupMember.Read.All, LicenseAssignment.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- [Microsoft Learn](https://learn.microsoft.com/entra/fundamentals/licensing)

### EID-057: Set a usage location for every user

**Low** · Automated test

Licenses can't be assigned to users without a usage location.

- **Action:** Set usage location from your HR source.
- **Graph permission:** User.Read.All
- [Microsoft Learn](https://learn.microsoft.com/microsoft-365/admin/manage/assign-licenses-to-users)

### EID-085: Fix group licensing errors

**Low** · Automated test

Users in the listed groups didn't get licenses they should have.

- **Action:** Resolve service plan conflicts or buy more licenses, then reprocess the group.
- **Graph permission:** Group.Read.All
- [Microsoft Learn](https://learn.microsoft.com/microsoft-365/admin/manage/manage-group-licenses)

### EID-039: Assign licenses through groups

**Info** · Automated test

Group-based licensing is consistent and removes licenses automatically when people leave the group. This only checks that at least one group assigns licenses.

- **Action:** Move direct license assignments to groups.
- **Graph permission:** Group.Read.All
- [Microsoft Learn](https://learn.microsoft.com/entra/fundamentals/licensing)

## Monitoring

### EID-144: Check what sync accounts are accessing

**Critical** · Needs an approved list or a human decision

Directory sync accounts should only talk to sync services. Review their sign-ins.

- **Action:** Treat access to anything else as a possible compromise.
- **Graph permission:** GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AU-6; SI-4
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions)

### EID-086: Verify recent consent grants

**High** · Needs an approved list or a human decision

New consents can be the first sign of a consent phishing attack. This lists the last 7 days.

- **Action:** Match each to a change record or approval.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: AU-6; SI-4
- [Microsoft Learn](https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent)

### EID-146: Check where sync accounts sign in from

**High** · Needs an approved list or a human decision

Unknown source addresses point to a stolen credential.

- **Action:** Verify each source address belongs to your sync servers.
- **Graph permission:** GroupMember.Read.All, Organization.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Maester covers part of this:** ZTA.21834 Directory sync account is locked down to specific named location
- **Baselines:** NIST 800-53: AU-6; SI-4
- [Microsoft Learn](https://learn.microsoft.com/entra/architecture/security-operations-infrastructure)

### EID-087: Review the last month of app consents

**Medium** · Needs an approved list or a human decision

Looking back 30 days catches consents missed in weekly review.

- **Action:** Investigate apps you don't recognize and revoke their access.
- **Graph permission:** AuditLog.Read.All
- **Baselines:** NIST 800-53: AU-6; SI-4
- [Microsoft Learn](https://learn.microsoft.com/security/zero-trust/security-operations-playbook-app-consent)

## Privileged access

### EID-065: Require MFA to activate admin roles

**High** · Automated test

Activation is the moment to prove it's really the admin.

- **Action:** Require MFA, or better an authentication context tied to phishing-resistant strength, on activation.
- **Graph permission:** RoleManagementPolicy.Read.Directory
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)

### EID-100: Limit Domain Services administrators

**High** · Automated test

Members administer the managed domain. This flags more than 5.

- **Action:** Reduce membership of AAD DC Administrators.
- **Graph permission:** Group.Read.All, GroupMember.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/domain-services/tutorial-create-instance-advanced)

### EID-163: Review apps in the Directory Writers role

**High** · Needs an approved list or a human decision

The role is broader than most apps need.

- **Action:** Replace it with specific Graph permissions.
- **Graph permission:** RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)

### EID-212: Limit apps that can change group membership

**High** · Automated test

Group changes can grant access and roles.

- **Action:** Reduce these permissions and protect sensitive groups.
- **Graph permission:** Application.Read.All
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/architecture/security-operations-applications)

### EID-061: Use two or more approvers for role activation

**Medium** · Needs an approved list or a human decision

One approver is a bottleneck and a single point of compromise.

- **Action:** Add at least two approvers to each role that requires approval.
- **Graph permission:** RoleManagementPolicy.Read.Directory
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)

### EID-062: Limit how many people are eligible for each role

**Medium** · Automated test

Eligibility is access waiting to be activated. This flags critical roles with more than 10 eligible principals.

- **Action:** Review eligibility and remove people who don't need the role.
- **Graph permission:** RoleEligibilitySchedule.Read.Directory
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)

### EID-068: Keep role activations short

**Medium** · Automated test

Long activations behave like standing access. This flags critical roles that allow more than 8 hours.

- **Action:** Set the maximum activation duration to 8 hours or less.
- **Graph permission:** RoleManagementPolicy.Read.Directory
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)

### EID-162: Review users in Directory Readers or Writers

**Medium** · Needs an approved list or a human decision

Directory Writers can change users and groups.

- **Action:** Remove assignments that aren't needed, starting with Directory Writers.
- **Graph permission:** GroupMember.Read.All, RoleEligibilitySchedule.Read.Directory, RoleManagement.Read.Directory, User.Read.All, User.ReadBasic.All
- **Baselines:** NIST 800-53: AC-2(7); AC-6(1); AC-6(5)
- [Microsoft Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)

## Workload credentials

### EID-020: Retire legacy service principals

**Medium** · Automated test

Legacy service principals have no app registration to manage them properly.

- **Action:** Move the workload to an app registration or managed identity, then delete the old object.
- **Graph permission:** Application.Read.All
- **Baselines:** NIST 800-53: IA-5; CM-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration)

### EID-165: Check for keys exposed by CVE-2021-42306

**Medium** · Automated test

Some older app credentials stored private key data. Graph doesn't return key values, so this is manual.

- **Action:** Follow Microsoft's remediation guidance, then rotate affected credentials.
- **Baselines:** NIST 800-53: IA-5; CM-6
- [Microsoft Learn](https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration)

## Cross-tenant sign-in query

KQL for sign-in volume by partner tenant. Run it before you restrict a default.

```kusto
// Cross-tenant sign-in volume by partner tenant, direction and app. No user names returned.
// Run in the Log Analytics workspace that receives both Entra sign-in tables.
let MyTenant = "<your tenant ID>";
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)                 // filter on time first
| where tostring(ResultType) == "0"              // successful sign-ins only
| where isnotempty(HomeTenantId) and isnotempty(ResourceTenantId) and HomeTenantId != ResourceTenantId
| extend Direction = iff(ResourceTenantId =~ MyTenant, "Inbound", iff(HomeTenantId =~ MyTenant, "Outbound", "Other"))
| extend PartnerTenant = iff(Direction == "Inbound", HomeTenantId, ResourceTenantId)
| summarize SignIns = count(), Users = dcount(UserId), LastSeen = max(TimeGenerated)
    by Direction, PartnerTenant, CrossTenantAccessType, AppDisplayName
| order by Direction asc, Users desc
```
