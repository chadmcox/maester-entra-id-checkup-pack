# maester-entra-id-checkup-pack

A [Maester pack](https://maester.dev/docs/packs) of Entra ID checks that Maester doesn't already cover. Read-only.

**Status:** first build (Wed Dec 9, 2026). **96 tests, not yet run against a tenant.** The same checks ran in the [Entra ID Checkup module](https://github.com/chadmcox/Entra-ID-Check-Up) against a test tenant, but this pack's code path (Maester's Graph calls) is only covered by unit tests with mocked data.

```powershell
Install-MtPack chadmcox/maester-entra-id-checkup-pack/pack
```

## What's in it

| Path | Contents |
| --- | --- |
| [`catalog.csv`](catalog.csv) | Every check in plain language: ID, test ID, severity, title, why it matters, action, Learn link, baselines, permissions |
| [`pack/`](pack/) | The installable pack: `maester-pack.json`, `tests/` (one `.ps1` and `.md` per test), `helpers/` |
| [`unit-tests/`](unit-tests/) | Pester tests for this repository. Not part of the installed pack |
| [`xtap-activity.kql`](xtap-activity.kql) | Cross-tenant sign-in volume by partner. Run it before you restrict a default |

Test IDs are `MP.EIDC.NNNN`: `1000` + the module's EID number, `2000` + XTAP, `3000` + AGT, `4000` + GAP. For example, `EID-120` is `MP.EIDC.1120`.

## Settings

| Setting | Default | Used by |
| --- | --- | --- |
| `EIDC.StaleDays` | 90 | Stale user and device checks |
| `EIDC.EmergencyAccountIds` | empty | Emergency account checks skip when empty |
| `EIDC.ApprovedPartnerTenantIds` | empty | Cross-tenant partner checks list every partner for review when empty |

## Behavior to know

- A test that finds items **fails** and lists them. A check that needs a human decision (the module's "Review") is **skipped** with the evidence in the skip reason.
- 13 catalog checks aren't tests because Graph can't read what they need. Their `Build` column says so.
- Retired from the first build (Fri Dec 18, 2026): EID-205 duplicated Maester `MT.1035` (groups in Conditional Access protected by restricted management units or role-assignable groups). EID-165 (CVE-2021-42306) was a manual check for a 2021 issue Microsoft fixed in the service.
- Graph beta isn't supported by Microsoft for production use. Every call here uses it.
- Framework mappings are a recommendation, not a compliance attestation.
- No tenant IDs, object IDs, user names or reports belong in this repository.

## Related

| Content | Repository |
| --- | --- |
| Agent and Copilot governance tests (`MP.AIGOV.*`) | [maester-ai-governance-pack](https://github.com/chadmcox/maester-ai-governance-pack) |
| Standalone PowerShell module | [Entra-ID-Check-Up](https://github.com/chadmcox/Entra-ID-Check-Up) |
| Copilot skills | [Copilot](https://github.com/chadmcox/Copilot) |
