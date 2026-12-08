# maester-entra-id-checkup-pack

Maester pack for [Entra ID Checkup](https://github.com/chadmcox/Entra-ID-Check-Up): checks that Maester doesn't already cover.

**Status:** planning (Tue Dec 8, 2026). **No Maester tests are written yet**, so there is nothing to install.

## Where things live

| Content | Repository |
| --- | --- |
| Entra ID checks for Maester | This one |
| Agent and Copilot governance tests (`MP.AIGOV.*`) | [maester-ai-governance-pack](https://github.com/chadmcox/maester-ai-governance-pack) |
| Standalone PowerShell module | [Entra-ID-Check-Up](https://github.com/chadmcox/Entra-ID-Check-Up) |
| Copilot skills | [Copilot](https://github.com/chadmcox/Copilot) |

## What to build

[`catalog.csv`](catalog.csv): 111 checks with severity, area, title, why it matters, action, Microsoft Learn link, baselines, Graph permissions and how to build each one.

[`xtap-activity.kql`](xtap-activity.kql): cross-tenant sign-in volume by partner. Run it before you restrict a default.

Framework mappings are a recommendation, not a compliance attestation. Cite CIS control numbers only; don't copy benchmark text.

The designs aren't tested code. Confirm Graph calls, permissions and licensing before building a test.

## Design rules

- One test per control, test IDs `MP.EIDC.NNNN` (check the code is unclaimed at [packs.maester.cloud](https://packs.maester.cloud)).
- Don't duplicate a Maester built-in or an `MP.AIGOV` test.
- Read-only permissions. Skip, don't fail, when unlicensed or unreadable.
- No tenant IDs, object IDs, user names or reports in this repository.
