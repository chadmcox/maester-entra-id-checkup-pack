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

## Planning files

| File | Contents |
| --- | --- |
| `docs/finding-catalog.csv` | 214 source findings with new titles, recommendations, severity, framework mappings and Maester overlap |
| `docs/not-covered-by-maester.csv` | 147 checks Maester 3.0 doesn't cover or covers in part, and where each should go |
| `docs/xtap-checks.csv` | 35 cross-tenant access, synchronization and tenant restriction check designs |
| `docs/agent-identity-checks.csv` | 34 agent identity and blueprint check designs. Many are now in the AI governance pack |
| `docs/gap-checks.csv` | Proposed checks from published baselines. Maester overlap not yet reviewed |
| `docs/xtap-activity.kql` | Cross-tenant sign-in volume by partner tenant. Run before restricting a default |

Framework mappings are a recommendation, not a compliance attestation. Cite CIS control numbers only; don't copy benchmark text.

The designs aren't tested code. Confirm Graph calls, permissions and licensing before building a test.

## Design rules

- One test per control, test IDs `MP.EIDC.NNNN` (check the code is unclaimed at [packs.maester.cloud](https://packs.maester.cloud)).
- Don't duplicate a Maester built-in or an `MP.AIGOV` test.
- Read-only permissions. Skip, don't fail, when unlicensed or unreadable.
- No tenant IDs, object IDs, user names or reports in this repository.
