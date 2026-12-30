# MASTG Edition Bridge Audit (#276)

Audit of the four ambiguous and four unresolved `maswe-beta` edition bridges referenced in `#276` and `#152`, verified directly against the pinned publisher Git revisions:

- **OWASP MASTG `2.0.0`**: `990472dbcffe126f5556045d60270c4ffdfdde72` (`292` test files inspected)
- **OWASP MASWE `1.0.0`**: `308b82b4bbe29166934fb5a621b40471cfea61db` (`78` weakness files inspected)

Machine-readable companion record: `plugins/security-guardian/skills/security-guardian/references/mastg-edition-bridges-audit.json`.

## Summary

| Metric | Value | Status |
| --- | ---: | --- |
| Explicit `maswe-beta` bridges | 192 | Resolved by unique publisher declaration |
| Ambiguous bridges | 4 | Retained fail-closed (`AMBIGUOUS_BETA_BRIDGE`) |
| Unresolved bridges | 4 | Retained fail-closed (`UNRESOLVED_BETA_BRIDGE`) |
| Mapped MASTG tests affected | 0 / 15 | No crosswalk impact |
| Unmapped MASTG identities | 277 | Unchanged |
| Real-device execution (`#275`) | 72 platform rows | `NOT_RUN` |
| Independent human review (`#273`) | — | `NOT_RUN` |

## Ambiguous Bridges (4)

| MASTG Test | Platform | Beta Key | Pinned Candidates | Advisory Observation |
| --- | --- | --- | --- | --- |
| `MASTG-TEST-0206` | Android | `MASWE-0108` | `MASWE-0073`, `MASWE-0074` | Undeclared PII in network traffic capture topically leans toward `MASWE-0073` (data collection declarations), but `MASWE-0108` is declared on both stable files. |
| `MASTG-TEST-0281` | iOS | `MASWE-0108` | `MASWE-0073`, `MASWE-0074` | Undeclared known tracking domains topically leans toward `MASWE-0074` (tracking domain declarations), but `MASWE-0108` is declared on both stable files. |
| `MASTG-TEST-0307` | Android | `MASWE-0012` | `MASWE-0007`, `MASWE-0009`, `MASWE-0010` | Multi-purpose asymmetric key reuse spans encryption, MAC, and signature generation. |
| `MASTG-TEST-0308` | Android | `MASWE-0012` | `MASWE-0007`, `MASWE-0009`, `MASWE-0010` | Runtime multi-purpose asymmetric key reuse spans encryption, MAC, and signature generation. |

## Unresolved Bridges (4)

| MASTG Test | Platform | Beta Key | Pinned Candidates | Advisory Observation |
| --- | --- | --- | --- | --- |
| `MASTG-TEST-0240` | iOS | `MASWE-0097` | None | Jailbreak detection in code; no pinned MASWE file declares `maswe-beta: MASWE-0097`. |
| `MASTG-TEST-0241` | iOS | `MASWE-0097` | None | Runtime jailbreak detection; no pinned MASWE file declares `maswe-beta: MASWE-0097`. |
| `MASTG-TEST-0324` | Android | `MASWE-0097` | None | Root detection references; no pinned MASWE file declares `maswe-beta: MASWE-0097`. |
| `MASTG-TEST-0325` | Android | `MASWE-0097` | None | Runtime root detection; no pinned MASWE file declares `maswe-beta: MASWE-0097`. |

In the pinned MASWE revision, `weaknesses/MASVS-RESILIENCE/MASWE-0051.md` (*Root/Jailbreak Detection Not Implemented*) omits the `maswe-beta:` metadata field entirely. That observation is advisory only; automated bridge resolution must not infer or hardcode `MASWE-0097 -> MASWE-0051` without an updated authoritative publisher revision.

## Boundaries and Limitations

- `scripts/standards_inventory.py` remains unchanged and fail-closed; no numeric bridge fallback is introduced.
- No crosswalk entry or runtime scanner rule is added.
- Device testing (`#275`), full review of the `277` unmapped MASTG identities, and independent human review (`#273`) remain `NOT_RUN`.
