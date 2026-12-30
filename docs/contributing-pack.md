# How to contribute a review pack without touching core

Security Guardian supports declarative review packs (`*.pack.json`) loaded fail-closed by `security_packs.py`, so contributors can add scoped framework indicators and tests without editing `security_scan.py` or `security_project.py`.

## 1. Copy the template

Copy `plugins/security-guardian/skills/security-guardian/references/packs/_template.pack.json` to `<pack-id>.pack.json` in the same directory (files prefixed with `_` are ignored as templates).

## 2. Fill required fields

- `schema_version`: must be `1`.
- `pack_id`: lowercase kebab-case (`^[a-z][a-z0-9-]{1,48}$`), unique, and must not collide with built-in packs (`web-core`, `backend-core`, `react-next`, `vue-nuxt`, `svelte-kit`, `express-fastify`, etc.).
- `pack_version`: positive integer (`1`, `2`, ...).
- `display_name`: concise human-readable pack label.
- `roles`: non-empty subset of `["frontend", "backend", "mobile"]` to enforce scope isolation.
- `frameworks` and/or `package_dependencies`: at least one selector matching discovered framework names or `package.json` dependency names.
- `file_suffixes`: non-empty list of file extensions (for example `[".astro", ".ts"]`).
- `rules`: non-empty list of rules, each with:
  - `rule_id`: dot-separated uppercase ID (`FRAMEWORK.DOMAIN.RULE_NAME`).
  - `legacy_control_id`: an existing control ID from `references/controls.json`.
  - `label`: concise non-secret indicator label (never echo raw matched lines or secrets).
  - `pattern`: bounded Python regular expression (`<= 500` characters).
  - `confidence`: `low`, `medium`, or `high`.
  - `severity`: `low`, `medium`, `high`, or `critical`.
  - optional `file_suffixes`: subset of the pack's `file_suffixes`.
- `limitations`: non-empty list stating clearly that heuristic indicators are not exploit proof or security certification.

## 3. Add isolated tests

Follow `plugins/security-guardian/skills/security-guardian/tests/test_contributor_pack_template.py` and verify:

1. Positive matches emit `status: "HEURISTIC_REVIEW_ONLY"` with `pack_id`, `pack_version`, and `rule_id`.
2. Safe negative fixtures emit zero matches and never set `verification: "VERIFIED_PASS"`.
3. Private canary tokens in fixtures never appear in JSON or Markdown output.
4. Scope isolation holds: `frontend` packs do not fire under `--profile backend`, unselected `--component` roots, or legacy unscoped scans.

## 4. Validate locally

```bash
python3 -m unittest discover -s plugins/security-guardian/skills/security-guardian/tests -p "test_contributor_pack_template.py" -v
python3 scripts/validate_package.py
```
