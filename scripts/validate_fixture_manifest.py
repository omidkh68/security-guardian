#!/usr/bin/env python3
"""Fail-closed validator for benchmarks/fixture-manifest.json."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "benchmarks" / "fixture-manifest.json"
REF_DIR = ROOT / "plugins" / "security-guardian" / "skills" / "security-guardian" / "references"
CONTROLS_PATH = REF_DIR / "controls.json"
CROSSWALK_PATH = REF_DIR / "standards-crosswalk.json"

ALLOWED_CONFIRMATIONS = frozenset({
    "HEURISTIC_REVIEW_ONLY",
    "REQUIRES_DYNAMIC_OR_MANUAL_CONFIRMATION",
    "PARTIAL_REVIEW",
    "SAFE_NEGATIVE",
})

AUTH_STATES = frozenset({
    "CALLER_SCOPE_REVIEW",
    "PRINCIPAL_SCOPE_EVIDENCE",
    "MISSING_LOCAL_SCOPE_REVIEW",
    "UNKNOWN_RESOURCE_SCOPE",
    "PARTIAL",
})

EXPECTED_SUITE_FILES = {
    "indicator-fixtures": "benchmarks/indicator-fixtures.json",
    "sql-flow-fixtures": "benchmarks/sql-flow-fixtures.json",
    "semantic-holdout-v1": "benchmarks/semantic-holdout-v1.json",
}

SEMANTIC_RULE_CONTROL_MAP = {
    "PY.FLASK.SQL.REQUEST_FLOW": "API-07",
    "JS.DOM.LOCATION_TO_HTML": "ANG-01",
    "JS.NODE.SQL.REQUEST_FLOW": "API-07",
    "JS.NEXT.SSR.REQUEST_TO_RAW_HTML": "ANG-01",
    "JS.NEXT.APP.REQUEST_TO_RAW_HTML": "ANG-01",
    "JS.ANGULAR.SSR.REQUEST_TO_DOCUMENT": "ANG-01",
    "JS.NUXT.SSR.REQUEST_TO_HTML": "ANG-01",
    "JS.SVELTEKIT.SSR.REQUEST_TO_HTML": "ANG-01",
    "JS.NODE.AUTHZ.RESOURCE_SCOPE": "BIZ-01",
}

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def load_control_catalog(root: Path = ROOT) -> tuple[set[str], dict[str, set[str]]]:
    ref_dir = root / "plugins" / "security-guardian" / "skills" / "security-guardian" / "references"
    controls_data = json.loads((ref_dir / "controls.json").read_text(encoding="utf-8"))
    crosswalk_data = json.loads((ref_dir / "standards-crosswalk.json").read_text(encoding="utf-8"))
    control_ids = {c["id"] for c in controls_data["controls"]}
    crosswalk_refs: dict[str, set[str]] = {}
    for entry in crosswalk_data["controls"]:
        cid = entry["control_id"]
        refs = set()
        for mapping in entry.get("mappings", []):
            ref = mapping.get("reference", "")
            if ref:
                refs.add(ref)
                if ref.startswith("CWE:"):
                    refs.add(ref.split(":", 1)[1])
        crosswalk_refs[cid] = refs
    return control_ids, crosswalk_refs


def _expected_source_cases(root: Path) -> tuple[dict[str, dict], dict[str, dict]]:
    """Load the 3 benchmark fixture suites and build expected ground-truth index."""
    suite_meta: dict[str, dict] = {}
    expected_cases: dict[str, dict] = {}

    # 1. indicator-fixtures.json
    ind_rel = EXPECTED_SUITE_FILES["indicator-fixtures"]
    ind_path = root / ind_rel
    ind_data = json.loads(ind_path.read_text(encoding="utf-8"))
    suite_meta["indicator-fixtures"] = {
        "file": ind_rel,
        "sha256": sha256_file(ind_path),
        "kind": ind_data.get("kind"),
        "license": ind_data.get("license"),
    }
    for pair in ind_data.get("pairs", []):
        rule_id = pair["rule_id"]
        control_id = pair["control_id"]
        for polarity, is_neg, exp_cand in (("positive", False, True), ("negative", True, False)):
            cid = f"indicator:{rule_id}:{polarity}"
            expected_cases[cid] = {
                "suite_id": "indicator-fixtures",
                "rule_id": rule_id,
                "control_id": control_id,
                "expected_candidate": exp_cand,
                "is_negative_control": is_neg,
                "license": ind_data.get("license"),
                "file": pair["file"],
                "dependency": pair["dependency"],
                "framework": pair["framework"],
                "pack": pair["pack"],
            }

    # 2. sql-flow-fixtures.json
    sql_rel = EXPECTED_SUITE_FILES["sql-flow-fixtures"]
    sql_path = root / sql_rel
    sql_data = json.loads(sql_path.read_text(encoding="utf-8"))
    suite_meta["sql-flow-fixtures"] = {
        "file": sql_rel,
        "sha256": sha256_file(sql_path),
        "kind": sql_data.get("kind"),
        "license": sql_data.get("license"),
    }
    for case in sql_data.get("cases", []):
        unsafe = case["unsafe_query_construction"]
        cid = f"sql-flow:{case['id']}"
        expected_cases[cid] = {
            "suite_id": "sql-flow-fixtures",
            "rule_id": sql_data["rule_id"],
            "control_id": sql_data["control_id"],
            "expected_candidate": unsafe,
            "is_negative_control": not unsafe,
            "license": sql_data.get("license"),
            "file": "app.py",
            "dependency": "Flask",
            "framework": "Flask",
            "pack": "python-sql-flow",
        }

    # 3. semantic-holdout-v1.json
    sem_rel = EXPECTED_SUITE_FILES["semantic-holdout-v1"]
    sem_path = root / sem_rel
    sem_data = json.loads(sem_path.read_text(encoding="utf-8"))
    suite_meta["semantic-holdout-v1"] = {
        "file": sem_rel,
        "sha256": sha256_file(sem_path),
        "kind": sem_data.get("kind"),
        "license": sem_data.get("license"),
        "engine_freeze": sem_data.get("engine_freeze"),
    }
    for case in sem_data.get("cases", []):
        rule_id = case["rule_id"]
        exp = case["expected"]
        if case["family"] == "authorization":
            is_neg = exp == "PRINCIPAL_SCOPE_EVIDENCE"
        else:
            is_neg = exp is False
        cid = f"semantic-holdout:{case['id']}"
        expected_cases[cid] = {
            "suite_id": "semantic-holdout-v1",
            "rule_id": rule_id,
            "control_id": SEMANTIC_RULE_CONTROL_MAP[rule_id],
            "expected_candidate": exp,
            "is_negative_control": is_neg,
            "license": sem_data.get("license"),
            "file": case["file"],
            "dependency": case["dependency"],
            "family": case["family"],
        }

    return suite_meta, expected_cases


def validate_manifest_data(manifest: dict, root: Path = ROOT) -> dict:
    """Validate manifest object fail-closed against live fixtures and controls catalog."""
    errors: list[str] = []

    if not isinstance(manifest, dict):
        raise ValueError("Manifest root must be a JSON object")
    if manifest.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if manifest.get("kind") != "BENCHMARK_FIXTURE_MANIFEST":
        errors.append("kind must be BENCHMARK_FIXTURE_MANIFEST")
    if not _non_empty_str(manifest.get("license")):
        errors.append("top-level license must be a non-empty string")
    if manifest.get("safety_claim") != "NONE":
        errors.append("safety_claim must be 'NONE'")

    # Non-certification boundaries must stay honest
    bounds = manifest.get("non_certification_boundaries")
    if not isinstance(bounds, dict):
        errors.append("non_certification_boundaries must be an object")
    else:
        for key in (
            "fresh_blind_holdout",
            "independent_human_adjudication",
            "codeql_comparison",
            "semgrep_comparison",
        ):
            if bounds.get(key) != "NOT_RUN":
                errors.append(f"non_certification_boundaries.{key} must be 'NOT_RUN'")
        if bounds.get("pooled_accuracy") is not None:
            errors.append("non_certification_boundaries.pooled_accuracy must be null")
        lims = bounds.get("limitations")
        if not isinstance(lims, list) or not lims or not all(_non_empty_str(x) for x in lims):
            errors.append("non_certification_boundaries.limitations must be a non-empty string list")

    control_ids, crosswalk_refs = load_control_catalog(root)
    expected_suites, expected_cases = _expected_source_cases(root)

    # Validate suites
    suites = manifest.get("suites")
    seen_suites: dict[str, dict] = {}
    if not isinstance(suites, list):
        errors.append("suites must be a list")
    else:
        for s in suites:
            if not isinstance(s, dict):
                errors.append("each suite entry must be an object")
                continue
            sid = s.get("suite_id")
            if sid in seen_suites:
                errors.append(f"duplicate suite_id: {sid}")
                continue
            if sid not in expected_suites:
                errors.append(f"unexpected suite_id: {sid}")
                continue
            seen_suites[sid] = s
            exp_s = expected_suites[sid]
            if s.get("file") != exp_s["file"]:
                errors.append(f"suite {sid} file mismatch: {s.get('file')} != {exp_s['file']}")
            sha = s.get("sha256")
            if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha) or sha != exp_s["sha256"]:
                errors.append(f"suite {sid} sha256 mismatch: expected {exp_s['sha256']}")
            if s.get("kind") != exp_s["kind"]:
                errors.append(f"suite {sid} kind mismatch")
            if not _non_empty_str(s.get("license")) or s.get("license") != exp_s["license"]:
                errors.append(f"suite {sid} license mismatch or empty")
            if not _non_empty_str(s.get("evidence_cohort")):
                errors.append(f"suite {sid} missing evidence_cohort")
            if sid == "semantic-holdout-v1" and s.get("engine_freeze") != exp_s.get("engine_freeze"):
                errors.append("suite semantic-holdout-v1 engine_freeze mismatch")
            if not isinstance(s.get("negative_control_count"), int) or s["negative_control_count"] < 1:
                errors.append(f"suite {sid} must declare at least 1 negative control")

        missing_suites = set(expected_suites) - set(seen_suites)
        if missing_suites:
            errors.append(f"missing suites: {sorted(missing_suites)}")

    # Validate cases
    cases = manifest.get("cases")
    seen_case_ids: set[str] = set()
    suite_counts: dict[str, dict[str, int]] = {
        sid: {"total": 0, "positive": 0, "negative": 0} for sid in expected_suites
    }

    if not isinstance(cases, list):
        errors.append("cases must be a list")
    else:
        for idx, case in enumerate(cases):
            if not isinstance(case, dict):
                errors.append(f"case[{idx}] must be an object")
                continue
            cid = case.get("case_id")
            if not _non_empty_str(cid):
                errors.append(f"case[{idx}] missing case_id")
                continue
            if cid in seen_case_ids:
                errors.append(f"duplicate case_id: {cid}")
                continue
            seen_case_ids.add(cid)

            if cid not in expected_cases:
                errors.append(f"orphan case_id not present in fixture suites: {cid}")
                continue
            exp = expected_cases[cid]
            sid = case.get("suite_id")
            if sid != exp["suite_id"]:
                errors.append(f"{cid}: suite_id mismatch ({sid} != {exp['suite_id']})")
            if case.get("rule_id") != exp["rule_id"]:
                errors.append(f"{cid}: rule_id mismatch")
            ctrl = case.get("control_id")
            if ctrl not in control_ids:
                errors.append(f"{cid}: unknown control_id '{ctrl}' not in controls.json")
            elif ctrl != exp["control_id"]:
                errors.append(f"{cid}: control_id mismatch ({ctrl} != {exp['control_id']})")

            # Weakness IDs verified against crosswalk
            wids = case.get("weakness_ids")
            if not isinstance(wids, list) or not wids or not all(_non_empty_str(w) for w in wids):
                errors.append(f"{cid}: weakness_ids must be a non-empty list of strings")
            elif ctrl in crosswalk_refs:
                unknown_w = [w for w in wids if w not in crosswalk_refs[ctrl]]
                if unknown_w:
                    errors.append(f"{cid}: weakness_ids {unknown_w} not verified in crosswalk for {ctrl}")

            # Affected component
            comp = case.get("affected_component")
            if not isinstance(comp, dict):
                errors.append(f"{cid}: affected_component must be an object")
            else:
                for field in ("pack", "framework", "dependency", "file"):
                    if not _non_empty_str(comp.get(field)):
                        errors.append(f"{cid}: affected_component.{field} must be non-empty")
                if comp.get("file") != exp["file"]:
                    errors.append(f"{cid}: affected_component.file mismatch")
                if comp.get("dependency") != exp["dependency"]:
                    errors.append(f"{cid}: affected_component.dependency mismatch")

            # Expected candidate & confirmation & negative control parity
            ec = case.get("expected_candidate")
            if type(ec) is not type(exp["expected_candidate"]) or ec != exp["expected_candidate"]:
                errors.append(f"{cid}: expected_candidate mismatch ({ec!r} != {exp['expected_candidate']!r})")
            if isinstance(ec, str) and ec not in AUTH_STATES:
                errors.append(f"{cid}: invalid authorization expected_candidate '{ec}'")

            is_neg = case.get("is_negative_control")
            if type(is_neg) is not bool or is_neg != exp["is_negative_control"]:
                errors.append(f"{cid}: is_negative_control mismatch ({is_neg!r} != {exp['is_negative_control']!r})")

            conf = case.get("expected_confirmation")
            if conf not in ALLOWED_CONFIRMATIONS:
                errors.append(f"{cid}: invalid expected_confirmation '{conf}'")
            elif is_neg and conf != "SAFE_NEGATIVE":
                errors.append(f"{cid}: negative control must have expected_confirmation='SAFE_NEGATIVE'")
            elif not is_neg and conf == "SAFE_NEGATIVE":
                errors.append(f"{cid}: positive/review case cannot have expected_confirmation='SAFE_NEGATIVE'")

            if not _non_empty_str(case.get("approved_fix_evidence")):
                errors.append(f"{cid}: approved_fix_evidence must be a non-empty string")
            if not _non_empty_str(case.get("approved_test_evidence")):
                errors.append(f"{cid}: approved_test_evidence must be a non-empty string")
            if not _non_empty_str(case.get("license")) or case.get("license") != exp["license"]:
                errors.append(f"{cid}: license mismatch or empty")

            if sid in suite_counts:
                suite_counts[sid]["total"] += 1
                if is_neg:
                    suite_counts[sid]["negative"] += 1
                else:
                    suite_counts[sid]["positive"] += 1

        missing_cases = set(expected_cases) - seen_case_ids
        if missing_cases:
            errors.append(f"missing {len(missing_cases)} fixture cases: {sorted(missing_cases)[:5]}")

    # Cross-check suite declared counts against actual cases
    for sid, s in seen_suites.items():
        actual = suite_counts[sid]
        if s.get("case_count") != actual["total"]:
            errors.append(f"suite {sid} case_count mismatch ({s.get('case_count')} != {actual['total']})")
        if s.get("positive_count") != actual["positive"]:
            errors.append(f"suite {sid} positive_count mismatch ({s.get('positive_count')} != {actual['positive']})")
        if s.get("negative_control_count") != actual["negative"]:
            errors.append(
                f"suite {sid} negative_control_count mismatch ({s.get('negative_control_count')} != {actual['negative']})"
            )

    if errors:
        raise ValueError("Fixture manifest validation failed:\n- " + "\n- ".join(errors))

    return {
        "status": "PASS",
        "suites": len(seen_suites),
        "total_cases": len(seen_case_ids),
        "by_suite": suite_counts,
        "manifest_sha256": None,
    }


def validate_manifest_file(manifest_path: Path = DEFAULT_MANIFEST, root: Path = ROOT) -> dict:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = validate_manifest_data(data, root=root)
    summary["manifest_sha256"] = sha256_file(manifest_path)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    try:
        result = validate_manifest_file(args.manifest)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"PASS: validated {result['total_cases']} fixture cases across "
            f"{result['suites']} suites (sha256={result['manifest_sha256'][:12]}...)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
